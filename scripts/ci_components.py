"""Select independent subprojects for CI setup, or abstain for the entire tree."""
import os
import re
import stat
from pathlib import Path

from scripts import ci_profile
from scripts.discovery import EXCLUDED, MANIFESTS, MAX_DEPTH, check_path, discover, redirected, tool_configuration_only
from scripts.isolated_tests import excluded_name


_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]")
_MAX_COMPONENTS = 8
_MAX_ENTRIES = 25_000
_LOCKS = {"requirements.txt": {"requirements.in", "pyproject.toml"},
          "package-lock.json": {"package.json"}, "pnpm-lock.yaml": {"package.json"}}
_PROFILES = {"requirements.txt": {("unittest", "python_unittest_import"), ("pytest", "python_pytest_pin")},
             "package-lock.json": {("node:test", "npm_node_test_import")},
             "pnpm-lock.yaml": {("node:test", "pnpm_node_test_import")}}
# Some workspace and package-manager inputs are not themselves inventories.
# Inspect names only, never load a manager's configuration or run a build.
_MARKERS = ({name.casefold() for name in MANIFESTS} | set(_LOCKS) | ci_profile._CONFIG | {
    "go.work", "go.work.sum", "lerna.json", "nx.json", "rush.json", "workspace.json", "turbo.json",
    ".yarnrc", ".yarnrc.yml",
    "npm-shrinkwrap.json", "bunfig.toml", "deno.json", "deno.jsonc",
    "setup.py", "setup.cfg", "uv.toml", "tox.ini", "pixi.toml", "environment.yml", "environment.yaml",
    "go.mod", "packages.lock.json", "pom.xml", "packages.config", "settings.gradle", "settings.gradle.kts",
})
_REQUIREMENTS = re.compile(r"(?:requirements|constraints)(?:[-_.].+)?\.(?:txt|in|pip)")
_PYLOCK = re.compile(r"pylock(?:\..+)?\.toml")


def valid_path(value) -> bool:
    """Portable literal directory names safe to use as relative workflow inputs."""
    if type(value) is not str or not 1 <= len(value) <= 200:
        return False
    parts = value.split("/")
    return len(parts) <= 4 and all(
        _SEGMENT.fullmatch(part) and not _DEVICE.fullmatch(part.lower())
        and part.lower() not in EXCLUDED and not excluded_name(part)
        for part in parts
    )


def _layout(root, inputs):
    """Compare exact spellings even on case-insensitive filesystems."""
    projects, prefixes = {}, {}
    for path in inputs:
        if path.name not in _LOCKS or path.parent == root:
            return "unsupported_project"
        component = path.parent.relative_to(root).as_posix()
        if not valid_path(component):
            return "unsafe_component_path"
        if component in projects:
            return "overlapping_components"
        parts = component.split("/")
        for length in range(1, len(parts) + 1):
            prefix = "/".join(parts[:length])
            if prefixes.setdefault(prefix.casefold(), prefix) != prefix:
                return "ambiguous_component_path"
        projects[component] = path.name
    if any(name.startswith(other + "/") for name in projects for other in projects):
        return "overlapping_components"
    return projects, prefixes


def _audit(root, skip, projects, prefixes):
    # Discovery already rejects dependency-bearing pyproject.toml without a
    # lock. Keep its narrow exception for tool-only configuration.
    accepted = {"pyproject.toml"}
    for component, lock in projects.items():
        accepted.update(component + "/" + filename for filename in _LOCKS[lock] | {lock})
    pending = [root]
    github = root / ".github"
    visited = 0
    while pending:
        folder = pending.pop()
        check_path(folder)
        if len(folder.relative_to(root).parts) > MAX_DEPTH:
            return "component_limit"
        with os.scandir(folder) as listing:
            for entry in listing:
                path = folder / entry.name
                if path in skip:
                    continue
                # Creating .github/workflows must not change this budget.
                if path != github:
                    visited += 1
                if visited > _MAX_ENTRIES:
                    return "component_limit"
                if entry.name in EXCLUDED:
                    continue
                relative = path.relative_to(root).as_posix()
                if prefixes.get(relative.casefold(), relative) != relative:
                    return "ambiguous_component_path"
                info = entry.stat(follow_symlinks=False)
                if redirected(info) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    return "unsafe_project"
                key = entry.name.casefold()
                if (key in _MARKERS or ci_profile.pnpm_setting(key)
                        or _REQUIREMENTS.fullmatch(key) or _PYLOCK.fullmatch(key)
                        or key.endswith((".lock", ".lockb", ".lockfile", ".csproj", ".fsproj", ".vbproj"))):
                    if relative not in accepted or not stat.S_ISREG(info.st_mode):
                        return "unsupported_project"
                    if relative == "pyproject.toml" and (path.lstat().st_nlink != 1
                                                         or not tool_configuration_only(path)):
                        return "unsupported_project"
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
    return None


def detect_components(root: Path) -> tuple[dict[str, str], str]:
    """Recognize up to eight disjoint services using the single-project checks."""
    try:
        root = Path(root).absolute()
        if ".." in root.parts or str(root).startswith(("\\\\", "//")):
            return {}, "unsafe_project"
        skip = {root / ".github" / "workflows"}
        inputs, gaps = discover(root, skip=skip)
        if gaps:
            return {}, "discovery_gaps"
        if not inputs:
            return {}, "unsupported_project"
        if len(inputs) > _MAX_COMPONENTS:
            return {}, "component_limit"
        layout = _layout(root, inputs)
        if isinstance(layout, str):
            return {}, layout
        projects, prefixes = layout
        issue = _audit(root, skip, projects, prefixes)
        if issue:
            return {}, issue
        profiles = {}
        for path in sorted(projects):
            profile, reason = ci_profile.detect_profile(root / path)
            # npm and pnpm use the same test runner. Check that the selected
            # lock still agrees with discovery even if it changed mid-walk.
            if (profile, reason) not in _PROFILES[projects[path]]:
                return {}, "unsupported_component"
            profiles[path] = profile
        return profiles, "component_profiles"
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return {}, "unsafe_project"
