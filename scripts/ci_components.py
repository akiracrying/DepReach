"""Select independent subprojects for CI setup, or abstain for the entire tree."""
import hashlib
import os
import re
import stat
from pathlib import Path

from scripts import ci_profile
from scripts.discovery import EXCLUDED, declaration_bytes, discover, load_inventory, redirected
from scripts.isolated_tests import excluded_name
from scripts.polyglot import tomllib


_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]")
_MAX_COMPONENTS = 8
_MAX_ENTRIES = 25_000
_COMPANIONS = {**ci_profile.COMPANIONS,
               "bun.lock": {"package.json"},
               "Cargo.lock": {"Cargo.toml"}, "composer.lock": {"composer.json"},
               "Gemfile.lock": {"Gemfile"}, "packages.lock.json": set(),
               "go.mod": {"go.sum"}, "pom.xml": set(), "maven-deps.json": set(), "go-deps.json": set()}
_PROFILES = {"requirements.txt": {("unittest", "python_unittest_import"), ("pytest", "python_pytest_pin")},
             "package-lock.json": {("node:test", "npm_node_test_import")},
             "pnpm-lock.yaml": {("node:test", "pnpm_node_test_import")}}
# Allow intrinsic limits of static inventories, not unresolved inputs, parent
# projects, multi-module POMs, local replacements or broken build exports.
_SCANS = {
    "bun.lock": ("bun", {"bun_installation_not_verified"}),
    "pom.xml": ("maven", {"transitive_closure_not_established", "maven_version_mediation_unknown",
                          "maven_build_not_evaluated"}),
    "go.mod": ("gomod", {"go_requirements_are_minimum_versions", "go_indirect_paths_unknown"}),
    "maven-deps.json": ("maven-tree", {"maven_tree_coverage_not_verified"}),
    "go-deps.json": ("go-list", set()),
    "Cargo.lock": ("cargo", {"cargo_features_and_target_unknown"}),
    "composer.lock": ("composer", {"composer_root_requirements_unknown", "version_ranges_not_validated",
                                   "composer_platform_not_verified", "composer_content_hash_missing",
                                   "composer_platform_requirement_unmodeled"}),
    "Gemfile.lock": ("bundler", {"bundler_platform_selection_unknown", "version_ranges_not_validated"}),
    "packages.lock.json": ("nuget", {"version_ranges_not_validated"}),
}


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
        if path.name not in _COMPANIONS or path.parent == root:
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
        accepted.update(component + "/" + filename for filename in _COMPANIONS[lock] | {lock})

    # Discovery hides .NET project files next to a lock. Admit at most one
    # literal sibling per lock, subject to the same file and link checks.
    nuget = {component for component, lock in projects.items() if lock == "packages.lock.json"}

    def companion(path, _info):
        if path.suffix not in {".csproj", ".fsproj", ".vbproj"}:
            return
        folder = path.parent.relative_to(root).as_posix()
        parts = path.stem.split(".")
        if (folder in nuget and len(path.name) <= 128 and not _DEVICE.fullmatch(parts[0].lower())
                and all(_SEGMENT.fullmatch(part) for part in parts)):
            nuget.remove(folder)
            accepted.add(path.relative_to(root).as_posix())

    return ci_profile.audit_layout(root, skip, accepted, prefixes, max_entries=_MAX_ENTRIES,
                                   visit=companion if nuget else None)


def _standalone_cargo(path, digest):
    """The lock alone cannot exclude inherited workspace settings."""
    manifest = path.with_name("Cargo.toml")
    raw = declaration_bytes(manifest, 1024 * 1024)
    if hashlib.sha256(raw).hexdigest() != digest or manifest.lstat().st_nlink != 1:
        return False
    data = tomllib.loads(raw.decode("utf-8-sig"))
    package = data.get("package")
    if (not isinstance(package, dict) or not isinstance(package.get("name"), str)
            or not package["name"] or data.keys() & {"patch", "replace"}):
        return False
    # Also covers version.workspace, target-specific deps and inherited lints.
    pending = [("", data)]
    while pending:
        name, table = pending.pop()
        if "workspace" in table:
            return False
        for key, value in table.items():
            if isinstance(value, dict):
                if name.endswith("dependencies") and value.keys() & {"git", "path", "registry", "registry-index"}:
                    return False
                pending.append((key, value))
    return True


def _scan_input(path):
    """Recheck the service with the same bounded data readers used by CI."""
    provider, limits = _SCANS[path.name]
    if discover(path.parent) != ([path], []):
        return False
    before = path.lstat()
    if (redirected(before) or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or path.name == "go.mod" and before.st_size > 1024 * 1024):
        return False
    try:
        bom, coverage, paths, _ = load_inventory(path, include_dev=True, python_version="3.11")
        if (provider == "cargo" and "manifest_sha256" in coverage
                and not _standalone_cargo(path, coverage["manifest_sha256"])):
            return False
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return False
    after = path.lstat()
    return (not redirected(after) and os.path.samestat(before, after) and before.st_size == after.st_size
            and before.st_mtime_ns == after.st_mtime_ns and after.st_nlink == 1
            and coverage["provider"] == provider and set(coverage["reasons"]) <= limits
            and (provider not in {"cargo", "bundler", "nuget", "bun"}
                 or all(row["bom-ref"] in paths.previous for row in bom["components"]))
            and any(row.get("purl") and row.get("version") for row in bom["components"]))


def select_components(root: Path, *, include_read_only: bool = False) -> tuple[dict[str, str], dict[str, str], str]:
    """Select all services. A scan-only set requires explicit opt-in and at least two services."""
    try:
        root = Path(root).absolute()
        if ".." in root.parts or str(root).startswith(("\\\\", "//")):
            return {}, {}, "unsafe_project"
        skip = {root / ".github" / "workflows"}
        inputs, gaps = discover(root, skip=skip)
        if gaps:
            return {}, {}, "discovery_gaps"
        if not inputs:
            return {}, {}, "unsupported_project"
        if len(inputs) > _MAX_COMPONENTS:
            return {}, {}, "component_limit"
        layout = _layout(root, inputs)
        if isinstance(layout, str):
            return {}, {}, layout
        projects, prefixes = layout
        read_only = not any(name in _PROFILES for name in projects.values())
        if read_only and (include_read_only is not True or len(projects) < 2
                          or not all(name in _SCANS for name in projects.values())):
            return {}, {}, "unsupported_project"
        issue = _audit(root, skip, projects, prefixes)
        if issue:
            return {}, {}, issue
        profiles, scans = {}, {}
        for path, name in sorted(projects.items()):
            if name in _SCANS:
                if not _scan_input(root / path / name):
                    return {}, {}, "unsupported_component"
                scans[path] = name
                continue
            profile, reason = ci_profile.detect_profile(root / path)
            # npm and pnpm use the same test runner. Check that the selected
            # lock still agrees with discovery even if it changed mid-walk.
            if (profile, reason) not in _PROFILES[name]:
                return {}, {}, "unsupported_component"
            profiles[path] = profile
        if read_only:
            return {}, scans, "read_only_components"
        return profiles, scans, "mixed_component_profiles" if scans else "component_profiles"
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return {}, {}, "unsafe_project"


def detect_components(root: Path) -> tuple[dict[str, str], str]:
    """Expose only services eligible for built-in draft checks."""
    profiles, _, reason = select_components(root)
    return profiles, reason
