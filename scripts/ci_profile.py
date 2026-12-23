"""Conservative, offline profile selection for explicitly requested CI setup.

This is a hint for workflow generation. Archive checks, dependency resolution
and proof that the same tests passed on both trees remain the worker's job.
"""
import os
import re
import stat
from pathlib import Path

from scripts import checked_modules, checked_wheels, isolated_tests, polyglot
from scripts.discovery import EXCLUDED, MANIFESTS, MAX_DEPTH, check_path, discover, redirected, tool_configuration_only
from scripts.pnpm_ci import pnpm_setting
from scripts.python_pin_graph import roots_compatible


_MIB = 1024 * 1024
_PY_TEST = re.compile(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+test\w*[ \t]*\(")
_UNIT = re.compile(r"(?m)^[ \t]*(?:import[ \t]+unittest\b|from[ \t]+unittest[ \t]+import\b)")
_UNIT_CASE = re.compile(r"(?m)^[ \t]*class[ \t]+\w+[ \t]*\([ \t]*(?:unittest\.)?(?:IsolatedAsyncio)?TestCase\b")
_PY_SKIP = re.compile(r"\b(?:skip|skipIf|skipUnless|skipif|xfail|expectedFailure)[ \t]*(?:\(|$)", re.M)
_NODE_IMPORT = re.compile(
    r"""(?m)^[ \t]*(?:(?:(?:const|let|var)[ \t]+(test|\{[\w, \t]+\})[ \t]*=[ \t]*)?"""
    r"""require[ \t]*\([ \t]*['"]node:test['"][ \t]*\)|"""
    r"""import[ \t]+(test(?:[ \t]*,[ \t]*\{[\w, \t]+\})?|\{[\w, \t]+\})[ \t]+from[ \t]+['"]node:test['"])"""
)
_NODE_CALL = re.compile(
    r"""(?m)(?:^|[;{]|=>)[ \t]*(?:await[ \t]+)?(?:(test|it)|"""
    r"""require[ \t]*\([ \t]*['"]node:test['"][ \t]*\)(?:\.(?:test|it))?)[ \t]*\("""
)
_NODE_SKIP = re.compile(r"""\.[ \t]*(?:skip|todo|only)[ \t]*\(|\b(?:skip|todo|only)['"]?\s*:""")
_NODE_COMMAND = re.compile(r"[ \t]*node[ \t]+--test[ \t]*")
_NODE_IGNORED = re.compile(
    r"""//[^\n]*|/\*.*?(?:\*/|\Z)|"(?:[^"\\]|\\(?:.|\Z))*(?:"|\Z)|"""
    r"""'(?:[^'\\]|\\(?:.|\Z))*(?:'|\Z)|\x60(?:[^\x60\\]|\\(?:.|\Z))*(?:\x60|\Z)""", re.S)
_OTHER_RUNNERS = {"jest", "@jest/globals", "mocha", "vitest", "ava", "jasmine", "tap", "tape",
                  "@playwright/test", "cypress", "qunit", "uvu", "nodeunit"}
_CONFIG = {".npmrc", ".pypirc", "pip.ini", "pip.conf"}
_MAX_ENTRIES = 25_000
COMPANIONS = {"requirements.txt": {"requirements.in", "pyproject.toml"},
              "package-lock.json": {"package.json"}, "pnpm-lock.yaml": {"package.json"}}
# Some workspace and package-manager inputs are not themselves inventories.
# Inspect names only, never load a manager's configuration or run a build.
_MARKERS = ({name.casefold() for name in (*MANIFESTS, *polyglot.PROVIDERS)} | set(COMPANIONS) | _CONFIG | {
    "go.work", "go.work.sum", "lerna.json", "nx.json", "rush.json", "workspace.json", "turbo.json",
    ".yarnrc", ".yarnrc.yml", "npm-shrinkwrap.json", "bun.lock", "bunfig.toml", "deno.json", "deno.jsonc",
    "setup.py", "setup.cfg", "uv.toml", "tox.ini", "pixi.toml", "environment.yml", "environment.yaml",
    "pip-inspect.json", "packages.config", "settings.gradle", "settings.gradle.kts", "pom.xml",
    ".mvn", ".mvnrc", "settings.xml", "maven.config",
    ".cargo", ".bundle", "nuget.config", "directory.build.props", "directory.build.targets",
    "directory.packages.props", "global.json", "directory.build.rsp", "msbuild.rsp",
})
_REQUIREMENTS = re.compile(r"(?:requirements|constraints)(?:[-_.].+)?\.(?:txt|in|pip)")
_PYLOCK = re.compile(r"pylock(?:\..+)?\.toml")
# Keep unknown patch, CPU and kernel details out of automatic decisions.
_CHECKER_ENV = {"python_version": "3.11", "implementation_name": "cpython",
                "platform_python_implementation": "CPython", "sys_platform": "linux",
                "os_name": "posix", "platform_system": "Linux"}


def _read(path, limit):
    check_path(path)
    info = path.lstat()
    if redirected(info) or not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError
    return isolated_tests._read_file(path, info)


def _node(root, lock):
    try:
        manifest = checked_modules._json(_read(root / "package.json", _MIB), _MIB)
        packages = checked_modules._tree(_read(lock, 8 * _MIB), manifest)
        checked_modules._group({"before": packages})  # Reject inconsistent hashes across copies.
    except (checked_modules._Blocked, FileNotFoundError):
        return None, "unsupported_npm_lock"
    manager = manifest.get("packageManager", "npm@")
    if ("type" in manifest and manifest["type"] not in ("module", "commonjs")
            or not isinstance(manager, str) or not manager.startswith("npm@")
            or any(row.get("private", False) is not False for key, row in packages.items() if key)):
        return None, "unsupported_npm_lock"
    return _node_runner(manifest, "npm_node_test_import")


def _node_runner(manifest, reason):
    # A private application may still use public registry dependencies.
    scripts = manifest.get("scripts", {})
    if ("pretest" in scripts or "posttest" in scripts
            or "test" in scripts and (not isinstance(scripts["test"], str)
                                      or not _NODE_COMMAND.fullmatch(scripts["test"]))
            or _OTHER_RUNNERS.intersection(manifest.get("dependencies", {}))
            or _OTHER_RUNNERS.intersection(manifest.get("devDependencies", {}))):
        return None, "unsupported_test_runner"
    return "node:test", reason


def _pnpm(root, lock):
    """Reuse the proposal's data-only subset without loading releases or archives."""
    try:
        from scripts import pnpm_ci, pnpm_fix
        from scripts.checked_pnpm import CLI
        from scripts.pnpm_changes import Lock

        if not pnpm_ci.supported_layout(lock):
            return None, "unsupported_pnpm_lock"
        manifest = pnpm_fix._manifest(_read(root / "package.json", _MIB), checked_modules._NODE)
        if (manifest.get("type", "commonjs") not in ("module", "commonjs")
                or manifest.get("packageManager", f"pnpm@{CLI.version}") != f"pnpm@{CLI.version}"):
            return None, "unsupported_pnpm_lock"
        data = Lock(_read(lock, 2 * _MIB)).data
        pnpm_fix._graph(data, manifest)
        # A tarball cannot declare two distinct names or versions at once.
        integrity = {row["resolution"]["integrity"] for row in data["packages"].values()}
        if len(integrity) != len(data["packages"]):
            return None, "unsupported_pnpm_lock"
        if any(not _NODE_COMMAND.fullmatch(command) for command in manifest.get("scripts", {}).values()):
            return None, "unsupported_test_runner"
        return _node_runner(manifest, "pnpm_node_test_import")
    except (checked_modules._Blocked, ImportError, FileNotFoundError, KeyError, ValueError, TypeError,
            AttributeError, IndexError, RecursionError, OverflowError):
        return None, "unsupported_pnpm_lock"


def _python(lock):
    from scripts.check_python import pytest_source
    try:
        pins = checked_wheels._versions(_read(lock, 16 * _MIB))
    except checked_wheels._Blocked:
        return None, "unsupported_requirements"
    # Staging limits the union of original and updated distributions to 64.
    if len(pins) >= 64:
        return None, "unsupported_requirements"
    declarations = lock.with_name("requirements.in")
    try:
        declarations.lstat()
    except FileNotFoundError:
        pass
    else:
        if not roots_compatible(_read(declarations, _MIB), pins, environment=_CHECKER_ENV):
            return None, "unsupported_python_roots"
    try:
        if pytest_source(lock.parent, pins) is not None and "pytest" not in pins:
            return None, "unsupported_python_path"
    except (OSError, ValueError):
        return None, "unsupported_python_path"
    if "pytest" in pins:
        return "pytest", "python_pytest_pin"
    return "unittest", "python_unittest_import"


def _candidate(path, root, profile, start):
    if profile == "node:test":
        # Match the explicit file selection in the isolated Node 24 checker.
        return (path.suffix in {".js", ".cjs", ".mjs", ".ts", ".cts", ".mts"}
                and ("test" in path.relative_to(root).parts[:-1] or path.stem == "test"
                     or path.stem.startswith("test-") or path.stem.endswith((".test", "_test", "-test"))))
    if path.suffix != ".py" or not path.is_relative_to(start):
        return False
    if profile == "pytest":
        return path.name.startswith("test_") or path.stem.endswith("_test")
    return path.parent == start and path.name.startswith("test")


def audit_layout(root, skip, accepted, prefixes, *, max_entries, visit=None):
    """Audit the whole discovery scope. Collect tests only in worker-visible directories."""
    pending = [(root, True)]
    github = root / ".github"
    visited = 0
    while pending:
        folder, visible = pending.pop()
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
                if visited > max_entries:
                    return "component_limit"
                if entry.name in EXCLUDED:
                    if visit and visible and redirected(path.lstat()):
                        return "unsafe_project"
                    continue
                relative = path.relative_to(root).as_posix()
                if prefixes.get(relative.casefold(), relative) != relative:
                    return "ambiguous_component_path"
                # Windows DirEntry.stat can report a zero link count.
                info = path.lstat()
                if redirected(info) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    return "unsafe_project"
                if visit and visible:
                    visit(path, info)
                key = entry.name.casefold().rstrip(". ")
                if (key in _MARKERS or pnpm_setting(key) or polyglot.supports_lock(key)
                        or _REQUIREMENTS.fullmatch(key) or _PYLOCK.fullmatch(key)
                        or key.endswith((".lock", ".lockb", ".lockfile", ".csproj", ".fsproj", ".vbproj"))):
                    if relative not in accepted or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        return "unsupported_project"
                    if key == "pyproject.toml" and not tool_configuration_only(path):
                        return "unsupported_project"
                if stat.S_ISDIR(info.st_mode):
                    pending.append((path, visible and not isolated_tests.excluded_name(entry.name)))
    return None


class _Workspace(ValueError):
    """A conflicting input or manager setting precludes a single-project profile."""


def _test_files(root, profile, *, pnpm=False):
    # Match the worker's file exclusions and preference for a tests/ directory.
    start = root / "tests"
    check_path(start, allow_missing=True)
    if not start.is_dir():
        start = root
    files = []
    lock = "pnpm-lock.yaml" if pnpm else "package-lock.json" if profile == "node:test" else "requirements.txt"
    required = {lock, "package.json"} if profile == "node:test" else {lock}
    accepted = {lock, "pyproject.toml", *COMPANIONS[lock]}
    if lock == "requirements.txt":
        # A standalone Python project can contain this opaque source file.
        # It never supplies dependency data or qualifies as a service companion.
        accepted.add("setup.py")

    def collect(path, info):
        if path.name.casefold() in _CONFIG:
            raise ValueError
        if pnpm and (pnpm_setting(path.name) or path.name.casefold().startswith(
                ("jest.config.", "vitest.config.", ".mocharc", "ava.config.", "playwright.config.",
                 "cypress.config.", ".yarnrc"))):
            raise ValueError
        if isolated_tests.excluded_name(path.name) or stat.S_ISDIR(info.st_mode):
            return
        if info.st_nlink != 1:
            raise ValueError
        if path.parent == root:
            required.discard(path.name)
        if _candidate(path, root, profile, start):
            if len(files) >= 512:
                raise ValueError
            files.append(path)

    issue = audit_layout(root, {root / ".github" / "workflows"}, accepted, {},
                         max_entries=_MAX_ENTRIES, visit=collect)
    if issue == "unsupported_project" or (not issue and required):
        raise _Workspace
    if issue:
        raise ValueError
    return sorted(files)


def _signals(source, profile):
    # Literal, common forms only. Never import, evaluate or log test sources.
    if profile == "node:test":
        # Ignore examples in comments, strings and templates. Only literal node:test
        # specifiers are relevant here. The worker must still prove actual execution.
        code = _NODE_IGNORED.sub(lambda m: m[0] if m[0] in ("'node:test'", '"node:test"') else " ", source)
        bindings = set()
        for item in _NODE_IMPORT.finditer(code):
            names = item[1] or item[2] or ""
            bindings.update(token.strip(" \t{}") for token in names.split(","))
        return (not _NODE_SKIP.search(source)
                and any(call[1] is None or call[1] in bindings for call in _NODE_CALL.finditer(code)))
    if _PY_SKIP.search(source) or not _PY_TEST.search(source):
        return False
    return profile == "pytest" or (_UNIT.search(source) and _UNIT_CASE.search(source)
                                   and not re.search(r"\bpytest\b", source))


def detect_profile(root: Path) -> tuple[str | None, str]:
    """Return a profile and a fixed, non-identifying reason, or safely abstain."""
    try:
        root = Path(root).absolute()
        if ".." in root.parts or str(root).startswith(("\\\\", "//")):
            return None, "unsafe_project"
        # Discovery can inspect tool-only pyproject.toml files. Do not send it
        # into the workflow directory, even when it contains a manifest name.
        inputs, gaps = discover(root, skip={root / ".github" / "workflows"})
        if gaps:
            return None, "discovery_gaps"
        if len(inputs) > 1:
            return None, "multiple_projects"
        if inputs == [root / "requirements.txt"]:
            profile, reason = _python(inputs[0])
        elif inputs == [root / "package-lock.json"]:
            profile, reason = _node(root, inputs[0])
        elif inputs == [root / "pnpm-lock.yaml"]:
            profile, reason = _pnpm(root, inputs[0])
        else:
            return None, "unsupported_project"
        if profile is None:
            return None, reason
        files = _test_files(root, profile, pnpm=inputs[0].name == "pnpm-lock.yaml")
        if not files:
            return None, "no_supported_tests"
        budget = 4 * _MIB
        for path in files:
            raw = _read(path, min(budget, 256 * 1024))
            budget -= len(raw)
            if not _signals(raw.decode("utf-8-sig").replace("\r\n", "\n"), profile):
                return None, "unsupported_test_runner"
        return profile, reason
    except _Workspace:
        return None, "unsupported_workspace"
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, isolated_tests._Blocked):
        return None, "unsafe_project"
