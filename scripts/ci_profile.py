"""Conservative, offline profile selection for explicitly requested CI setup.

This is a hint for workflow generation. Archive checks, dependency resolution
and proof that the same tests passed on both trees remain the worker's job.
"""
import os
import re
import stat
from pathlib import Path

from scripts import checked_modules, checked_wheels, isolated_tests
from scripts.discovery import check_path, discover, redirected
from scripts.python_pin_graph import roots_compatible


_MIB = 1024 * 1024
_PY_TEST = re.compile(r"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+test\w*[ \t]*\(")
_UNIT = re.compile(r"(?m)^[ \t]*(?:import[ \t]+unittest\b|from[ \t]+unittest[ \t]+import\b)")
_UNIT_CASE = re.compile(r"(?m)^[ \t]*class[ \t]+\w+[ \t]*\([ \t]*(?:unittest\.)?(?:IsolatedAsyncio)?TestCase\b")
_PY_SKIP = re.compile(r"\b(?:skip|skipIf|skipUnless|skipif|xfail|expectedFailure)[ \t]*(?:\(|$)", re.M)
_NODE_IMPORT = re.compile(
    r"""(?m)^[ \t]*(?:(?:(?:const|let|var)[ \t]+(?:test|\{[\w, \t]+\})[ \t]*=[ \t]*)?"""
    r"""require[ \t]*\([ \t]*['"]node:test['"][ \t]*\)|"""
    r"""import[ \t]+(?:test(?:[ \t]*,[ \t]*\{[\w, \t]+\})?|\{[\w, \t]+\})[ \t]+from[ \t]+['"]node:test['"])"""
)
_NODE_CALL = re.compile(
    r"""(?m)(?:^|[;{]|=>)[ \t]*(?:await[ \t]+)?(?:test|it|"""
    r"""require\([ \t]*['"]node:test['"][ \t]*\)(?:\.(?:test|it))?)[ \t]*\("""
)
_NODE_SKIP = re.compile(r"""\.[ \t]*(?:skip|todo|only)[ \t]*\(|\b(?:skip|todo|only)['"]?\s*:""")
_OTHER_RUNNERS = {"jest", "@jest/globals", "mocha", "vitest", "ava", "jasmine", "tap"}
_CONFIG = {".npmrc", ".pypirc", "pip.ini", "pip.conf"}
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
    # A private application may still use public registry dependencies.
    scripts = manifest.get("scripts", {})
    if ("pretest" in scripts or "posttest" in scripts
            or "test" in scripts and (not isinstance(scripts["test"], str)
                                      or not re.fullmatch(r"[ \t]*node[ \t]+--test[ \t]*", scripts["test"]))
            or _OTHER_RUNNERS.intersection(manifest.get("dependencies", {}))
            or _OTHER_RUNNERS.intersection(manifest.get("devDependencies", {}))):
        return None, "unsupported_test_runner"
    return "node:test", "npm_node_test_import"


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


def _test_files(root, profile):
    # Match the worker's file exclusions and preference for a tests/ directory.
    start = root / "tests"
    check_path(start, allow_missing=True)
    if not start.is_dir():
        start = root
    files = []
    pending = [root]
    visited = 0
    while pending:
        folder = pending.pop()
        check_path(folder)
        if len(folder.relative_to(root).parts) > 48:
            raise ValueError
        with os.scandir(folder) as listing:
            for entry in listing:
                visited += 1
                if visited > 25000 or entry.name.lower() in _CONFIG:
                    raise ValueError
                path = folder / entry.name
                # Windows DirEntry.stat can report a zero link count.
                info = path.lstat()
                if redirected(info):
                    raise ValueError
                if isolated_tests.excluded_name(entry.name):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
                elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError
                elif _candidate(path, root, profile, start):
                    if len(files) >= 512:
                        raise ValueError
                    files.append(path)
    return sorted(files)


def _signals(source, profile):
    # Literal, common forms only. Never import, evaluate or log test sources.
    if profile == "node:test":
        return _NODE_IMPORT.search(source) and _NODE_CALL.search(source) and not _NODE_SKIP.search(source)
    if _PY_SKIP.search(source) or not _PY_TEST.search(source):
        return False
    return profile == "pytest" or (_UNIT.search(source) and _UNIT_CASE.search(source)
                                   and not re.search(r"\bpytest\b", source))


def detect_profile(root: Path) -> tuple[str | None, str]:
    """Return a profile and a fixed, non-identifying reason, or safely abstain."""
    try:
        root = Path(root).absolute()
        if ".." in root.parts:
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
        else:
            return None, "unsupported_project"
        if profile is None:
            return None, reason
        files = _test_files(root, profile)
        if not files:
            return None, "no_supported_tests"
        budget = 4 * _MIB
        for path in files:
            raw = _read(path, min(budget, 256 * 1024))
            budget -= len(raw)
            if not _signals(raw.decode("utf-8-sig").replace("\r\n", "\n"), profile):
                return None, "unsupported_test_runner"
        return profile, reason
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, isolated_tests._Blocked):
        return None, "unsafe_project"
