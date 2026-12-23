"""Conservative, read-only preflight for an explicitly selected root Go project.

The worker still has to verify the selected graph, checksums and actual suite.
No Go tool, package or test is executed during profile selection.
"""
import re
import stat
from pathlib import Path

from scripts import ci_profile, go_contract, go_fix, isolated_tests
from scripts.discovery import check_path, discover


_CONFIG = {".goenv", "go.env", ".go-version", ".tool-versions", ".gitmodules", "vendor"}
# The public Go download and test profile is pinned to Linux amd64. Other
# platform suffixes cannot establish the presence of a runnable test.
_OTHER_TARGET = re.compile(
    r"_(?:(?:aix|android|darwin|dragonfly|freebsd|hurd|illumos|ios|js|netbsd|openbsd|plan9|"
    r"solaris|wasip1|windows|zos)(?:_amd64)?|386|arm|arm64|loong64|mips(?:64)?(?:le)?|ppc64(?:le)?|"
    r"riscv64|s390x|wasm)_test\.go$")
_IGNORED = re.compile(
    r"""//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|`[^`]*(?:`|\Z)|"""
    r'"(?:[^"\\]|\\(?:[\s\S]|\Z))*(?:"|\Z)|'
    r"'(?:[^'\\]|\\(?:[\s\S]|\Z))*(?:'|\Z)")
_BUILD = re.compile(r"(?m)^[ \t]*//[ \t]*(?:go:build|\+build)\b")
_IMPORT = re.compile(r'(?m)^[ \t]*import[ \t]*(?:\([^()]{0,4096})?"testing"')
_TEST = re.compile(
    r"(?m)^[ \t]*func[ \t]+Test(?:[A-Z_0-9][A-Za-z0-9_]*)?[ \t]*\([ \t]*"
    r"(?:[A-Za-z_][A-Za-z0-9_]*[ \t]*)?\*[ \t]*testing\.T[ \t]*\)[ \t]*\{")
_SKIP = re.compile(r"\.\s*Skip(?:f|Now)?\s*\(")


def _tests(root):
    skip = {root / ".github" / "workflows"}
    check_path(root / ".github" / "workflows", allow_missing=True)
    if discover(root, skip=skip) != ([root / "go.mod"], []):
        return []
    tests = []

    def collect(path, info):
        if path.name.casefold().rstrip(". ") in _CONFIG:
            raise ValueError
        if stat.S_ISDIR(info.st_mode):
            # The normal inventory walk deliberately skips vendor directories.
            try:
                (path / "vendor").lstat()
            except FileNotFoundError:
                return
            raise ValueError
        if info.st_nlink != 1:
            raise ValueError
        parts = path.relative_to(root).parts
        if (path.name.endswith("_test.go") and not _OTHER_TARGET.search(path.name) and "testdata" not in parts
                and not any(part.startswith((".", "_")) for part in parts)):
            if len(tests) >= 512:
                raise ValueError
            tests.append(path)

    if ci_profile.audit_layout(root, skip, {"go.mod", "go.sum"}, {},
                               max_entries=ci_profile._MAX_ENTRIES, visit=collect):
        return []
    return tests


def _has_test(paths):
    found = False
    budget = 4 * 1024 * 1024
    for path in paths:
        raw = go_fix._read(path, min(budget, 256 * 1024))
        budget -= len(raw)
        source = raw.decode("utf-8-sig").replace("\r\n", "\n")
        if _BUILD.search(source):
            continue
        code = _IGNORED.sub(lambda m: m[0] if m[0] == '"testing"' else " ", source)
        if _SKIP.search(code):
            return False
        if ((test := _TEST.search(code)) and "}" in code[test.end():] and _IMPORT.search(code)
                and re.match(r"\s*package[ \t]+[A-Za-z_][A-Za-z0-9_]*\b", code)):
            found = True
    return found


def supported(root: Path) -> bool:
    """Require one standalone module, current h1 pairs and a visible Go test."""
    try:
        root = Path(root).absolute()
        if ".." in root.parts or str(root).startswith(("\\\\", "//")):
            return False
        check_path(root)
        go_fix._check_mode(root)
        tests = _tests(root)
        if not tests:
            return False
        module = go_contract._parse(go_fix._read(root / "go.mod", go_contract._MAX_MOD), root=True)
        if (module.language > go_contract._language(isolated_tests.GO_VERSION)
                or not any(not indirect for _, indirect in module.requires.values())):
            return False
        sums, _ = go_contract._sums(go_fix._read(root / "go.sum", go_contract._MAX_SUM))
        if not all((name, go_contract._order(version), metadata) in sums
                   for name, (version, _) in module.requires.items() for metadata in (False, True)):
            return False
        return _has_test(tests)
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
        return False
