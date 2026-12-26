"""Bounded file identities for review provenance. Never import or unpack inputs.

Each tree allows 50,000 entries, 20,000 bound files, 64 MiB per read file
and 512 MiB of input bytes. Relative paths have at most 48 components and 768
UTF-8 bytes. Exclusion rules follow the corresponding static source readers.
The digests identify captured bytes or name-only Node resolution candidates.
The inventory and catalog readers establish
versions, package identities, entry points and reviewed targets separately.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import unicodedata

from scripts import discovery
from scripts.node_resolution import CAPTURE_EXTENSIONS
from scripts.python_graph import EXCLUDED as PYTHON_EXCLUDED, TEST_DIRS


MAX_ENTRIES = 50_000
MAX_FILES = 20_000
MAX_FILE = 64 * 1024 * 1024
MAX_TOTAL = 512 * 1024 * 1024
MAX_PATH = 768
MAX_DEPTH = 48
_NODE_EXCLUDED = {"node_modules", ".git", ".venv", "venv", "__pycache__"}
_NAME_ONLY = hashlib.sha256(b"").hexdigest()
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]", re.I)
_INVALID = "invalid_review_files"


class _Limit(ValueError):
    pass


def _require(condition):
    if not condition:
        raise ValueError(_INVALID)


def _name(name):
    _require(name and name.isprintable() and not name.endswith((" ", "."))
             and not any(c in name for c in '<>:"/\\|?*')
             and not _DEVICE.fullmatch(name.partition(".")[0].rstrip()))


def _location(path):
    _require(isinstance(path, Path) and path.is_absolute() and not str(path).startswith(("\\\\", "//")))
    for name in path.parts[1:]:
        _name(name)


def _identity(info):
    _require(not discovery.redirected(info))
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _digest(path, info):
    expected = _identity(info)
    discovery.check_path(path.parent)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        _require(_identity(os.fstat(stream.fileno())) == expected)
        remaining = info.st_size
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            _require(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        _require(not stream.read(1) and _identity(os.fstat(stream.fileno())) == expected)
    return digest.hexdigest()


def _project_input(parts, directory, ecosystem):
    name = parts[-1]
    if ecosystem == "pypi":
        if name.startswith("."):
            return False
        if directory:
            return name not in PYTHON_EXCLUDED and name not in TEST_DIRS
        return name.endswith(".py") or parts in {("requirements.txt",), ("pyproject.toml",)}
    return not directory or name not in _NODE_EXCLUDED


def _review_input(parts, directory, ecosystem):
    if len(parts) == 1:
        if directory:
            _require(parts[0] in {"archives", "installed"})
        else:
            _require(parts[0] in {"reviewed.json", "coverage.json", "provenance.json"}
                     or (ecosystem == "npm" and parts[0] == "typescript.json"))
        return parts[0] != "provenance.json"
    if parts[0] == "archives":
        extension = ".whl" if ecosystem == "pypi" else ".tgz"
        _require(not directory and len(parts) == 2 and Path(parts[1]).suffix == extension)
    return True


def _validate(names, files, ecosystem, evidence):
    if evidence:
        _require("reviewed.json" in files and any(key.startswith("archives/") for key in files))
        _require(("coverage.json" in files) == ("installed" in names)
                 == any(key.startswith("installed/") for key in files))
        _require("typescript.json" not in files or "coverage.json" not in files)
    elif ecosystem == "pypi":
        _require("requirements.txt" in files and not names.intersection(discovery.NPM))
    else:
        _require("package.json" in files and len(discovery.NPM.intersection(files)) == 1
                 and "requirements.txt" not in names)


def _walk(root, ecosystem, evidence, exclude, local):
    _require(ecosystem in ("pypi", "npm"))
    _location(root)
    discovery.check_path(root)
    if exclude is not None:
        _location(exclude)
        _require(not root.is_relative_to(exclude))
    initial = root.lstat()
    _require(stat.S_ISDIR(initial.st_mode))
    snapshot = {root: _identity(initial)}
    pending = [root]
    files = {}
    visited = total = 0
    names = set()
    select = _review_input if evidence else _project_input
    while pending:
        parent = pending.pop()
        discovery.check_path(parent)
        _require(_identity(parent.lstat()) == snapshot[parent])
        seen = set()
        with os.scandir(parent) as entries:
            for entry in entries:
                visited += 1
                if visited > MAX_ENTRIES:
                    raise _Limit()
                _name(entry.name)
                folded = unicodedata.normalize("NFC", entry.name.casefold())
                _require(folded not in seen)
                seen.add(folded)
                path = parent / entry.name
                rel = path.relative_to(root)
                key = rel.as_posix()
                if len(rel.parts) > MAX_DEPTH or len(key.encode("utf-8")) > MAX_PATH:
                    raise _Limit()
                if parent == root:
                    names.add(entry.name)
                # DirEntry.stat may omit link counts on Windows.
                info = path.lstat()
                identity = _identity(info)
                directory = stat.S_ISDIR(info.st_mode)
                _require(directory or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1))
                if path == exclude:
                    _require(directory)
                    continue
                if not select(rel.parts, directory, ecosystem):
                    continue
                snapshot[path] = identity
                if directory:
                    pending.append(path)
                    continue
                if len(files) >= MAX_FILES:
                    raise _Limit()
                if not evidence and ecosystem == "npm" and path.suffix.lower() not in CAPTURE_EXTENSIONS:
                    # Match NodeResolver._capture. An extensionless shim can
                    # shadow shim.js even when its contents are never loaded.
                    files[key] = _NAME_ONLY
                    continue
                total += info.st_size
                if info.st_size > MAX_FILE or total > MAX_TOTAL:
                    raise _Limit()
                if evidence and rel.parts[0] != "installed":
                    _require(info.st_size > 0)
                files[key] = _digest(path, info)
    _validate(names, files, ecosystem, evidence)
    # Detect replacements after an earlier file was read and entry additions
    # or deletions in previously visited directories.
    discovery.check_path(root)
    for path, before in snapshot.items():
        _require(_identity(path.lstat()) == before)
    if local is not None:
        local.update(snapshot)
    return dict(sorted(files.items()))


def _files(root, ecosystem, *, evidence, exclude=None, local=None):
    try:
        return _walk(root, ecosystem, evidence, exclude, local)
    except _Limit:
        raise ValueError("review_file_limit") from None
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
        raise ValueError(_INVALID) from None


def evidence_files(directory: Path, ecosystem: str, *, local=None) -> dict[str, str]:
    """Bind the complete external payload except its own provenance.json."""
    return _files(directory, ecosystem, evidence=True, local=local)


def project_files(root: Path, ecosystem: str, *, exclude: Path | None = None, local=None) -> dict[str, str]:
    """Bind inventory inputs, captured sources and Node lookup names outside the scan output."""
    return _files(root, ecosystem, evidence=False, exclude=exclude, local=local)


def check_stable(local):
    """Reject input replacements and transient edits even if the original bytes return."""
    for path, expected in local.items():
        _require(_identity(path.lstat()) == expected)
