"""Bind coverage.py JSON v3 labels to exact, reviewed local Python source bytes.

Only a caller-supplied catalog target can select a source file. Coverage labels
are indexed as strings and never resolved, opened or used to construct paths.
"""
import hashlib
import json
import keyword
import math
import os
import re
import stat
from pathlib import Path

from scripts.discovery import check_path, redirected
from scripts.polyglot import _invalid_constant, _unique


_MIB = 1024 * 1024
_MAX_REPORT = 32 * _MIB
_MAX_SOURCE = 2 * _MIB
_MAX_TOTAL = 32 * _MIB
_MAX_FILES = 20_000
_MAX_TARGETS = 512
_MAX_DEPTH = 16
_MAX_CONTAINERS = 250_000
_MAX_COMMAS = 2_000_000
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])", re.I)
_ERROR = "invalid_python_coverage"


def _require(value):
    if not value:
        raise ValueError(_ERROR)


def _checked(value, *, optional=False):
    path = Path(value).absolute()
    _require(".." not in path.parts and str(path).isprintable()
             and not str(path).startswith(("\\\\", "//"))
             and not any(":" in part for part in path.parts[1:]))
    check_path(path, allow_missing=optional)
    return path.resolve(strict=not optional)


def _directories(folder):
    identities = []
    for path in (*reversed(folder.parents), folder):
        info = path.lstat()
        _require(stat.S_ISDIR(info.st_mode) and not redirected(info))
        identities.append((info.st_dev, info.st_ino))
    return tuple(identities)


def _regular(info):
    _require(stat.S_ISREG(info.st_mode) and not redirected(info) and info.st_nlink == 1)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path, before):
    state = _regular(before)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        _require(_regular(os.fstat(stream.fileno())) == state)
        raw = stream.read(before.st_size + 1)
        _require(len(raw) == before.st_size and _regular(os.fstat(stream.fileno())) == state)
        check_path(path)
        _require(_regular(path.lstat()) == state)
    return raw


def _number(text):
    _require(len(text) <= 64)
    value = float(text)
    _require(math.isfinite(value))
    return value


def _integer(text):
    _require(len(text) <= 20)
    return int(text)


def _bounds(value, level=0):
    _require(level <= _MAX_DEPTH)
    if type(value) is dict:
        _require(len(value) <= _MAX_FILES)
        for key, child in value.items():
            _require(len(key) <= 4096)
            _bounds(child, level + 1)
    elif type(value) is list:
        _require(len(value) <= 500_000)
        for child in value:
            _bounds(child, level + 1)
    elif type(value) is str:
        _require(len(value) <= 4096)


def _files(raw):
    # Bound allocation before JSON decoding, including highly fragmented inputs.
    _require(raw.count(b"[") + raw.count(b"{") <= _MAX_CONTAINERS and raw.count(b",") <= _MAX_COMMAS)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant,
                      parse_float=_number, parse_int=_integer)
    _bounds(data)
    _require(type(data) is dict and data.keys() <= {"meta", "files", "totals"}
             and type(data.get("meta")) is dict and type(data["meta"].get("format")) is int
             and data["meta"]["format"] == 3 and type(data.get("files")) is dict
             and type(data.get("totals", {})) is dict)
    return data["files"]


def _index(files, root):
    prefix = root.as_posix().rstrip("/") + "/"
    folded = prefix.casefold()
    entries = {}
    for label, record in files.items():
        _require(type(record) is dict and label and label.isprintable())
        if os.name == "nt":
            label = label.replace("\\", "/")
        _require("\\" not in label and not label.startswith("//"))
        start = 1 if label.startswith("/") else 3 if re.match(r"[A-Za-z]:/", label) else 0
        tail = label[start:]
        _require(":" not in tail and all(part not in ("", ".", "..") and not part.endswith((".", " "))
                                         for part in tail.split("/")))
        key = label.casefold()
        if start:
            if not key.startswith(folded):
                continue
            key = key[len(folded):]
            label = label.removeprefix(prefix)
        # A second spelling, including an absolute/relative pair, is ambiguous
        # even if both records happen to have identical line numbers.
        entries[key] = (None, None) if key in entries else (label, record)
    return entries


def _target(name, digest):
    if (type(name) is not str or not 1 <= len(name) <= 512 or not name.endswith(".py")
            or type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}", digest)):
        return False
    parts = name[:-3].split("/")
    return len(parts) <= 64 and all(
        part.isascii() and part.isidentifier() and not keyword.iskeyword(part)
        and not _DEVICE.fullmatch(part) for part in parts)


class Coverage:
    """Keep only digests of opened source files, with one shared read budget."""

    def __init__(self, root, directories, entries, sha256):
        self.sha256 = sha256
        self._root = root
        self._directories = directories
        self._entries = entries
        self._remaining = _MAX_TOTAL
        self._sources = {}

    def get(self, relative_file: str, expected_sha256: str) -> tuple[dict | None, str | None]:
        if not _target(relative_file, expected_sha256):
            return None, "invalid_target"
        entry = self._entries.get(relative_file.casefold())
        if entry is None:
            return None, "coverage_file_missing"
        if entry[0] != relative_file:
            return None, "ambiguous_coverage_file"
        try:
            path = self._root / relative_file
            parents = _directories(path.parent)
            _require(parents[:len(self._directories)] == self._directories)
            info = path.lstat()
            state = _regular(info)
            if os.name == "nt":
                _require(path.resolve(strict=True).parts == path.parts)
            if relative_file in self._sources:
                previous, digest = self._sources[relative_file]
                _require(previous == state and digest is not None)
            else:
                if (len(self._sources) >= _MAX_TARGETS or info.st_size > _MAX_SOURCE
                        or info.st_size > self._remaining):
                    return None, "source_limit"
                # Reserve the file and bytes even on read failure. A later
                # target must not bind to a different copy after a torn read.
                self._remaining -= info.st_size
                self._sources[relative_file] = state, None
                digest = hashlib.sha256(_read(path, info)).hexdigest()
                _require(_directories(path.parent) == parents)
                self._sources[relative_file] = state, digest
            if digest != expected_sha256:
                return None, "source_mismatch"
            return entry[1], None
        except FileNotFoundError:
            return None, "source_missing"
        except (OSError, ValueError, RuntimeError, OverflowError):
            return None, "source_unsafe"


def load_coverage(report: Path, source_root: Path, excluded_roots: tuple[Path, ...]) -> Coverage:
    """Read one bounded snapshot. Keep checkouts and report outputs disjoint."""
    try:
        path, root = _checked(report), _checked(source_root)
        parents, sources = _directories(path.parent), _directories(root)
        for excluded in excluded_roots:
            if excluded is None:
                continue
            other = _checked(excluded, optional=True)
            _require(not path.is_relative_to(other) and not root.is_relative_to(other)
                     and not other.is_relative_to(root))
            if other.exists():
                boundaries = _directories(other)
                _require(boundaries[-1] not in parents + sources and sources[-1] not in boundaries)
        before = path.lstat()
        _require(0 < before.st_size <= _MAX_REPORT)
        raw = _read(path, before)
        _require(_directories(path.parent) == parents and _directories(root) == sources)
        return Coverage(root, sources, _index(_files(raw), root), hashlib.sha256(raw).hexdigest())
    except (OSError, TypeError, ValueError, RuntimeError, OverflowError):
        raise ValueError(_ERROR) from None
