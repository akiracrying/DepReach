"""Read exact, operator-supplied Go module download receipts offline.

The two h1 values are assertions in the trusted snapshot. This reader verifies
their encoding, never a module archive, local cache or remote checksum service.
"""
import base64
import hashlib
import os
import stat
from pathlib import Path

from scripts import discovery, go_list


_MAX_BYTES = 8 * 1024 * 1024
_MAX_RECORDS = 10_000
_FIELDS = ("Path", "Version", "Sum", "GoModSum")
_SCHEMA = {**dict.fromkeys(_FIELDS, str), "Info": str, "GoMod": str, "Zip": str, "Dir": str,
           "Origin": dict, "Reuse": bool, "Query": str}


def _require(condition):
    if not condition:
        raise ValueError("invalid_go_releases")


def _checked(path):
    path = Path(path).absolute()
    _require(str(path).isprintable() and not str(path).startswith(("\\\\", "//"))
             and not any(":" in part for part in path.parts[1:]))
    discovery.check_path(path)
    return path


def _location(path, outside):
    """Check both spelling and directory identity, including filesystem aliases."""
    resolved = _checked(path).resolve(strict=True)
    parents = [part.lstat() for part in resolved.parents]
    roots = []
    for root in outside:
        root = _checked(root)
        info = root.lstat()
        _require(stat.S_ISDIR(info.st_mode) and not discovery.redirected(info)
                 and not resolved.is_relative_to(root.resolve(strict=True))
                 and not any(os.path.samestat(info, item) for item in parents))
        roots.append((info.st_dev, info.st_ino))
    return resolved, tuple(roots)


def _regular(info, expected):
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not discovery.redirected(info)
             and os.path.samestat(info, expected) and 0 < info.st_size == expected.st_size <= _MAX_BYTES
             and info.st_mtime_ns == expected.st_mtime_ns and info.st_ctime_ns == expected.st_ctime_ns)


def _read(path, outside):
    initial = _location(path, outside)
    before = path.lstat()
    _regular(before, before)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        _regular(os.fstat(stream.fileno()), before)
        raw = stream.read(before.st_size + 1)
        _require(len(raw) == before.st_size)
        _regular(os.fstat(stream.fileno()), before)
    _require(_location(path, outside) == initial)
    _regular(path.lstat(), before)
    return raw


def _checksum(value):
    _require(len(value) == 47 and value.startswith("h1:"))
    digest = base64.b64decode(value[3:], validate=True)
    _require(len(digest) == 32 and base64.b64encode(digest).decode("ascii") == value[3:])


def _index(raw):
    _require(raw.count(b"[") + raw.count(b"{") <= 250_000 and raw.count(b",") <= 500_000)
    records = {}
    for row in go_list._records(raw.decode("utf-8"), allow_empty=True):
        # Reject error and replacement records, including partially populated
        # receipts. No string in the ignored fields is interpreted as a path.
        _require(len(records) < _MAX_RECORDS and len(row) <= len(_SCHEMA)
                 and all(field in row for field in _FIELDS)
                 and all(type(value) is _SCHEMA.get(key) for key, value in row.items()))
        name, version = row["Path"], row["Version"]
        _require(go_list._path(name) and "/" in name and "+" not in name
                 and go_list._HOST.fullmatch(name.split("/", 1)[0]) and go_list._version(name, version))
        _checksum(row["Sum"])
        _checksum(row["GoModSum"])
        _require((name, version) not in records)
        records[name, version] = {field: row[field] for field in _FIELDS}
    return records


class GoReleases:
    """Immutable-by-lookup projection of a single local JSON stream or array."""

    def __init__(self, snapshot: Path, *, outside: tuple[Path, ...] = ()):
        try:
            raw = _read(Path(snapshot).absolute(), tuple(outside))
            self._records = _index(raw)
        except (ValueError, OSError, TypeError, RuntimeError, OverflowError):
            raise ValueError("invalid_go_releases") from None
        self.info = {"source": "go", "mode": "snapshot", "sha256": hashlib.sha256(raw).hexdigest()}

    def lookup(self, name: str, version: str) -> dict | None:
        if type(name) is not str or type(version) is not str:
            return None
        match = self._records.get((name, version))
        return match.copy() if match is not None else None
