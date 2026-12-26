"""Verify exact local Maven POM and JAR bytes against a trusted offline manifest.

Only the selected POM is returned. JARs remain opaque, and neither metadata
from the repository nor any path in an input document controls file selection.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from scripts import discovery
from scripts.polyglot import _invalid_constant, _unique


_MIB = 1024 * 1024
_MAX_MANIFEST = _MIB
_MAX_RECORDS = 1024
_MAX_PACKAGES = 64
_MAX_POM = 256 * 1024
_MAX_JAR = 32 * _MIB
_MAX_TOTAL = 128 * _MIB
_ID = re.compile(r"[a-z0-9][a-z0-9_-]*")
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]")
_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_SHA = re.compile(r"[a-f0-9]{64}")
_FIELDS = {"groupId", "artifactId", "version", "pom_sha256", "jar_sha256"}
LOOKUP_REASONS = frozenset({
    "maven_unsafe_repository", "maven_package_missing", "maven_invalid_identity", "maven_package_limit",
    "maven_repository_changed", "maven_pom_hash_mismatch", "maven_jar_hash_mismatch", "maven_invalid_jar",
})


class _Rejected(ValueError):
    """Expose only fixed reason codes, never repository paths or file contents."""


def _require(condition, reason="maven_unsafe_repository"):
    if not condition:
        raise _Rejected(reason)


def valid_group(value) -> bool:
    return (type(value) is str and 0 < len(value) <= 255 and value.count(".") < 16
            and all(len(part) <= 63 and _ID.fullmatch(part) and not _DEVICE.fullmatch(part)
                    for part in value.split(".")))


def valid_artifact(value) -> bool:
    return (type(value) is str and 0 < len(value) <= 127 and not _DEVICE.fullmatch(value.partition(".")[0])
            and all(_ID.fullmatch(part) for part in value.split(".")))


def valid_version(value) -> bool:
    return type(value) is str and bool(_VERSION.fullmatch(value))


def _identity(group, artifact, version):
    return valid_group(group) and valid_artifact(artifact) and valid_version(version)


def _index(raw):
    reason = "maven_invalid_manifest"
    # This flat format contains no brackets or braces in string values.
    _require(raw.count(b"[") == 1 and raw.count(b"{") <= _MAX_RECORDS, reason)
    try:
        rows = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise _Rejected(reason) from None
    _require(type(rows) is list and 1 <= len(rows) <= _MAX_RECORDS, reason)
    entries = {}
    for row in rows:
        _require(type(row) is dict and row.keys() == _FIELDS and all(type(v) is str for v in row.values()), reason)
        key = row["groupId"], row["artifactId"], row["version"]
        _require(_identity(*key) and key not in entries and _SHA.fullmatch(row["pom_sha256"])
                 and _SHA.fullmatch(row["jar_sha256"]), reason)
        entries[key] = row["pom_sha256"], row["jar_sha256"]
    return entries


def _path(value):
    path = Path(value)
    _require(path.is_absolute() and not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
             and not any(":" in part or part.endswith((".", " ")) for part in path.parts[1:]))
    return path


def _directories(path):
    chain = []
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        _require(stat.S_ISDIR(info.st_mode) and not discovery.redirected(info))
        chain.append((info.st_dev, info.st_ino))
    return tuple(chain)


def _stamp(info):
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not discovery.redirected(info))
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path, expected):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        _require(_stamp(os.fstat(stream.fileno())) == expected, "maven_repository_changed")
        data = stream.read(expected[2] + 1)
        _require(len(data) == expected[2] and _stamp(os.fstat(stream.fileno())) == expected,
                 "maven_repository_changed")
    return data


class Feed:
    """A bounded snapshot of selected GAVs. Recreate it for a final confirmation."""

    def __init__(self, repo: Path, manifest: Path, *, outside: tuple[Path, ...]):
        try:
            self._root, self._manifest = _path(repo), _path(manifest)
            self._outside = tuple(_path(path) for path in outside)
            self._location = self._locations()
            stamp = self._location[-1]
            _require(0 < stamp[2] <= _MAX_MANIFEST, "maven_invalid_manifest")
            raw = _read(self._manifest, stamp)
            _require(self._locations() == self._location, "maven_repository_changed")
            self._entries = _index(raw)
            self._digest = hashlib.sha256(raw).hexdigest()
            self._cache = {}
            self._remaining = _MAX_TOTAL
        except _Rejected:
            raise
        except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
            raise _Rejected("maven_unsafe_repository") from None

    @property
    def info(self):
        return {"mode": "snapshot", "sha256": self._digest, "records": len(self._entries)}

    def _locations(self):
        repo = _directories(self._root)
        parents = _directories(self._manifest.parent)
        stamp = _stamp(self._manifest.lstat())
        _require(repo[-1] not in parents)
        root, manifest = self._root.resolve(strict=True), self._manifest.resolve(strict=True)
        excluded = set()
        for path in self._outside:
            discovery.check_path(path, allow_missing=True)
            other = path.resolve()
            _require(not (root.is_relative_to(other) or other.is_relative_to(root) or manifest.is_relative_to(other)))
            if other.exists():
                boundary = _directories(path)
                _require(repo[-1] not in boundary and boundary[-1] not in repo and boundary[-1] not in parents)
                excluded.add(boundary[-1])
        return repo, parents, excluded, stamp

    def _snapshot(self, pom, jar):
        _require(self._locations() == self._location, "maven_repository_changed")
        chain = _directories(pom.parent)
        repo, _, excluded, _ = self._location
        _require(chain[:len(repo)] == repo and excluded.isdisjoint(chain), "maven_repository_changed")
        stamps = _stamp(pom.lstat()), _stamp(jar.lstat())
        if os.name == "nt":
            root = self._root.resolve(strict=True)
            for path in (pom, jar):
                _require(path.resolve(strict=True).relative_to(root).parts == path.relative_to(self._root).parts)
        return chain, stamps

    def lookup(self, group: str, artifact: str, version: str) -> bytes:
        _require(_identity(group, artifact, version), "maven_invalid_identity")
        key = group, artifact, version
        _require(key in self._entries, "maven_package_missing")
        if key not in self._cache:
            # Even an unsuccessful lookup consumes a coordinate slot.
            _require(len(self._cache) < _MAX_PACKAGES, "maven_package_limit")
            self._cache[key] = None
        directory = self._root.joinpath(*group.split("."), artifact, version)
        pom, jar = (directory / f"{artifact}-{version}.{suffix}" for suffix in ("pom", "jar"))
        try:
            snapshot = self._snapshot(pom, jar)
            if cached := self._cache[key]:
                previous, data = cached
                _require(previous == snapshot, "maven_repository_changed")
                return data
            first, second = snapshot[1]
            size, length = first[2], second[2]
            _require(0 < size <= _MAX_POM and 0 < length <= _MAX_JAR
                     and size + length <= self._remaining, "maven_package_limit")
            self._remaining -= size + length
            expected_pom, expected_jar = self._entries[key]
            data = _read(pom, first)
            _require(hashlib.sha256(data).hexdigest() == expected_pom, "maven_pom_hash_mismatch")
            _require(self._snapshot(pom, jar) == snapshot, "maven_repository_changed")
            archive = _read(jar, second)
            _require(hashlib.sha256(archive).hexdigest() == expected_jar, "maven_jar_hash_mismatch")
            _require(archive.startswith(b"PK\x03\x04") and len(archive) > 4, "maven_invalid_jar")
            _require(self._snapshot(pom, jar) == snapshot, "maven_repository_changed")
            self._cache[key] = snapshot, data
            return data
        except _Rejected:
            raise
        except FileNotFoundError:
            raise _Rejected("maven_package_missing") from None
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise _Rejected("maven_unsafe_repository") from None
