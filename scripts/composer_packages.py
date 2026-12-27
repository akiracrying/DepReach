"""Verify an approved Packagist snapshot and local ZIPs without installing packages."""
from copy import deepcopy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import zipfile
import zlib

from scripts import composer_graph, discovery


_MIB = 1 << 20
_MANIFEST = 4 * _MIB
_ARCHIVE = 16 * _MIB
_TOTAL = 128 * _MIB
_EXPANDED = 32 * _MIB
_END = struct.Struct("<4s4H2IH")
_LOCAL = struct.Struct("<4s5H3I2H")
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", re.I | re.ASCII)
_PART = re.compile(r"[A-Za-z0-9_.@+-]{1,128}")
_PREFIX = re.compile(r"(?:[a-zA-Z_][a-zA-Z0-9_]*\\)+")
_FIELDS = composer_graph._PACKAGE_KEYS - {"abandoned", "bin"}
_JSON_FIELDS = _FIELDS - {"source", "dist", "notification-url"}


class _Rejected(ValueError):
    """Only these fixed diagnostics may cross the feed boundary."""


def _require(ok, reason="composer_invalid_package"):
    if not ok:
        raise _Rejected(reason)


def _part(value):
    return (_PART.fullmatch(value) and not value.endswith(".") and value.lower() != ".git"
            and not _DEVICE.fullmatch(value.partition(".")[0]))


def _autoload(data):
    _require(type(data) is dict and data.keys() <= {"psr-4"})
    prefixes = data.get("psr-4", {})
    _require(type(prefixes) is dict)
    for prefix, paths in prefixes.items():
        _require(len(prefix) <= 255 and _PREFIX.fullmatch(prefix))
        if type(paths) is str:
            paths = [paths]
        _require(type(paths) is list and 0 < len(paths) <= 64)
        for path in paths:
            _require(type(path) is str and 0 < len(path) <= 255
                     and all(_part(part) for part in path.removesuffix("/").split("/")))


def _strings(items):
    return type(items) is list and all(type(value) is str for value in items)


def _contact(row, allowed):
    _require(type(row) is dict and row.keys() <= allowed)
    for key, value in row.items():
        _require(type(value) is str)
        if key == "email":
            _require(re.fullmatch(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value))
        elif key not in {"name", "role", "type"}:
            _require(re.fullmatch(r"https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._~+/#-]*)?", value))


def _details(data):
    """Constrain optional fields omitted from the anonymous solver projection."""
    for field in ("description", "readme", "time"):
        _require(type(data.get(field, "")) is str)
    for field in ("license", "_comment"):
        value = data.get(field, "")
        _require(type(value) is str or _strings(value))
    _require(_strings(data.get("keywords", [])))
    suggestions = data.get("suggest", {})
    _require(type(suggestions) is dict and all(type(v) is str for v in suggestions.values()))
    if "homepage" in data:
        _contact({"homepage": data["homepage"]}, {"homepage"})
    _contact(data.get("support", {}), {"email", "issues", "forum", "wiki", "irc", "chat",
                                      "source", "docs", "rss", "security"})
    for field, keys in (("authors", {"name", "email", "homepage", "role"}), ("funding", {"type", "url"})):
        items = data.get(field, [])
        _require(type(items) is list)
        for item in items:
            _contact(item, keys)
            _require(bool(item.get("name")) if field == "authors" else bool(item.get("type") and item.get("url")))
    for field in ("autoload", "autoload-dev"):
        _autoload(data.get(field, {}))


def check_project(data, lock):
    _require("bin" not in data and ("name" not in data or data["name"] == composer_graph._name(data["name"]))
             and data.get("$schema", "https://getcomposer.org/schema.json") == "https://getcomposer.org/schema.json"
             and "packages-dev" in lock and _strings(lock.get("_readme", []))
             and type(lock.get("plugin-api-version", "")) is str, "composer_invalid_manifest")
    _details(data)


def _package(package):
    _require(package.keys() <= _FIELDS and package.get("type") == "library"
             and "source" in package and "dist" in package)
    name = composer_graph._name(package.get("name"))
    _require(name == package["name"] and all(_part(part) for part in name.split("/")))
    composer_graph._origin(package, name)
    composer_graph._version(package.get("version"))
    if "notification-url" in package:
        _require(package["notification-url"] == "https://packagist.org/downloads/")
    for field in ("require", "require-dev"):
        links = package.get(field, {})
        normalized, platform = composer_graph._links(links)
        _require(not platform and links == normalized and name not in links)
        for constraint in links.values():
            # Validate the syntax here. The selected graph checks actual versions.
            composer_graph._satisfies((0, 0, 0), constraint)
    _details(package)
    return name, package["version"].removeprefix("v")


def _index(raw):
    reason = "composer_invalid_manifest"
    try:
        _require(sum(raw.count(c) for c in (b"{", b"[", b",")) <= 100_000, reason)
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=composer_graph._unique)
        _require(type(data) is dict and data.keys() == {"schema", "packages"}
                 and type(data["schema"]) is int and data["schema"] == 1
                 and type(data["packages"]) is list and 1 <= len(data["packages"]) <= 256, reason)
        records, digests = {}, {}
        for item in data["packages"]:
            _require(type(item) is dict and item.keys() == {"package", "sha256"}, reason)
            digest = item["sha256"]
            _require(type(digest) is str and re.fullmatch(r"[a-f0-9]{64}", digest)
                     and digest not in digests.values(), reason)
            package = composer_graph._parse(json.dumps(item["package"]).encode())
            key = _package(package)
            _require(key not in records, reason)
            records[key], digests[key] = package, digest
        return records, digests
    except (ValueError, RecursionError, OverflowError):
        raise _Rejected(reason) from None


def _metadata(raw, package):
    doc = composer_graph._parse(raw)
    _require(doc.keys() <= _JSON_FIELDS and doc.get("name") == package["name"]
             and doc.get("type", "library") == "library")
    _details(doc)
    if "version" in doc:
        _require(composer_graph._version(doc["version"]) == composer_graph._version(package["version"]))
    for field in ("require", "require-dev", "autoload", "autoload-dev"):
        _require(doc.get(field, {}) == package.get(field, {}))


def _extra(raw):
    # Git ZIPs may carry a timestamp. Reject alternate names and ZIP64 overrides.
    if raw:
        key, size = struct.unpack_from("<HH", raw)
        _require(key == 0x5455 and size in (1, 5, 9, 13) and len(raw) == size + 4)


def _member(item, names, tree):
    name = item.orig_filename
    directory = item.is_dir()
    _require(name == item.filename and len(name) <= 512 and not item.volume and not item.comment
             and not item.reserved and not item.flag_bits & ~0x80e
             and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
             and (item.compress_type == zipfile.ZIP_DEFLATED or not item.flag_bits & 6)
             and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFDIR if directory else stat.S_IFREG)
             and not item.external_attr & (stat.FILE_ATTRIBUTE_REPARSE_POINT | 8)
             and (directory or not item.external_attr & stat.FILE_ATTRIBUTE_DIRECTORY))
    _extra(item.extra)
    parts = name.removesuffix("/").split("/")
    _require(len(parts) <= 32 and all(_part(part) for part in parts) and (directory or len(parts) > 1))
    # Include implied directories so a file cannot shadow a parent on another OS.
    parent = ""
    for index, part in enumerate(parts):
        path = parent + part
        key = path.lower()
        child = path if directory or index < len(parts) - 1 else None
        _require(tree.setdefault(key, child) == child)
        parent = path + "/"
    _require(key not in names)
    names.add(key)
    limit = 0 if directory else _MIB if parts[-1] == "composer.json" else 8 * _MIB
    _require(item.file_size <= limit and item.file_size <= item.compress_size * 200, "composer_package_limit")
    return parts


def _body(stream, item):
    """Consume the complete local member. ZipFile.read can stop at a declared prefix."""
    _require(stream.tell() == item.header_offset)
    sig, version, flags, method, _, _, crc, packed, size, n, extra = _LOCAL.unpack(stream.read(_LOCAL.size))
    _require(sig == b"PK\x03\x04" and version == item.extract_version and flags == item.flag_bits
             and method == item.compress_type and stream.read(n) == item.filename.encode("ascii"))
    _extra(stream.read(extra))
    expected = item.CRC, item.compress_size, item.file_size
    _require((crc, packed, size) == ((0, 0, 0) if flags & 8 else expected))
    raw = stream.read(item.compress_size)
    _require(len(raw) == item.compress_size)
    if method == zipfile.ZIP_DEFLATED:
        decoder = zlib.decompressobj(-15)
        raw = decoder.decompress(raw, item.file_size + 1)
        _require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail)
    _require(len(raw) == item.file_size and zlib.crc32(raw) == item.CRC)
    if flags & 8:
        _require(stream.read(16) == struct.pack("<4sIII", b"PK\x07\x08", *expected))
    return raw


def _archive(raw, package, remaining):
    ref = package["source"]["reference"].encode("ascii")
    end = len(raw) - _END.size
    if raw.endswith(ref):
        end -= len(ref)
    _require(end >= 20 and raw[end - 20:end - 16] != b"PK\x06\x07")
    sig, disk, first, count, entries, size, start, comment = _END.unpack_from(raw, end)
    _require(sig == b"PK\x05\x06" and not disk and not first and count == entries
             and start + size == end and end + _END.size + comment == len(raw))
    _require(0 < count <= 4096 and 0 < size <= _MIB, "composer_package_limit")
    stream = io.BytesIO(raw)
    with zipfile.ZipFile(stream) as archive:
        _require(archive.start_dir == start and len(archive.infolist()) == count)
        items = sorted(archive.infolist(), key=lambda item: item.header_offset)
    expanded = sum(item.file_size for item in items)
    _require(expanded <= min(remaining, _EXPANDED), "composer_package_limit")
    names, tree, root, found = set(), {}, None, False
    stream.seek(0)
    for item in items:
        parts = _member(item, names, tree)
        root = root or parts[0]
        _require(root == parts[0])
        body = _body(stream, item)
        if parts[-1].lower() == "composer.json":
            _require(not item.is_dir() and len(parts) == 2 and parts[1] == "composer.json")
            _metadata(body, package)
            found = True
    _require(found and stream.tell() == start)
    # A GitHub-style wrapper may carry an abbreviated source revision. It
    # cannot authenticate the release, but it must not contradict the receipt.
    prefix, _, suffix = root.rpartition("-")
    if prefix and re.fullmatch(r"[a-fA-F0-9]{7,40}", suffix):
        _require(prefix == package["name"].replace("/", "-") and ref.startswith(suffix.encode("ascii")))
    return expanded


def _absolute(path):
    _require(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
             and not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
             and not any(":" in part for part in path.parts[1:]), "composer_unsafe_feed")
    return path


def _stamp(path, limit):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and not discovery.redirected(info)
             and info.st_nlink == 1, "composer_unsafe_feed")
    _require(0 < info.st_size <= limit, "composer_package_limit")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path, stamp):
    discovery.check_path(path)
    _require(_stamp(path, stamp[2]) == stamp, "composer_feed_changed")
    raw = discovery.declaration_bytes(path, stamp[2])
    discovery.check_path(path)
    _require(_stamp(path, stamp[2]) == stamp and len(raw) == stamp[2], "composer_feed_changed")
    return raw


class Feed:
    """Bind the whole approved release set to one external directory of ZIPs."""

    def __init__(self, archives: Path, manifest: Path, *, outside: tuple[Path, ...]):
        try:
            self._root, self._manifest = _absolute(archives), _absolute(manifest)
            self._outside = tuple(_absolute(path) for path in outside)
            self._location = self._locations()
            self._stamp = _stamp(manifest, _MANIFEST)
            raw = _read(manifest, self._stamp)
            self._digest = hashlib.sha256(raw).hexdigest()
            self._records, self._digests = _index(raw)
            self._files = self._listing()
            remaining = _TOTAL
            for key, package in self._records.items():
                try:
                    remaining -= _archive(self._verified(key), package, remaining)
                except _Rejected:
                    raise
                except (ValueError, EOFError, OverflowError, NotImplementedError, struct.error,
                        zipfile.BadZipFile, zlib.error):
                    raise _Rejected("composer_invalid_package") from None
            self._confirm_inputs()
        except _Rejected:
            raise
        except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
            raise _Rejected("composer_unsafe_feed") from None

    @property
    def info(self):
        return {"source": "packagist", "mode": "snapshot", "sha256": self._digest}

    @property
    def digests(self):
        return self._digests.copy()

    def _locations(self):
        for path in (self._root, self._manifest):
            discovery.check_path(path)
        folder = self._root.resolve(strict=True)
        manifest = self._manifest.resolve(strict=True)
        _require(folder.is_dir() and not manifest.is_relative_to(folder), "composer_unsafe_feed")
        for path in self._outside:
            discovery.check_path(path, allow_missing=True)
            other = path.resolve()
            _require(not (folder.is_relative_to(other) or other.is_relative_to(folder)
                          or manifest.is_relative_to(other) or other.is_relative_to(manifest)),
                     "composer_unsafe_feed")
        return tuple((s.st_dev, s.st_ino) for s in (folder.lstat(), manifest.parent.lstat()))

    def _listing(self):
        expected = {digest + ".zip" for digest in self._digests.values()}
        files = {}
        with os.scandir(self._root) as contents:
            for item in contents:
                _require(item.name in expected and item.name not in files, "composer_unsafe_feed")
                files[item.name] = _stamp(self._root / item.name, _ARCHIVE)
        _require(files.keys() == expected, "composer_package_missing")
        _require(sum(row[2] for row in files.values()) <= _TOTAL, "composer_package_limit")
        return files

    def _verified(self, key):
        digest = self._digests[key]
        name = digest + ".zip"
        data = _read(self._root / name, self._files[name])
        _require(hashlib.sha256(data).hexdigest() == digest, "composer_package_hash_mismatch")
        return data

    def _confirm_inputs(self):
        _require(self._locations() == self._location and self._listing() == self._files,
                 "composer_feed_changed")
        raw = _read(self._manifest, self._stamp)
        _require(hashlib.sha256(raw).hexdigest() == self._digest, "composer_feed_changed")

    def confirm(self):
        try:
            for key in self._records:
                self._verified(key)
            self._confirm_inputs()
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise _Rejected("composer_feed_changed") from None

    def lookup(self, name: str, version: str) -> dict:
        key = name, version
        _require(type(name) is str and type(version) is str and key in self._records, "composer_package_missing")
        try:
            self._verified(key)
            self._confirm_inputs()
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise _Rejected("composer_feed_changed") from None
        return deepcopy(self._records[key])
