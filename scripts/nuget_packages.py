"""Verify a small, external NuGet feed offline. Never extract or load an assembly."""
import base64
import hashlib
import io
import json
import os
import re
import stat
import struct
import zipfile
import zlib
from pathlib import Path

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from scripts import discovery, nuget_assets


_MIB = 1024 * 1024
_MAX_PACKAGES = 64
_MAX_ARCHIVE = 16 * _MIB
_MAX_EXPANDED = 32 * _MIB
_MAX_TOTAL = 128 * _MIB
_MAX_METADATA = 256 * 1024
_NUM = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"{_NUM}\.{_NUM}\.{_NUM}")
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", re.I | re.ASCII)
_NUSPEC = re.compile(r"http://schemas\.microsoft\.com/packaging/(?:2010/07|2011/08|2012/06|2013/01|2013/05)/nuspec\.xsd")
_CORE = re.compile(r"package/services/metadata/core-properties/[0-9a-fA-F]{32}\.psmdcp")
_END = struct.Struct("<4s4H2IH")
_LOCAL = struct.Struct("<4s5H3I2H")


class _Rejected(ValueError):
    """Fixed diagnostics only, including for errors inside untrusted documents."""


def _require(condition, reason="nuget_invalid_package"):
    if not condition:
        raise _Rejected(reason)


def valid_name(value) -> bool:
    return bool(isinstance(value, str) and 1 <= len(value) <= 100 and nuget_assets._ID.fullmatch(value)
                and not _DEVICE.fullmatch(value.partition(".")[0]))


def valid_version(value) -> bool:
    return bool(isinstance(value, str) and _VERSION.fullmatch(value))


def valid_sha512(value) -> bool:
    if not isinstance(value, str) or len(value) != 88:
        return False
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        return False
    return len(data) == 64 and base64.b64encode(data).decode("ascii") == value


def valid_spec(value) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        return False
    if valid_version(value) or value.startswith("[") and value.endswith("]") and valid_version(value[1:-1]):
        return True
    if value[0] not in "([" or value[-1] not in ")]" or value.count(",") != 1:
        return False
    low, high = (s.strip(" ") for s in value[1:-1].split(","))
    if not low:
        return value[0] == "(" and valid_version(high)
    if not high:
        return value[-1] == ")" and valid_version(low)
    if not valid_version(low) or not valid_version(high):
        return False
    return (tuple(map(int, low.split("."))) < tuple(map(int, high.split(".")))
            or low == high and value[0] == "[" and value[-1] == "]")


def _unique(pairs):
    data = dict(pairs)
    _require(len(data) == len(pairs), "nuget_invalid_manifest")
    return data


def _index(raw):
    reason = "nuget_invalid_manifest"
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError, OverflowError):
        raise _Rejected(reason) from None
    _require(isinstance(data, dict) and data.keys() == {"schema_version", "packages"}
             and type(data["schema_version"]) is int and data["schema_version"] == 1
             and isinstance(data["packages"], list) and 1 <= len(data["packages"]) <= _MAX_PACKAGES, reason)
    records = {}
    for row in data["packages"]:
        _require(isinstance(row, dict) and row.keys() == {"id", "version", "listed", "sha512"}
                 and row["listed"] is True and valid_name(row["id"]) and valid_version(row["version"])
                 and valid_sha512(row["sha512"]), reason)
        key = row["id"].lower(), row["version"]
        _require(key not in records, reason)
        records[key] = {field: row[field] for field in ("id", "version", "sha512")}
    return records


def _xml(data, reason):
    try:
        root = ElementTree.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (DefusedXmlException, ElementTree.ParseError, UnicodeError, LookupError, ValueError):
        raise _Rejected(reason) from None
    for count, item in enumerate(root.iter(), 1):
        _require(count <= 512 and len(item.attrib) <= 8 and not (item.tail or "").strip()
                 and (not len(item) or not (item.text or "").strip()), reason)
    return root


def _nuspec(raw, name, version):
    reason = "nuget_invalid_nuspec"
    root = _xml(raw, reason)
    ns = root.tag.removesuffix("package")
    _require(root.tag == ns + "package" and (not ns or ns.startswith("{") and ns.endswith("}")
                                            and _NUSPEC.fullmatch(ns[1:-1])), reason)
    for node in root.iter():
        _require(node.tag.startswith(ns), reason)
        node.tag = node.tag.removeprefix(ns)
    _require(not root.attrib and len(root) == 1 and root[0].tag == "metadata" and not root[0].attrib, reason)
    fields = {child.tag: child for child in root[0]}
    _require(len(fields) == len(root[0]) and fields.keys() >= {"id", "version", "authors", "description"}, reason)
    deps = fields.pop("dependencies", None)
    repo = fields.pop("repository", None)
    if repo is not None:
        _require(not len(repo) and not (repo.text or "").strip() and repo.get("type") == "git"
                 and repo.attrib.keys() <= {"type", "url", "branch", "commit"}, reason)
    _require(fields.keys() <= {"id", "version", "authors", "description", "title", "owners", "tags",
                               "copyright", "summary", "releaseNotes", "requireLicenseAcceptance"}
             and all(not len(node) and not node.attrib and (node.text or "").strip() for node in fields.values())
             and valid_name(fields["id"].text) and fields["id"].text.lower() == name
             and fields["version"].text == version
             and ("requireLicenseAcceptance" not in fields or fields["requireLicenseAcceptance"].text == "false"),
             reason)
    if deps is None:
        return {}
    _require(not deps.attrib and not (deps.text or "").strip() and len(deps) <= 1, reason)
    if not len(deps):
        return {}
    group = deps[0]
    _require(group.tag == "group" and group.attrib == {"targetFramework": "net8.0"}
             and not (group.text or "").strip() and len(group) < _MAX_PACKAGES, reason)
    seen, result = {name}, {}
    for dep in group:
        child, spec = dep.get("id"), dep.get("version")
        _require(dep.tag == "dependency" and not len(dep) and not (dep.text or "").strip()
                 and dep.attrib.keys() <= {"id", "version", "exclude"}
                 and dep.get("exclude") in (None, "Build,Analyzers")
                 and valid_name(child) and child.lower() not in seen and valid_spec(spec), reason)
        seen.add(child.lower())
        result[child] = spec
    return result


def _auxiliary(path, data, names):
    """OPC metadata is inert. Never follow a relationship or an XML reference."""
    root = _xml(data, "nuget_invalid_package")
    ns = "{http://schemas.openxmlformats.org/package/2006/"
    if path == "_rels/.rels":
        _require(root.tag == ns + "relationships}Relationships")
        for link in root:
            target = link.get("Target", "").removeprefix("/")
            _require(link.tag == ns + "relationships}Relationship" and not len(link)
                     and link.attrib.keys() == {"Id", "Type", "Target"} and target in names
                     and (target.lower().endswith(".nuspec") or _CORE.fullmatch(target)))
    elif path == "[Content_Types].xml":
        _require(root.tag == ns + "content-types}Types")
        for row in root:
            _require(not len(row) and row.get("ContentType") and (
                row.tag == ns + "content-types}Default" and row.attrib.keys() == {"ContentType", "Extension"}
                and re.fullmatch(r"[a-zA-Z0-9_]{1,32}", row.get("Extension"))
                or row.tag == ns + "content-types}Override" and row.attrib.keys() == {"ContentType", "PartName"}
                and row.get("PartName").removeprefix("/") in names))
    else:
        _require(_CORE.fullmatch(path) and root.tag == ns + "metadata/core-properties}coreProperties"
                 and all(not len(node) for node in root))


def _member(raw, item, end):
    """Check both ZIP headers and the full bounded stream, including its end."""
    name = item.filename
    flags = item.flag_bits
    method = item.compress_type
    _require(name == item.orig_filename and name.isascii() and len(name) <= 180
             and not item.volume and not item.extra and not item.comment and not item.reserved
             and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
             and not item.external_attr & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY | 8)
             and method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and not flags & ~0x80e
             and (method == zipfile.ZIP_DEFLATED or not flags & 6))
    _require(item.file_size <= min(_MAX_ARCHIVE, item.compress_size * 200), "nuget_package_limit")
    pos = item.header_offset
    signature, version, bits, compression, _, _, crc, packed, size, n, extra = _LOCAL.unpack_from(raw, pos)
    pos += _LOCAL.size
    expected = item.CRC, item.compress_size, item.file_size
    _require(signature == b"PK\x03\x04" and version == item.extract_version and bits == flags
             and compression == method and not extra and raw[pos:pos + n] == name.encode("ascii")
             and (crc, packed, size) == ((0, 0, 0) if flags & 8 else expected))
    pos += n
    stop = pos + item.compress_size
    if flags & 8:
        _require(raw[stop:end] == struct.pack("<4sIII", b"PK\x07\x08", *expected))
    else:
        _require(stop == end)
    data = raw[pos:stop]
    if method == zipfile.ZIP_DEFLATED:
        decoder = zlib.decompressobj(-15)
        data = decoder.decompress(data, item.file_size + 1)
        _require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail)
    _require(len(data) == item.file_size and zlib.crc32(data) == item.CRC)
    return data


def _package(raw, name, version, remaining):
    # Bound central directory allocation before ZipFile parses an untrusted ZIP.
    _require(len(raw) >= _END.size + 20 and not raw[-_END.size - 20:].startswith(b"PK\x06\x07"))
    signature, disk, first, count, entries, size, start, comment = _END.unpack_from(raw, len(raw) - _END.size)
    _require(signature == b"PK\x05\x06" and not disk and not first and not comment
             and entries == count and start + size == len(raw) - _END.size)
    _require(0 < count <= 128 and 0 < size <= _MAX_METADATA, "nuget_package_limit")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        items = sorted(archive.infolist(), key=lambda item: item.header_offset)
        _require(len(items) == count and start == archive.start_dir and not items[0].header_offset)
    expanded = sum(item.file_size for item in items)
    _require(expanded <= min(remaining, _MAX_EXPANDED), "nuget_package_limit")
    names = {item.filename for item in items}
    _require(len({path.lower() for path in names}) == count
             and sum(1 for path in names if _CORE.fullmatch(path)) <= 1)
    deps, placeholder, assemblies = None, False, 0
    for i, item in enumerate(items):
        path = item.filename
        if not path.startswith("lib/net8.0/"):
            _require(item.file_size <= _MAX_METADATA, "nuget_package_limit")
        data = _member(raw, item, items[i + 1].header_offset if i + 1 < count else start)
        if path.startswith("lib/net8.0/"):
            leaf = path.removeprefix("lib/net8.0/")
            if leaf == "_._":
                _require(not data)
                placeholder = True
            else:
                _require(leaf.endswith(".dll") and valid_name(leaf[:-4]) and data)
                assemblies += 1
        elif path.lower() == name + ".nuspec":
            deps = _nuspec(data, name, version)
        else:
            _require(path in {"_rels/.rels", "[Content_Types].xml"} or _CORE.fullmatch(path))
            _auxiliary(path, data, names)
    _require(deps is not None and placeholder != bool(assemblies))
    return deps, expanded


def _path(value):
    path = Path(value).absolute()
    _require(".." not in path.parts and not str(path).startswith(("\\\\", "//"))
             and str(path).isprintable() and not any(":" in part for part in path.parts[1:]), "nuget_unsafe_feed")
    return path


def _stamp(path, limit):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and not discovery.redirected(info) and info.st_nlink == 1,
             "nuget_unsafe_feed")
    _require(0 < info.st_size <= limit, "nuget_package_limit")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path, limit, stamp):
    discovery.check_path(path)
    _require(_stamp(path, limit) == stamp, "nuget_feed_changed")
    data = discovery.declaration_bytes(path, limit)
    discovery.check_path(path)
    _require(_stamp(path, limit) == stamp and len(data) == stamp[2], "nuget_feed_changed")
    return data


def _filename(key):
    return f"{key[0]}.{key[1]}.nupkg"


class Feed:
    """Validate all listed packages, then recheck the selected bytes at every lookup."""

    def __init__(self, directory: Path, manifest: Path, *, outside: tuple[Path, ...]):
        try:
            self._root, self._manifest = _path(directory), _path(manifest)
            self._outside = tuple(_path(path) for path in outside)
            self._location = self._locations()
            self._manifest_stamp = _stamp(self._manifest, _MAX_METADATA)
            raw = _read(self._manifest, _MAX_METADATA, self._manifest_stamp)
            self._digest = hashlib.sha256(raw).hexdigest()
            self._entries = _index(raw)
            self._files = self._listing()
            remaining = _MAX_TOTAL
            for key, row in self._entries.items():
                data = self._verified(key)
                try:
                    dependencies, size = _package(data, *key, remaining)
                except _Rejected:
                    raise
                except (ValueError, EOFError, OverflowError, NotImplementedError, struct.error,
                        zipfile.BadZipFile, zlib.error):
                    raise _Rejected("nuget_invalid_package") from None
                remaining -= size
                row["dependencies"] = dependencies
            self._confirm()
        except _Rejected:
            raise
        except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
            raise _Rejected("nuget_unsafe_feed") from None

    @property
    def info(self):
        return {"mode": "snapshot", "sha256": self._digest, "records": len(self._entries)}

    def _locations(self):
        for path in (self._root, self._manifest):
            discovery.check_path(path)
        directory, manifest = self._root.resolve(strict=True), self._manifest.resolve(strict=True)
        _require(directory.is_dir() and not manifest.is_relative_to(directory), "nuget_unsafe_feed")
        for path in self._outside:
            discovery.check_path(path, allow_missing=True)
            outside = path.resolve()
            _require(not (directory.is_relative_to(outside) or outside.is_relative_to(directory)
                          or manifest.is_relative_to(outside)), "nuget_unsafe_feed")
        return tuple((info.st_dev, info.st_ino) for info in (directory.lstat(), manifest.parent.lstat()))

    def _listing(self):
        expected = {_filename(key) for key in self._entries}
        files = {}
        with os.scandir(self._root) as contents:
            for entry in contents:
                _require(entry.name in expected and entry.name not in files, "nuget_unsafe_feed")
                files[entry.name] = _stamp(self._root / entry.name, _MAX_ARCHIVE)
        _require(files.keys() == expected, "nuget_package_missing")
        _require(sum(row[2] for row in files.values()) <= _MAX_TOTAL, "nuget_package_limit")
        return files

    def _confirm(self):
        _require(self._locations() == self._location and self._listing() == self._files, "nuget_feed_changed")
        raw = _read(self._manifest, _MAX_METADATA, self._manifest_stamp)
        _require(hashlib.sha256(raw).hexdigest() == self._digest, "nuget_feed_changed")

    def _verified(self, key):
        name = _filename(key)
        data = _read(self._root / name, _MAX_ARCHIVE, self._files[name])
        _require(base64.b64encode(hashlib.sha512(data).digest()).decode("ascii") == self._entries[key]["sha512"],
                 "nuget_package_hash_mismatch")
        return data

    def lookup(self, name: str, version: str) -> dict:
        _require(valid_name(name) and valid_version(version), "nuget_invalid_identity")
        key = name.lower(), version
        _require(key in self._entries, "nuget_package_missing")
        try:
            self._confirm()
            self._verified(key)
            self._confirm()
        except _Rejected:
            raise
        except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
            raise _Rejected("nuget_feed_changed") from None
        row = self._entries[key]
        return {**row, "dependencies": row["dependencies"].copy()}
