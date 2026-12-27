"""Verify an offline public Dart Pub release set without extracting or running any package."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import zlib

import yaml

from scripts import discovery, pub_lock
from scripts.ci_data import _unique
from scripts.pnpm_lock import _LockLoader


_MIB = 1 << 20
_ARCHIVE = 16 * _MIB
_EXPANDED = 32 * _MIB
_TOTAL = 128 * _MIB
_METADATA = 4 * _MIB
_FILES = 4096
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", re.ASCII | re.I)
_PART = re.compile(r"[A-Za-z0-9_.@+-]{1,128}")
_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_AMBIGUOUS = frozenset({"yes", "no", "on", "off"})
_TEXT = frozenset({"description", "homepage", "repository", "issue_tracker", "documentation"})


def _require(ok, reason="pub_invalid_package"):
    if not ok:
        raise ValueError(reason)


def valid_name(name):
    return bool(type(name) is str and pub_lock._NAME.fullmatch(name) and name not in pub_lock._RESERVED
                and name not in _AMBIGUOUS and not _DEVICE.fullmatch(name))


def valid_version(version):
    return bool(type(version) is str and _VERSION.fullmatch(version))


def _version(version):
    _require(valid_version(version), "pub_invalid_requirement")
    return tuple(map(int, version.split(".")))


def bounds(requirement):
    """Return a half-open interval of stable releases, or (exact, None) for a pin."""
    code = "pub_invalid_requirement"
    _require(type(requirement) is str and 0 < len(requirement) <= 128, code)
    if requirement.startswith("^"):
        start = _version(requirement[1:])
        major, minor, _ = start
        # Pub increments the minor component for every zero-major version, including 0.0.x.
        return start, (major + 1, 0, 0) if major else (0, minor + 1, 0)
    if requirement.startswith(">="):
        pair = requirement[2:].split(" <")
        _require(len(pair) == 2, code)
        lower, upper = _version(pair[0]), _version(pair[1])
        _require(lower < upper, code)
        return lower, upper
    return _version(requirement), None


def validate_requirement(requirement):
    bounds(requirement)


def satisfies(version, requirement):
    value = _version(version)
    lower, upper = bounds(requirement)
    return lower == value if upper is None else lower <= value < upper


class PubLoader(_LockLoader):
    """Keep the patch inputs in the common subset understood by Dart and PyYAML."""

    def __init__(self, stream):
        # PyYAML may turn a character inside a Dart comment into a new declaration.
        _require(not stream.startswith("\ufeff\ufeff") and not any(c in stream for c in "\x85\u2028\u2029"))
        super().__init__(stream)

    def compose_document(self):
        start = self.peek_event()
        _require(start.version is None and not start.tags)
        return super().compose_document()


class _ManifestLoader(PubLoader):
    """Retain the shared lock parser's bounds and reject implicitly typed scalar values."""
    yaml_implicit_resolvers = yaml.resolver.Resolver.yaml_implicit_resolvers

    def compose_node(self, parent, index):
        node = super().compose_node(parent, index)
        _require(self.node_count <= 512 and self.depth <= 2)
        if isinstance(node, yaml.ScalarNode):
            _require(node.tag == self.DEFAULT_SCALAR_TAG and node.style in (None, '"', "'")
                     and node.start_mark.line == node.end_mark.line and node.value.isprintable())
            if not isinstance(index, yaml.ScalarNode) or index.value not in _TEXT or self.depth != 1:
                # Preserve the literal spelling of identity, SDK and dependency fields.
                quote = node.style or ""
                _require(node.start_mark.buffer[node.start_mark.index:node.end_mark.index] == quote + node.value + quote)
        else:
            _require(isinstance(node, yaml.MappingNode))
        return node


def parse_manifest(raw: bytes, *, root: bool) -> dict:
    """Return only the fields used to construct fresh, inert native solver input."""
    try:
        _require(type(root) is bool and type(raw) is bytes and 0 < len(raw) <= 128 * 1024)
        data = yaml.load(raw.decode("utf-8"), Loader=_ManifestLoader)
        fields = {"name", "version", "environment", "dependencies", *_TEXT}
        if root:
            fields.add("publish_to")
        _require(type(data) is dict and data.keys() <= fields and data.get("publish_to", "none") == "none")
        _require(all(type(data[key]) is str for key in _TEXT.intersection(data)))
        name, environment = data["name"], data["environment"]
        version = data.get("version", "0.0.0") if root else data["version"]
        _require(valid_name(name) and valid_version(version))
        _require(type(environment) is dict and environment.keys() == {"sdk"})
        validate_requirement(environment["sdk"])
        dependencies = data.get("dependencies", {})
        _require(type(dependencies) is dict and len(dependencies) <= 128 and name not in dependencies)
        for key, spec in dependencies.items():
            _require(valid_name(key))
            validate_requirement(spec)
        return {"name": name, "version": version, "sdk": environment["sdk"], "dependencies": dependencies}
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, yaml.YAMLError):
        raise ValueError("pub_unsupported_manifest" if root else "pub_invalid_package") from None


def _index(raw):
    try:
        _require(sum(raw.count(c) for c in (b"{", b"[", b",")) <= 4096)
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        _require(type(data) is dict and data.keys() == {"schema", "registry", "packages"}
                 and type(data["schema"]) is int and data["schema"] == 1
                 and data["registry"] == "https://pub.dev"
                 and type(data["packages"]) is list and 1 <= len(data["packages"]) <= 256)
        digests = {}
        for row in data["packages"]:
            _require(type(row) is dict and row.keys() == {"name", "version", "sha256"})
            name, version, digest = row["name"], row["version"], row["sha256"]
            _require(valid_name(name) and valid_version(version) and type(digest) is str
                     and re.fullmatch(r"[a-f0-9]{64}", digest)
                     and digest not in digests.values() and (name, version) not in digests)
            digests[name, version] = digest
        return digests
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("pub_invalid_manifest") from None


def _member(name, directory, tree):
    """Track both explicit and implicit directories across case-sensitive and insensitive hosts."""
    parts = name.split("/")
    _require(len(parts) <= 24 and all(_PART.fullmatch(part) and not part.endswith(".")
             and not _DEVICE.fullmatch(part.partition(".")[0]) for part in parts))
    _require(parts[0].lower() not in ("bin", "hook", "hooks", "build.dart", ".dart_tool", ".pub-cache", ".packages",
                                     "pubspec_overrides.yaml", ".git"))
    _require(parts[0].lower() != "pubspec.yaml" or name == "pubspec.yaml" and not directory)
    if not directory:
        _require(not name.lower().endswith((".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".com")))
    for i in range(1, len(parts) + 1):
        prefix = "/".join(parts[:i])
        key = prefix.lower()
        folder, explicit = i < len(parts) or directory, i == len(parts)
        if key in tree:
            previous, is_dir, seen = tree[key]
            _require(folder and is_dir and previous == prefix and not (explicit and seen))
            explicit |= seen
        tree[key] = prefix, folder, explicit


def _pubspec(raw):
    """Walk plain USTAR headers, refusing link targets, name overrides and data after the end marker."""
    cursor, tree, spec = 0, {}, None
    _require(len(raw) % 512 == 0)
    for number in range(_FILES + 1):
        header = raw[cursor:cursor + 512]
        if not any(header):
            _require(len(raw) - cursor >= 1024 and not any(raw[cursor:]) and spec is not None)
            return spec
        _require(number < _FILES, "pub_package_limit")
        _require(header[257:265] == b"ustar\x0000" and header[156:157] in (b"0", b"5")
                 and not any(header[157:257]) and re.fullmatch(rb"[0-7]{11}\0", header[124:136])
                 and re.fullmatch(rb"[0-7]{7}\0", header[100:108]))
        for field in (header[:100], header[345:500]):
            _require(not any(field.partition(b"\0")[2]))
        item = tarfile.TarInfo.frombuf(header, "ascii", "strict")
        directory = item.isdir()
        _require(stat.S_IFMT(item.mode) in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                 and not item.mode & 0o7000 and (item.size == 0 if directory else not item.mode & 0o111))
        # TarInfo removes trailing slashes on directories. Only one slash is canonical.
        _require(not header[:100].partition(b"\0")[0].endswith(b"//"))
        _member(item.name, directory, tree)
        start = cursor + 512
        end = start + item.size
        cursor = (end + 511) // 512 * 512
        _require(cursor <= len(raw) and not any(raw[end:cursor]))
        if item.name == "pubspec.yaml":
            _require(0 < item.size <= 128 * 1024, "pub_package_limit")
            spec = raw[start:end]


def _archive(data, key, remaining, metadata):
    limit = min(_EXPANDED, remaining)
    _require(limit > 0, "pub_package_limit")
    try:
        decoder = zlib.decompressobj(31)
        raw = decoder.decompress(data, limit + 1)
        _require(len(raw) <= limit, "pub_package_limit")
        _require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail)
        spec = _pubspec(raw)
        _require(len(spec) <= metadata, "pub_package_limit")
        record = parse_manifest(spec, root=False)
        _require((record["name"], record["version"]) == key, "pub_release_mismatch")
        return record, len(raw), len(spec)
    except (zlib.error, tarfile.HeaderError, UnicodeError, IndexError, OverflowError, TypeError):
        raise ValueError("pub_invalid_package") from None


def _path(path):
    _require(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
             and not str(path).startswith(("\\", "//")) and str(path).isprintable()
             and not any(":" in part for part in path.parts[1:]), "pub_unsafe_feed")
    return path


def _stamp(path, limit):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and not discovery.redirected(info)
             and info.st_nlink == 1, "pub_unsafe_feed")
    _require(0 < info.st_size <= limit, "pub_package_limit")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path, stamp):
    _require(_stamp(path, stamp[2]) == stamp, "pub_feed_changed")
    data = discovery.declaration_bytes(path, stamp[2])
    discovery.check_path(path)
    _require(_stamp(path, stamp[2]) == stamp, "pub_feed_changed")
    return data


class Feed:
    """Pin one approval and its exact digest-addressed archive directory."""

    def __init__(self, archives: Path, manifest: Path, *, outside: tuple[Path, ...]):
        try:
            self._root, self._manifest = _path(archives), _path(manifest)
            self._outside = tuple(_path(p) for p in outside)
            self._location = self._locations()
            self._stamp = _stamp(manifest, _MIB)
            raw = _read(manifest, self._stamp)
            self._digest = hashlib.sha256(raw).hexdigest()
            self._digests = _index(raw)
            self._files = self._listing()
            self._records = {}
            remaining, metadata = _TOTAL, _METADATA
            for key, digest in self._digests.items():
                record, size, used = _archive(self._verified(digest), key, remaining, metadata)
                self._records[key] = dict(record, sha256=digest)
                remaining -= size
                metadata -= used
            self._confirm_inputs()
        except (OSError, ValueError, TypeError, RuntimeError, OverflowError) as exc:
            if type(exc) is ValueError and re.fullmatch("pub_[a-z_]{1,60}", str(exc)):
                raise
            raise ValueError("pub_unsafe_feed") from None

    @property
    def info(self):
        return {"source": "pub.dev", "mode": "snapshot", "sha256": self._digest}

    @property
    def digests(self):
        return self._digests.copy()

    def _locations(self):
        for path in (self._root, self._manifest):
            discovery.check_path(path)
        folder = self._root.resolve(strict=True)
        manifest = self._manifest.resolve(strict=True)
        _require(folder.is_dir() and not manifest.is_relative_to(folder), "pub_unsafe_feed")
        for path in self._outside:
            discovery.check_path(path, allow_missing=True)
            other = path.resolve()
            _require(not (folder.is_relative_to(other) or other.is_relative_to(folder)
                          or manifest.is_relative_to(other) or other.is_relative_to(manifest)), "pub_unsafe_feed")
        return tuple((s.st_dev, s.st_ino) for s in (folder.lstat(), manifest.parent.lstat()))

    def _listing(self):
        expected = {digest + ".tar.gz" for digest in self._digests.values()}
        files = {}
        with os.scandir(self._root) as contents:
            for item in contents:
                _require(item.name in expected and item.name not in files, "pub_unsafe_feed")
                files[item.name] = _stamp(self._root / item.name, _ARCHIVE)
        _require(files.keys() == expected, "pub_package_missing")
        _require(sum(row[2] for row in files.values()) <= _TOTAL, "pub_package_limit")
        return files

    def _verified(self, digest):
        name = digest + ".tar.gz"
        data = _read(self._root / name, self._files[name])
        _require(hashlib.sha256(data).hexdigest() == digest, "pub_package_hash_mismatch")
        return data

    def _confirm_inputs(self):
        _require(self._locations() == self._location and self._listing() == self._files
                 and hashlib.sha256(_read(self._manifest, self._stamp)).hexdigest() == self._digest,
                 "pub_feed_changed")

    def confirm(self):
        try:
            self._confirm_inputs()
            for digest in self._digests.values():
                self._verified(digest)
            self._confirm_inputs()
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise ValueError("pub_feed_changed") from None

    def lookup(self, name: str, version: str) -> dict:
        key = name, version
        _require(valid_name(name) and valid_version(version) and key in self._records, "pub_package_missing")
        try:
            self._verified(self._digests[key])
            self._confirm_inputs()
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise ValueError("pub_feed_changed") from None
        return deepcopy(self._records[key])
