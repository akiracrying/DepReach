"""Verify an approved RubyGems snapshot as inert metadata and bytes.

Accept version 4 specifications with the RubyGems document header, explicit
Ruby object shapes and plain or quoted names, operators and version strings.
Quote short versions such as "1.10" to preserve the exact constraint in Psych.
Only dependency types can use Ruby symbols. No Ruby object is instantiated.
"""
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

from scripts import discovery, ruby_inputs
from scripts.ci_data import _unique


_MIB = 1 << 20
_ARCHIVE = 16 * _MIB
_EXPANDED = 32 * _MIB
_TOTAL = 128 * _MIB
_NAME = re.compile(ruby_inputs._NAME)
_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_NUMERIC = re.compile(rf"{_NUMBER}(?:\.{_NUMBER}){{0,7}}")
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", re.I | re.ASCII)
_PART = re.compile(r"[A-Za-z0-9_.@+-]{1,128}")
_TAG = "!ruby/object:Gem::"
_TAGS = {_TAG + kind for kind in ("Specification", "Version", "Dependency", "Requirement")}
_FIELDS = {
    "name", "version", "platform", "authors", "bindir", "cert_chain", "date", "dependencies", "description",
    "email", "executables", "extensions", "extra_rdoc_files", "files", "homepage", "licenses", "metadata",
    "post_install_message", "rdoc_options", "require_paths", "required_ruby_version", "required_rubygems_version",
    "requirements", "rubygems_version", "signing_key", "specification_version", "summary", "test_files",
}


class _Rejected(ValueError):
    """Keep local paths, archive contents and parser diagnostics out of reports."""


def _require(ok, reason="gem_invalid_package"):
    if not ok:
        raise _Rejected(reason)


def _index(raw):
    error = "gem_invalid_manifest"
    try:
        _require(sum(raw.count(c) for c in (b"{", b"[", b",")) <= 4096, error)
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        _require(type(document) is dict and document.keys() == {"schema_version", "packages"}
                 and type(document["schema_version"]) is int and document["schema_version"] == 1
                 and type(document["packages"]) is list and 1 <= len(document["packages"]) <= 256, error)
        digests, names = {}, {}
        for item in document["packages"]:
            _require(type(item) is dict and item.keys() == {"name", "version", "sha256"}, error)
            name, version, digest = item["name"], item["version"], item["sha256"]
            _require(type(name) is str and _NAME.fullmatch(name)
                     and type(version) is str and _VERSION.fullmatch(version)
                     and type(digest) is str and re.fullmatch(r"[a-f0-9]{64}", digest)
                     and names.setdefault(name.lower(), name) == name
                     and digest not in digests.values() and (name, version) not in digests, error)
            digests[name, version] = digest
        return digests
    except (ValueError, RecursionError, OverflowError):
        raise _Rejected(error) from None


class _Loader(yaml.BaseLoader):
    """Compose a bounded syntax tree. Never construct objects from Ruby tags."""

    def __init__(self, stream):
        super().__init__(stream)
        self.depth = self.nodes = 0
        self.bound = {}

    def compose_node(self, parent, index):
        event = self.peek_event()
        start = self.nodes
        if isinstance(event, yaml.AliasEvent):
            # Psych reuses Gem::Version objects, requirement pairs and the
            # requirement mirrored in version_requirements. Charge each use
            # and never allow aliases to keys or an unfinished parent.
            _require(event.anchor in self.bound and index is not None)
            self.nodes += self.bound[event.anchor]
            _require(self.nodes <= 16000, "gem_package_limit")
            return super().compose_node(parent, index)
        self.nodes += 1
        _require(self.depth < 16 and self.nodes <= 16000, "gem_package_limit")
        _require(event.tag is None or isinstance(event, yaml.MappingStartEvent) and event.tag in _TAGS)
        self.depth += 1
        node = super().compose_node(parent, index)
        self.depth -= 1
        if isinstance(node, yaml.ScalarNode) and node.style is None and node.value.startswith(":"):
            _require(isinstance(parent, yaml.MappingNode) and parent.tag == _TAG + "Dependency"
                     and isinstance(index, yaml.ScalarNode) and index.value == "type"
                     and node.value in (":runtime", ":development"))
        if isinstance(node, yaml.MappingNode):
            names = set()
            for key, _ in node.value:
                _require(isinstance(key, yaml.ScalarNode) and key.value not in ("", "<<") and key.value not in names)
                names.add(key.value)
        if event.anchor:
            _require(re.fullmatch(r"[1-9][0-9]{0,3}", event.anchor))
            if node.tag == _TAG + "Version":
                _version(node)
            elif node.tag == _TAG + "Requirement":
                _requirement(node)
            else:
                _pair(node)
            self.bound[event.anchor] = self.nodes - start
        return node


def _map(node, kind=None):
    tag = _TAG + kind if kind else "tag:yaml.org,2002:map"
    _require(isinstance(node, yaml.MappingNode) and node.tag == tag)
    return {key.value: value for key, value in node.value}


def _list(node):
    _require(isinstance(node, yaml.SequenceNode))
    return node.value


def _text(node):
    _require(isinstance(node, yaml.ScalarNode))
    return node.value


def _literal(node):
    value = _text(node)
    _require(node.style in (None, '"', "'"))
    return value


def _name(node):
    value = _literal(node)
    _require(_NAME.fullmatch(value))
    # Psych can read plain scalar names as numbers, dates or booleans.
    if node.style is None:
        _require(value[0].isalpha() and value.lower() not in ("true", "false", "yes", "no", "on", "off", "null"))
    return value


def _version_string(node):
    value = _literal(node)
    # Unquoted integers and decimals are numbers in Psych. In particular,
    # converting a Float back to text can silently turn 1.10 into 1.1.
    _require(_NUMERIC.fullmatch(value) and (node.style is not None or value.count(".") >= 2))
    return value


def _version(node):
    data = _map(node, "Version")
    _require(data.keys() == {"version"})
    return _version_string(data["version"])


def _pair(node):
    op, version = _list(node)
    operator = _literal(op)
    _require(operator in {"~>", "=", "!=", "<", ">", "<=", ">="})
    return f"{operator} {_version(version)}"


def _requirement(node):
    data = _map(node, "Requirement")
    _require(data.keys() == {"requirements"})
    terms = _list(data["requirements"])
    _require(1 <= len(terms) <= 16)
    result = [_pair(pair) for pair in terms]
    _require(len(set(result)) == len(result))
    return ", ".join(result)


def _dependencies(node, name):
    dependencies = _list(node)
    _require(len(dependencies) <= 256)
    seen, required = {name.lower()}, {}
    for dependency in dependencies:
        row = _map(dependency, "Dependency")
        _require(row.keys() == {"name", "requirement", "type", "prerelease", "version_requirements"})
        child, kind = _name(row["name"]), _text(row["type"])
        _require(child.lower() not in seen and kind in (":runtime", ":development")
                 and row["type"].style is None and _text(row["prerelease"]) == "false"
                 and row["prerelease"].style is None)
        seen.add(child.lower())
        spec = _requirement(row["requirement"])
        _require(spec == _requirement(row["version_requirements"]))
        if kind == ":runtime":
            required[child] = spec
    return required


def _metadata(raw, key, files):
    _require(raw.startswith((b"--- !ruby/object:Gem::Specification\n", b"--- !ruby/object:Gem::Specification\r\n")))
    spec = _map(yaml.compose(raw.decode("utf-8"), Loader=_Loader), "Specification")
    name, version = key
    _require(spec.keys() <= _FIELDS and _name(spec["name"]) == name and _version(spec["version"]) == version
             and _literal(spec["platform"]) == "ruby" and _text(spec["specification_version"]) == "4"
             and spec["specification_version"].style is None
             and _text(spec["bindir"]) == "bin" and [_text(v) for v in _list(spec["require_paths"])] == ["lib"]
             and not _list(spec["executables"]) and not _list(spec["extensions"])
             and not _list(spec["requirements"]) and not _list(spec["cert_chain"]))
    for field in ("signing_key", "post_install_message"):
        _require(field not in spec or not _text(spec[field]))
    if "rubygems_version" in spec:
        _version_string(spec["rubygems_version"])
    for field in ("date", "description", "homepage", "summary"):
        if field in spec:
            _text(spec[field])
    for field in ("authors", "email", "licenses", "rdoc_options"):
        if field in spec:
            if field == "email" and isinstance(spec[field], yaml.ScalarNode):
                continue
            for value in _list(spec[field]):
                _text(value)
    for field in ("test_files", "extra_rdoc_files"):
        if field in spec:
            _require(all(_text(value) in files for value in _list(spec[field])))
    if "metadata" in spec:
        for value in _map(spec["metadata"]).values():
            _text(value)
    _require(sorted(_text(v) for v in _list(spec["files"])) == sorted(files))
    return {"name": name, "version": version, "require": _dependencies(spec["dependencies"], name),
            "ruby": _requirement(spec["required_ruby_version"]),
            "rubygems": _requirement(spec["required_rubygems_version"])}


def _inflate(data, limit):
    _require(limit > 0, "gem_package_limit")
    decoder = zlib.decompressobj(31)
    raw = decoder.decompress(data, limit + 1)
    _require(len(raw) <= limit, "gem_package_limit")
    _require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail)
    return raw


def _safe_path(name, tree):
    parts = name.split("/")
    _require(len(parts) <= 24 and all(_PART.fullmatch(part) and not part.endswith(".")
             and part.lower() != ".git" and not _DEVICE.fullmatch(part.partition(".")[0]) for part in parts))
    # A name must stay unambiguous on case-insensitive hosts too.
    prefix = ""
    for part in parts[:-1]:
        prefix += part + "/"
        _require(tree.setdefault(prefix[:-1].lower(), prefix) == prefix)
    _require(name.lower() not in tree)
    tree[name.lower()] = None


def _tar(raw, limit):
    """Read plain USTAR entries without expansion, extraction or name overrides."""
    cursor, tree, entries = 0, {}, {}
    _require(len(raw) % 512 == 0)
    while True:
        header = raw[cursor:cursor + 512]
        if not any(header):
            _require(len(raw) - cursor >= 1024 and not any(raw[cursor:]) and entries)
            return entries
        _require(len(entries) < limit, "gem_package_limit")
        _require(header[257:265] == b"ustar\x0000" and header[156:157] == b"0" and not any(header[157:257])
                 and re.fullmatch(rb"[0-7]{11}\0", header[124:136])
                 and re.fullmatch(rb"[0-7]{7}\0", header[100:108]))
        for field in (header[:100], header[345:500]):
            _require(not any(field.partition(b"\0")[2]))
        item = tarfile.TarInfo.frombuf(header, "ascii", "strict")
        _require(stat.S_IFMT(item.mode) in (0, stat.S_IFREG) and not item.mode & 0o7111)
        _safe_path(item.name, tree)
        start = cursor + 512
        end = start + item.size
        cursor = (end + 511) // 512 * 512
        _require(cursor <= len(raw) and not any(raw[end:cursor]))
        entries[item.name] = raw[start:end]


def _archive(raw, key, remaining, metadata_budget):
    entries = _tar(raw, 3)
    _require(entries.keys() == {"metadata.gz", "data.tar.gz", "checksums.yaml.gz"})
    checksums = _inflate(entries.pop("checksums.yaml.gz"), 4096)
    _require(checksums.startswith((b"---\n", b"---\r\n")))
    hashes = _map(yaml.compose(checksums.decode("utf-8"), Loader=_Loader))
    _require(hashes.keys() == {"SHA256", "SHA512"})
    for algorithm, node in hashes.items():
        expected = {path: hashlib.new(algorithm.lower(), payload).hexdigest() for path, payload in entries.items()}
        _require({path: _text(value) for path, value in _map(node).items()} == expected)
    budget = min(_EXPANDED, remaining) - len(checksums)
    metadata = _inflate(entries["metadata.gz"], min(256 * 1024, metadata_budget, budget))
    data = _inflate(entries["data.tar.gz"], budget - len(metadata))
    files = _tar(data, 4096)
    for name, body in files.items():
        path = name.lower()
        basename = path.rsplit("/", 1)[-1].split(".", 1)[0]
        _require(not path.startswith(("bin/", "exe/")) and not body.startswith(b"#!")
                 and basename not in ("rubygems_plugin", "bundler_plugin")
                 and not path.endswith((".so", ".dll", ".bundle", ".dylib", ".exe", ".jar", ".bat", ".cmd", ".com"))
                 and len(body) <= 8 * _MIB and b"\0" not in body)
    return _metadata(metadata, key, files), len(checksums) + len(metadata) + len(data), len(metadata)


def _absolute(path):
    _require(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
             and not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
             and not any(":" in part for part in path.parts[1:]), "gem_unsafe_feed")
    return path


def _stamp(path, limit):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and not discovery.redirected(info)
             and info.st_nlink == 1, "gem_unsafe_feed")
    _require(0 < info.st_size <= limit, "gem_package_limit")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path, stamp):
    _require(_stamp(path, stamp[2]) == stamp, "gem_feed_changed")
    raw = discovery.declaration_bytes(path, stamp[2])
    discovery.check_path(path)
    _require(_stamp(path, stamp[2]) == stamp and len(raw) == stamp[2], "gem_feed_changed")
    return raw


class Feed:
    """Bind all approved releases to one exact, independently protected package directory."""

    def __init__(self, archives: Path, manifest: Path, *, outside: tuple[Path, ...]):
        try:
            self._root, self._manifest = _absolute(archives), _absolute(manifest)
            self._outside = tuple(_absolute(path) for path in outside)
            self._location = self._locations()
            self._stamp = _stamp(manifest, _MIB)
            raw = _read(manifest, self._stamp)
            self._digest = hashlib.sha256(raw).hexdigest()
            self._digests = _index(raw)
            self._files = self._listing()
            self._records = {}
            remaining, metadata_budget = _TOTAL, 4 * _MIB
            for key in self._digests:
                try:
                    record, size, metadata = _archive(self._verified(key), key, remaining, metadata_budget)
                except _Rejected:
                    raise
                except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError, RecursionError,
                        tarfile.HeaderError, zlib.error, yaml.YAMLError):
                    raise _Rejected("gem_invalid_package") from None
                self._records[key] = record
                remaining -= size
                metadata_budget -= metadata
            self._confirm_inputs()
        except _Rejected:
            raise
        except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
            raise _Rejected("gem_unsafe_feed") from None

    @property
    def info(self):
        return {"source": "rubygems", "mode": "snapshot", "sha256": self._digest}

    @property
    def digests(self):
        return self._digests.copy()

    def _locations(self):
        for path in (self._root, self._manifest):
            discovery.check_path(path)
        folder = self._root.resolve(strict=True)
        manifest = self._manifest.resolve(strict=True)
        _require(folder.is_dir() and not manifest.is_relative_to(folder), "gem_unsafe_feed")
        for path in self._outside:
            discovery.check_path(path, allow_missing=True)
            other = path.resolve()
            _require(not (folder.is_relative_to(other) or other.is_relative_to(folder)
                          or manifest.is_relative_to(other) or other.is_relative_to(manifest)), "gem_unsafe_feed")
        return tuple((s.st_dev, s.st_ino) for s in (folder.lstat(), manifest.parent.lstat()))

    def _listing(self):
        expected = {digest + ".gem" for digest in self._digests.values()}
        files = {}
        with os.scandir(self._root) as contents:
            for item in contents:
                _require(item.name in expected and item.name not in files, "gem_unsafe_feed")
                files[item.name] = _stamp(self._root / item.name, _ARCHIVE)
        _require(files.keys() == expected, "gem_package_missing")
        _require(sum(row[2] for row in files.values()) <= _TOTAL, "gem_package_limit")
        return files

    def _verified(self, key):
        digest = self._digests[key]
        name = digest + ".gem"
        data = _read(self._root / name, self._files[name])
        _require(hashlib.sha256(data).hexdigest() == digest, "gem_package_hash_mismatch")
        return data

    def _confirm_inputs(self):
        _require(self._locations() == self._location and self._listing() == self._files
                 and hashlib.sha256(_read(self._manifest, self._stamp)).hexdigest() == self._digest,
                 "gem_feed_changed")

    def confirm(self):
        try:
            for key in self._records:
                self._verified(key)
            self._confirm_inputs()
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise _Rejected("gem_feed_changed") from None

    def lookup(self, name: str, version: str) -> dict:
        key = name, version
        _require(type(name) is str and type(version) is str and key in self._records, "gem_package_missing")
        try:
            self._verified(key)
            self._confirm_inputs()
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise _Rejected("gem_feed_changed") from None
        return deepcopy(self._records[key])
