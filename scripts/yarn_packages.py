"""Verify approved npm archives for Yarn Classic without extracting or running package code."""
import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import zlib

from scripts import discovery
from scripts.checked_modules import _MAGIC, _NATIVE
from scripts.ci_data import _unique
from scripts.npm_fix import _safe_part


_MIB = 1 << 20
_ARCHIVE = 16 * _MIB
_EXPANDED = 32 * _MIB
_TOTAL = 128 * _MIB
_METADATA = 4 * _MIB
_PACKAGE_JSON = 128 * 1024
_FILES = 4096
_NAME = re.compile(r"[a-z][a-z0-9-]{0,62}")
_NUMBER = r"(?:0|[1-9][0-9]{0,5})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_UNSAFE_KEYS = {"__proto__", "prototype", "constructor"}
_TEXT = {"description", "homepage", "license", "main", "module", "type", "types", "typings", "gitHead"}
_INERT = {"author", "bugs", "contributors", "funding", "keywords", "repository", "files", "exports",
          "imports", "browser", "sideEffects", "typesVersions"}
_FORBIDDEN = {"node_modules", ".git", ".bin", "npm-shrinkwrap.json", "package-lock.json", "yarn.lock",
              "pnpm-lock.yaml", "bun.lock", "bun.lockb", "bunfig.toml"}


def _require(ok, reason="yarn_invalid_package"):
    if not ok:
        raise ValueError(reason)


def valid_name(name):
    return bool(type(name) is str and _NAME.fullmatch(name) and _safe_part(name)
                and name not in _UNSAFE_KEYS and name not in ("true", "false"))


def valid_version(version):
    return bool(type(version) is str and _VERSION.fullmatch(version))


def valid_range(spec):
    return type(spec) is str and valid_version(spec[1:] if spec.startswith(("^", "~")) else spec)


def _json(raw):
    """Bound even ignored metadata and reject ambiguous JavaScript object keys at any depth."""
    _require(sum(raw.count(c) for c in (b"{", b"[", b",")) <= 4096)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    _require(type(data) is dict)
    pending = [(data, 0)]
    while pending:
        item, depth = pending.pop()
        _require(depth <= 16)
        if type(item) is dict:
            _require(_UNSAFE_KEYS.isdisjoint(item))
            pending.extend((key, depth + 1) for key in item)
            pending.extend((value, depth + 1) for value in item.values())
        elif type(item) is list:
            pending.extend((value, depth + 1) for value in item)
        elif type(item) is str:
            item.encode("utf-8")
            _require("\0" not in item)
        else:
            _require(item is None or type(item) is bool)
    return data


def _check_urls(data):
    # Yarn normalizes these fields even during a frozen offline install.
    # Keep a literal subset that needs no shorthand or authority parsing.
    target = r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?:/[a-zA-Z0-9._~/#-]*)?"
    if "homepage" in data:
        _require(re.fullmatch(r"https?://" + target, data["homepage"]))
    if "repository" in data:
        repo = data["repository"]
        if type(repo) is dict:
            _require(repo.keys() <= {"type", "url", "directory"} and repo.get("type", "git") == "git"
                     and type(repo.get("directory", "")) is str)
            repo = repo.get("url")
        _require(type(repo) is str and re.fullmatch(r"(?:(?:git\+)?https?://)?" + target, repo))


def parse_manifest(raw: bytes, *, root: bool) -> dict:
    """Project only the unambiguous production dependencies used in both resolutions."""
    try:
        _require(type(root) is bool and type(raw) is bytes and 0 < len(raw) <= _PACKAGE_JSON)
        data = _json(raw)
        fields = {"name", "version", "dependencies", "scripts", "private", *_TEXT, *_INERT}
        if root:
            fields.add("packageManager")
            _require(data.get("packageManager", "yarn@1.22.22") == "yarn@1.22.22")
        else:
            fields.add("devDependencies")
            development = data.get("devDependencies", {})
            _require(type(development) is dict and all(type(s) is str for s in development.values()))
        _require(data.keys() <= fields and all(type(data[k]) is str for k in _TEXT.intersection(data)))
        _check_urls(data)
        _require(type(data.get("private", False)) is bool and (root or not data.get("private")))
        scripts = data.get("scripts", {})
        _require(type(scripts) is dict and scripts.keys() <= {"test", "build"}
                 and all(type(s) is str for s in scripts.values()))
        name, version = data["name"], data["version"]
        _require(valid_name(name) and valid_version(version))
        deps = data.get("dependencies", {})
        _require(type(deps) is dict and len(deps) <= 128 and (not root or deps) and name not in deps)
        _require(all(valid_name(dep) and valid_range(spec) for dep, spec in deps.items()))
        return {"name": name, "version": version, "dependencies": deps}
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        raise ValueError("yarn_unsupported_manifest" if root else "yarn_invalid_package") from None


def _index(raw):
    try:
        _require(sum(raw.count(c) for c in (b"{", b"[", b",")) <= 4096)
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        _require(type(data) is dict and data.keys() == {"format", "schema_version", "registry", "releases"}
                 and data["format"] == "depreach.yarn.releases"
                 and type(data["schema_version"]) is int and data["schema_version"] == 1
                 and data["registry"] == "https://registry.npmjs.org"
                 and type(data["releases"]) is list and 1 <= len(data["releases"]) <= 129)
        digests = {}
        for row in data["releases"]:
            _require(type(row) is dict and row.keys() == {"name", "version", "sha256"})
            name, version, digest = row["name"], row["version"], row["sha256"]
            _require(valid_name(name) and valid_version(version) and type(digest) is str
                     and re.fullmatch(r"[a-f0-9]{64}", digest)
                     and digest not in digests.values() and (name, version) not in digests)
            digests[name, version] = digest
        return digests
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("yarn_invalid_manifest") from None


def _member(name, directory, tree):
    """Check all path prefixes for collisions, including implicit parent directories."""
    parts = name.split("/")
    _require(parts[0] == "package" and (len(parts) > 1 or directory) and len(parts) <= 33)
    for i, part in enumerate(parts, 1):
        lower = part.lower()
        _require(_safe_part(part) and not lower.startswith((" ", ".npm", ".yarn", ".pnpm", ".pnp"))
                 and lower not in _FORBIDDEN)
        _require(lower != "package.json" or name == "package/package.json" and not directory)
        prefix = "/".join(parts[:i])
        key = prefix.lower()
        folder, explicit = i < len(parts) or directory, i == len(parts)
        if key in tree:
            previous, is_dir, seen = tree[key]
            _require(folder and is_dir and previous == prefix and not (explicit and seen))
            explicit |= seen
        tree[key] = prefix, folder, explicit


def _octal(field):
    # USTAR writers use different NUL/space terminators, including Yarn's space then NUL.
    return re.fullmatch(rb"[0-7]+(?:\0 | \0| |\0)", field)


def _manifest(raw):
    """Read plain USTAR records with no links, alternate paths or data after the end marker."""
    _require(len(raw) % 512 == 0)
    cursor, tree, spec = 0, {}, None
    for number in range(_FILES + 1):
        header = raw[cursor:cursor + 512]
        if not any(header):
            _require(len(raw) - cursor >= 1024 and not any(raw[cursor:]) and spec is not None)
            return spec
        _require(number < _FILES, "yarn_package_limit")
        _require(header[257:265] == b"ustar\x0000" and header[156:157] in (b"0", b"5")
                 and not any(header[157:257]) and not any(header[500:])
                 and _octal(header[124:136]) and _octal(header[100:108]) and _octal(header[148:156]))
        for field in (header[:100], header[345:500]):
            _require(not any(field.partition(b"\0")[2]))
        item = tarfile.TarInfo.frombuf(header, "ascii", "strict")
        directory = item.isdir()
        _require(stat.S_IFMT(item.mode) in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                 and not item.mode & 0o7000 and (item.size == 0 if directory else not item.mode & 0o111))
        _require(not header[:100].partition(b"\0")[0].endswith(b"//"))
        _member(item.name, directory, tree)
        start = cursor + 512
        end = start + item.size
        cursor = (end + 511) // 512 * 512
        _require(cursor <= len(raw) and not any(raw[end:cursor]))
        if not directory:
            _require(not _NATIVE.search(item.name) and not raw.startswith(_MAGIC, start, end))
        if item.name == "package/package.json":
            _require(0 < item.size <= _PACKAGE_JSON, "yarn_package_limit")
            spec = raw[start:end]


def _archive(data, key, remaining, metadata):
    limit = min(_EXPANDED, remaining)
    _require(limit > 0, "yarn_package_limit")
    try:
        decoder = zlib.decompressobj(31)
        raw = decoder.decompress(data, limit + 1)
        _require(len(raw) <= limit, "yarn_package_limit")
        _require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail)
        spec = _manifest(raw)
        _require(len(spec) <= metadata, "yarn_package_limit")
        record = parse_manifest(spec, root=False)
        _require((record["name"], record["version"]) == key, "yarn_release_mismatch")
        record["integrity"] = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")
        # Classic resolved URLs carry a legacy hash. Only approved SHA-256 and SHA-512 SRI bind the bytes.
        record["shasum"] = hashlib.sha1(data, usedforsecurity=False).hexdigest()
        return record, len(raw), len(spec)
    except (zlib.error, tarfile.HeaderError, UnicodeError, IndexError, OverflowError, TypeError):
        raise ValueError("yarn_invalid_package") from None


def _path(path):
    _require(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts
             and not str(path).startswith(("\\", "//")) and str(path).isprintable()
             and not any(":" in part for part in path.parts[1:]), "yarn_unsafe_feed")
    return path


def _stamp(path, limit):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and not discovery.redirected(info)
             and info.st_nlink == 1, "yarn_unsafe_feed")
    _require(0 < info.st_size <= limit, "yarn_package_limit")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read(path, stamp):
    _require(_stamp(path, stamp[2]) == stamp, "yarn_feed_changed")
    data = discovery.declaration_bytes(path, stamp[2])
    discovery.check_path(path)
    _require(_stamp(path, stamp[2]) == stamp and len(data) == stamp[2], "yarn_feed_changed")
    return data


class Feed:
    """Pin an independent approval and the exact set of digest-addressed archives."""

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
                filename = digest + ".tgz"
                data = _read(self._root / filename, self._files[filename])
                _require(hashlib.sha256(data).hexdigest() == digest, "yarn_package_hash_mismatch")
                record, size, used = _archive(data, key, remaining, metadata)
                self._records[key] = dict(record, sha256=digest)
                remaining -= size
                metadata -= used
            self.confirm()
        except (OSError, ValueError, TypeError, RuntimeError, OverflowError) as exc:
            if type(exc) is ValueError and re.fullmatch("yarn_[a-z_]{1,60}", str(exc)):
                raise
            raise ValueError("yarn_unsafe_feed") from None

    @property
    def info(self):
        return {"source": "npm", "mode": "snapshot", "sha256": self._digest}

    @property
    def digests(self):
        return self._digests.copy()

    def _locations(self):
        for path in (self._root, self._manifest):
            discovery.check_path(path)
        folder = self._root.resolve(strict=True)
        manifest = self._manifest.resolve(strict=True)
        _require(folder.is_dir() and not manifest.is_relative_to(folder), "yarn_unsafe_feed")
        for path in self._outside:
            discovery.check_path(path, allow_missing=True)
            other = path.resolve()
            _require(not (folder.is_relative_to(other) or other.is_relative_to(folder)
                          or manifest.is_relative_to(other) or other.is_relative_to(manifest)), "yarn_unsafe_feed")
        return tuple((s.st_dev, s.st_ino) for s in (folder.lstat(), manifest.parent.lstat()))

    def _listing(self):
        expected = {digest + ".tgz" for digest in self._digests.values()}
        files = {}
        with os.scandir(self._root) as contents:
            for item in contents:
                _require(item.name in expected and item.name not in files, "yarn_unsafe_feed")
                files[item.name] = _stamp(self._root / item.name, _ARCHIVE)
        _require(files.keys() == expected, "yarn_package_missing")
        _require(sum(row[2] for row in files.values()) <= _TOTAL, "yarn_package_limit")
        return files

    def _verify(self, digest):
        filename = digest + ".tgz"
        stamp = self._files[filename]
        actual = discovery.declaration_digest(self._root / filename, stamp[2], expected_file=stamp[:2])
        _require(actual == digest, "yarn_feed_changed")

    def _confirm_inputs(self):
        _require(self._locations() == self._location and self._listing() == self._files
                 and hashlib.sha256(_read(self._manifest, self._stamp)).hexdigest() == self._digest,
                 "yarn_feed_changed")

    def confirm(self):
        try:
            self._confirm_inputs()
            for digest in self._digests.values():
                self._verify(digest)
            self._confirm_inputs()
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise ValueError("yarn_feed_changed") from None

    def lookup(self, name: str, version: str) -> dict:
        key = name, version
        _require(valid_name(name) and valid_version(version) and key in self._records, "yarn_package_missing")
        try:
            self._verify(self._digests[key])
            self._confirm_inputs()
        except (OSError, ValueError, RuntimeError, OverflowError):
            raise ValueError("yarn_feed_changed") from None
        return deepcopy(self._records[key])
