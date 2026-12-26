"""Verify exact local GOPROXY files against trusted Go download receipts.

The sums describe file names and contents, not ZIP encoding or authenticity.
No archive entry is extracted. An isolated checker can opt in to retaining
the exact bounded ZIP bytes whose contents passed verification.
"""
import base64
import hashlib
import io
import os
import re
import stat
import struct
import zipfile
import zlib
from contextlib import contextmanager
from pathlib import Path

from scripts import go_list
from scripts.discovery import redirected
from scripts.go_releases import GoReleases


_MAX_MODULES = 64
_MAX_MOD = 1024 * 1024
_MAX_ZIP = 16 * 1024 * 1024
_MAX_EXPANDED = 16 * 1024 * 1024
_MAX_TOTAL = 64 * 1024 * 1024
_MAX_MEMBERS = 4096
_MAX_DIRECTORY = 1024 * 1024
_MAX_RATIO = 200
_CHUNK = 64 * 1024
_END = struct.Struct("<4s4H2IH")
_LOCAL = struct.Struct("<4s5H3I2H")
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])", re.I)


class Blocked(ValueError):
    """Fixed diagnostics only. Never reflect a path, archive name or file contents."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def _check(condition, reason="go_artifact_invalid_zip"):
    if not condition:
        raise Blocked(reason)


def _portable(part):
    stem = part.partition(".")[0]
    return not (_DEVICE.fullmatch(stem) or re.search(r"~[0-9]+$", stem) or part.endswith("."))


def _identity(name, version):
    _check(go_list._path(name) and "/" in name and "+" not in name and name == name.lower()
           and go_list._HOST.fullmatch(name.partition("/")[0]) and all(map(_portable, name.split("/")))
           and go_list._version(name, version) and re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version)
           and len(version) <= 251, "go_artifact_invalid_identity")


def _directories(path, excluded=()):
    _check(not str(path).startswith(("\\\\", "//")) and str(path).isprintable()
           and not any(":" in part for part in path.parts[1:]), "go_artifact_unsafe_path")
    chain = []
    for node in (*reversed(path.parents), path):
        info = node.lstat()
        _check(stat.S_ISDIR(info.st_mode) and not redirected(info), "go_artifact_unsafe_path")
        key = info.st_dev, info.st_ino
        _check(key not in excluded, "go_artifact_unsafe_path")
        chain.append(key)
    return tuple(chain)


def _file(info):
    _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and not redirected(info),
           "go_artifact_unsafe_path")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@contextmanager
def _open(path, initial):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        _check(_file(os.fstat(stream.fileno())) == initial, "go_artifact_changed")
        yield stream
        _check(_file(os.fstat(stream.fileno())) == initial, "go_artifact_changed")


def _h1(files):
    """Go dirhash.Hash1. The module file alone uses the literal name go.mod."""
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(f"{files[name]}  {name}\n".encode("ascii"))
    return "h1:" + base64.b64encode(digest.digest()).decode("ascii")


def _directory(stream, length):
    # Bound ZipFile's central-directory allocation before opening it. This
    # small profile has no ZIP64 locator, split volumes, comments or preamble.
    _check(length >= _END.size + 20)
    stream.seek(length - _END.size - 20)
    _check(not stream.read(20).startswith(b"PK\x06\x07"))
    signature, disk, start, entries, count, size, offset, comment = _END.unpack(stream.read(_END.size))
    _check(signature == b"PK\x05\x06" and not disk and not start and not comment
           and entries == count and offset + size == length - _END.size)
    _check(0 < count <= _MAX_MEMBERS and 0 < size <= _MAX_DIRECTORY, "go_artifact_limit")
    return count, offset


def _validate_member(item, prefix, names):
    path = item.filename
    _check(path == item.orig_filename and path.startswith(prefix) and len(path) <= 2048)
    parts = path[len(prefix):].split("/")
    _check(len(parts) <= 64)
    # Include implied directories so aliases and file/directory conflicts
    # are rejected regardless of entry order.
    for i, part in enumerate(parts):
        _check(re.fullmatch(r"[a-zA-Z0-9._+@~-]{1,255}", part) and _portable(part))
        if part.lower() == "go.mod":
            _check(parts == ["go.mod"])
        key = part.lower()
        if i == len(parts) - 1:
            _check(key not in names)
            names[key] = None
        else:
            directory = names.setdefault(key, (part, {}))
            _check(directory is not None and directory[0] == part)
            names = directory[1]
    _check(not item.volume and not item.extra and not item.comment and not item.flag_bits & ~0x808
           and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
           and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
           and not item.external_attr & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY | 8))
    _check(item.compress_type != zipfile.ZIP_STORED or item.file_size == item.compress_size)
    _check(item.file_size <= item.compress_size * _MAX_RATIO, "go_artifact_limit")


def _member_hash(stream, item, expected):
    # Reconcile both headers. Go's streaming ZIP writer uses a signed data
    # descriptor; seekable writers can put the final sizes in the local header.
    _check(stream.tell() == item.header_offset)
    sig, version, flags, method, _, _, crc, packed, size, n, extra = _LOCAL.unpack(stream.read(_LOCAL.size))
    _check(sig == b"PK\x03\x04" and version == item.extract_version and not item.reserved
           and flags == item.flag_bits and method == item.compress_type
           and not extra and n == len(item.filename) and stream.read(n) == item.filename.encode("ascii"))
    metadata = item.CRC, item.compress_size, item.file_size
    _check((crc, packed, size) == ((0, 0, 0) if flags & 8 else metadata))
    # Check the entire compressed stream, including its end. An advertised
    # file_size is a bound, not permission to hash a truncated prefix.
    inflater = zlib.decompressobj(-15) if method == zipfile.ZIP_DEFLATED else None
    digest = hashlib.sha256()
    read = checksum = 0
    remaining = item.compress_size
    while remaining:
        data = stream.read(min(_CHUNK, remaining))
        _check(data)
        remaining -= len(data)
        while data:
            chunk = inflater.decompress(data, _CHUNK) if inflater else data
            data = inflater.unconsumed_tail if inflater else b""
            _check(read + len(chunk) <= item.file_size and not (inflater and inflater.unused_data))
            if expected is not None:
                _check(chunk == expected[read:read + len(chunk)], "go_artifact_mod_mismatch")
            digest.update(chunk)
            checksum = zlib.crc32(chunk, checksum)
            read += len(chunk)
    _check(not inflater or inflater.eof)
    _check(read == item.file_size and checksum == item.CRC)
    _check(expected is None or read == len(expected), "go_artifact_mod_mismatch")
    if flags & 8:
        _check(stream.read(16) == struct.pack("<4sIII", b"PK\x07\x08", *metadata))
    return digest.hexdigest()


def _zip_sum(stream, length, prefix, mod, reserve):
    try:
        count, start = _directory(stream, length)
        with zipfile.ZipFile(stream) as archive:
            items = archive.infolist()
            _check(archive.start_dir == start and len(items) == count)
            reserve(sum(item.file_size for item in items))
            names, files = {}, {}
            stream.seek(0)
            for item in sorted(items, key=lambda row: row.header_offset):
                _validate_member(item, prefix, names)
                expected = mod if item.filename == prefix + "go.mod" else None
                files[item.filename] = _member_hash(stream, item, expected)
            _check(stream.tell() == start)
            _check(prefix + "go.mod" in files, "go_artifact_mod_mismatch")
            return _h1(files)
    except Blocked:
        raise
    except (ValueError, EOFError, OverflowError, NotImplementedError, struct.error,
            zipfile.BadZipFile, zlib.error):
        raise Blocked("go_artifact_invalid_zip") from None


class Artifacts:
    """One bounded run. Reuse an immutable capture for each exact release."""

    def __init__(self, proxy: Path, releases: GoReleases, *, outside: tuple[Path, ...], capture=False):
        try:
            self._root = Path(proxy).absolute()
            self._outside = tuple(Path(root).absolute() for root in outside)
            self._excluded = tuple(_directories(root)[-1] for root in self._outside)
            self._chain = _directories(self._root, self._excluded)
        except (OSError, ValueError, TypeError, RuntimeError):
            raise Blocked("go_artifact_unsafe_path") from None
        self._releases = releases
        self._cache = {}
        self._archives = {} if capture else None
        self._attempts = self._disk = self._expanded = 0

    @property
    def checked(self) -> int:
        return len(self._cache)

    def captured(self, name, version) -> tuple[bytes, bytes]:
        """Return verified .mod and ZIP bytes without reopening a proxy file."""
        key = name, version
        _check(self._archives is not None and key in self._archives, "go_artifact_missing")
        payload, mod, archive, initial = self._archives[key]
        try:
            _check(self._snapshot(mod, archive) == initial, "go_artifact_changed")
        except OSError:
            raise Blocked("go_artifact_changed") from None
        return self._cache[key][0], payload

    def _reserve(self, size):
        _check(size <= _MAX_EXPANDED and self._expanded + size <= _MAX_TOTAL, "go_artifact_limit")
        self._expanded += size

    def _snapshot(self, mod, archive):
        _check(tuple(_directories(root)[-1] for root in self._outside) == self._excluded,
               "go_artifact_changed")
        chain = _directories(mod.parent, self._excluded)
        _check(chain[:len(self._chain)] == self._chain, "go_artifact_changed")
        state = _file(mod.lstat()), _file(archive.lstat())
        if os.name == "nt":
            root = self._root.resolve(strict=True)
            for path in (mod, archive):
                _check(path.resolve(strict=True).relative_to(root).parts == path.relative_to(self._root).parts,
                       "go_artifact_unsafe_path")
        return chain, state

    def lookup(self, name: str, version: str) -> tuple[bytes, dict]:
        _identity(name, version)
        key = name, version
        if key in self._cache:
            mod, row = self._cache[key]
            return mod, row.copy()
        _check(self._attempts < _MAX_MODULES, "go_artifact_limit")
        row = self._releases.lookup(name, version)
        _check(row is not None, "go_artifact_missing_receipt")
        self._attempts += 1
        directory = self._root / name / "@v"
        mod, archive = (directory / (version + ext) for ext in (".mod", ".zip"))
        try:
            initial = self._snapshot(mod, archive)
            first, second = initial[1]
            size, length = first[2], second[2]
            self._disk += size + length
            _check(0 < size <= _MAX_MOD and 0 < length <= _MAX_ZIP and self._disk <= _MAX_TOTAL,
                   "go_artifact_limit")
            with _open(mod, first) as stream:
                raw = stream.read(size + 1)
                _check(len(raw) == size, "go_artifact_changed")
            _check(_h1({"go.mod": hashlib.sha256(raw).hexdigest()}) == row["GoModSum"],
                   "go_artifact_mod_sum_mismatch")
            _check(self._snapshot(mod, archive) == initial, "go_artifact_changed")
            with _open(archive, second) as stream:
                if self._archives is not None:
                    payload = stream.read(length + 1)
                    _check(len(payload) == length, "go_artifact_changed")
                    stream = io.BytesIO(payload)
                digest = _zip_sum(stream, length, f"{name}@{version}/", raw, self._reserve)
            _check(self._snapshot(mod, archive) == initial, "go_artifact_changed")
            _check(digest == row["Sum"], "go_artifact_zip_sum_mismatch")
        except Blocked:
            raise
        except FileNotFoundError:
            raise Blocked("go_artifact_missing") from None
        except (OSError, ValueError, OverflowError, RuntimeError):
            raise Blocked("go_artifact_unsafe_path") from None
        self._cache[key] = raw, row
        if self._archives is not None:
            self._archives[key] = payload, mod, archive, initial
        return raw, row.copy()
