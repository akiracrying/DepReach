"""Capture verified pure-Python wheel sources without installation or extraction.

The caller supplies the authorized wheel identity and digest for each PURL.
Snapshot paths are virtual labels only. No path from an archive is opened.
"""
import hashlib
import io
import keyword
import re
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass
from email.parser import BytesHeaderParser
from pathlib import Path

from packageurl import PackageURL
from packaging.utils import canonicalize_name, parse_wheel_filename

from scripts import checked_wheels
from scripts.discovery import check_path
from scripts.python_graph import SourceSnapshot


_MIB = 1024 * 1024
_MAX_WHEELS = 64
_MAX_ARCHIVE = 32 * _MIB
_MAX_COMPRESSED = 64 * _MIB
_MAX_EXPANDED = 192 * _MIB
_MAX_ENTRIES = 20_000
_MAX_FILE = 16 * _MIB
_MAX_PY_FILES = 2_000
_MAX_PY_FILE = 2 * _MIB
_MAX_PY_BYTES = 32 * _MIB
_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", re.I)
_OPAQUE = re.compile(r"\.(?:pth|egg-link|egg|whl|zip|pyz|pyw|pyc|pyo|pyd|dll|dylib|exe|so(?:\..*)?|wasm)$", re.I)
_BINARY = (b"\x7fELF", b"MZ", b"\0asm", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
           b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe")


def _require(condition):
    if not condition:
        raise ValueError("Invalid wheel source")


def _identity(purl, entry):
    _require(isinstance(purl, str) and len(purl) <= 512 and isinstance(entry, tuple) and len(entry) == 2)
    package = PackageURL.from_string(purl)
    _require(package.type == "pypi" and package.version and not package.namespace and not package.qualifiers
             and not package.subpath and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", package.name)
             and purl == package.to_string())
    filename, digest = entry
    _require(isinstance(filename, str) and len(filename) <= 255 and not _RESERVED.fullmatch(filename)
             and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.!+-]+", filename)
             and filename.endswith(checked_wheels._TAGS)
             and isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest))
    name, version, _, tags = parse_wheel_filename(filename)
    _require(name == package.name and str(version) == package.version == filename.split("-")[1])
    return package, checked_wheels._Wheel(filename, digest, None, None), {str(tag) for tag in tags}


def _virtual_root(cache, digest):
    root = cache / (".depreach-wheel-" + digest)
    try:
        root.lstat()
    except FileNotFoundError:
        return root
    raise ValueError("Virtual source path already exists")


@dataclass
class _Budget:
    compressed: int = 0
    expanded: int = 0
    entries: int = 0
    sources: int = 0
    source_bytes: int = 0

    def archive(self, raw):
        self.compressed += len(raw)
        # Bound central-directory allocations before ZipFile builds its index.
        # Only ordinary single-volume wheels without a zip comment or ZIP64.
        signature, disk, start, here, count, size, offset, comment = struct.unpack("<4s4H2LH", raw[-22:])
        _require(raw.startswith(b"PK\x03\x04") and signature == b"PK\x05\x06" and disk == start == comment == 0
                 and 0 < count == here <= 5000 and count * 46 <= size <= 4 * _MIB
                 and offset + size == len(raw) - 22)
        self.entries += count
        _require(self.entries <= _MAX_ENTRIES)
        return count

    def member(self, item, source):
        self.expanded += item.file_size
        _require(0 <= item.file_size <= _MAX_FILE and self.expanded <= _MAX_EXPANDED)
        if source:
            self.sources += 1
            self.source_bytes += item.file_size
            _require(self.sources <= _MAX_PY_FILES and item.file_size <= _MAX_PY_FILE
                     and self.source_bytes <= _MAX_PY_BYTES)


def _parts(item, entries, directories):
    _require(item.filename and item.filename == item.orig_filename and len(item.filename) <= 512)
    mode = stat.S_IFMT(item.external_attr >> 16)
    directory = item.is_dir()
    _require(item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
             and not item.flag_bits & ~(0x800 | 0x08 | 0x06)
             and mode in (0, stat.S_IFDIR if directory else stat.S_IFREG)
             and not item.external_attr & stat.FILE_ATTRIBUTE_REPARSE_POINT
             and (directory or not item.external_attr & stat.FILE_ATTRIBUTE_DIRECTORY)
             and (not directory or item.file_size == 0))
    path = item.filename.removesuffix("/")
    parts = tuple(path.split("/"))
    _require(len(parts) <= 32 and all(
        re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+! -]{0,199}", part)
        and not part.endswith((".", " ")) and not _RESERVED.fullmatch(part)
        and not part.lower().endswith((".data", ".egg-info"))
        and part.lower() != "__pycache__" for part in parts))
    key = path.lower()
    _require(key not in entries and not _OPAQUE.search(key) and (directory or key not in directories))
    entries[key] = directory
    for i in range(1, len(parts) + int(directory)):
        spelling = "/".join(parts[:i])
        prefix = spelling.lower()
        _require(directories.setdefault(prefix, spelling) == spelling and entries.get(prefix, True))
    return parts


def _module(parts, modules):
    # The graph strips src/ and lib/ when parsing repositories, but a wheel
    # installs these as actual package directories. Never guess that mapping.
    _require(parts[0] not in ("src", "lib", "setup.py", "__init__.py"))
    package = parts[-1] == "__init__.py"
    key = parts[:-1] if package else (*parts[:-1], parts[-1][:-3])
    _require(key and all(p.isidentifier() and not keyword.iskeyword(p) for p in key))
    name = tuple(p.lower() for p in key)
    _require(name not in modules)
    modules[name] = package


def _headers(data):
    _require(data and len(data) <= _MIB)
    parsed = BytesHeaderParser().parsebytes(data)
    _require(not parsed.defects)
    return parsed


def _metadata(package, tags, info, fields):
    _require(len(info) == 1)
    directory, = info
    owner, sep, version = directory.removesuffix(".dist-info").rpartition("-")
    _require(sep and canonicalize_name(owner) == package.name and version == package.version)
    meta = _headers(fields.get("METADATA"))
    names = meta.get_all("Name", [])
    _require(len(names) == 1 and re.fullmatch(r"[a-zA-Z0-9._-]+", names[0])
             and canonicalize_name(names[0]) == package.name and meta.get_all("Version") == [version])
    wheel = _headers(fields.get("WHEEL"))
    _require(wheel.get_all("Wheel-Version") == ["1.0"]
             and [v.lower() for v in wheel.get_all("Root-Is-Purelib", [])] == ["true"])
    declared = wheel.get_all("Tag", [])
    _require(len(declared) == len(set(declared)) and (set(declared) == tags or (
        tags == {"py2-none-any", "py3-none-any"} and declared == ["py2.py3-none-any"])))


def _snapshot(raw, package, tags, root, budget, modules):
    entries, directories, info, fields = {}, {}, set(), {}
    files = []
    count = budget.archive(raw)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        _require(len(archive.infolist()) == count)
        for item in archive.infolist():
            parts = _parts(item, entries, directories)
            source = not item.is_dir() and parts[-1].lower().endswith(".py")
            budget.member(item, source)
            # Check every member, including non-Python data, for CRC errors,
            # invalid local headers and native binaries hidden by a rename.
            with archive.open(item) as stream:
                body = stream.read(item.file_size + 1)
            _require(len(body) == item.file_size and not body.startswith(_BINARY))
            if any(part.lower().endswith(".dist-info") for part in parts):
                _require(parts[0].endswith(".dist-info") and not source
                         and not any(p.lower().endswith(".dist-info") for p in parts[1:]))
                info.add(parts[0])
                if len(parts) == 2 and parts[1] in ("METADATA", "WHEEL") and not item.is_dir():
                    fields[parts[1]] = body
            elif source:
                _require(parts[-1].endswith(".py") and b"\0" not in body)
                _module(parts, modules)
                files.append((root.joinpath(*parts), body))
    _metadata(package, tags, info, fields)
    _require(files)
    # Match the order of python_graph.capture_sources: sorted files in each
    # directory followed by recursively visited, sorted child directories.
    files.sort(key=lambda pair: (pair[0].parent.relative_to(root).parts, pair[0].name))
    digest = hashlib.sha256()
    for path, body in files:
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(body)
        digest.update(b"\0")
    return SourceSnapshot(root, False, tuple(files), digest.hexdigest(), False)


def capture_wheels(cache: Path, wheels: dict[str, tuple[str, str]]) -> dict[str, SourceSnapshot]:
    """Return all requested wheel snapshots or raise one redacted ValueError."""
    try:
        _require(isinstance(wheels, dict) and 0 < len(wheels) <= _MAX_WHEELS)
        cache = Path(cache).absolute()
        _require(".." not in cache.parts and not str(cache).startswith(("\\\\", "//")))
        check_path(cache)
        _require(cache.is_dir())
        cache = cache.resolve(strict=True)
        budget = _Budget()
        output, modules, seen = {}, {}, set()
        for purl, entry in wheels.items():
            package, wheel, tags = _identity(purl, entry)
            _require(package.name not in seen)
            seen.add(package.name)
            root = _virtual_root(cache, wheel.sha256)
            limit = min(_MAX_ARCHIVE, _MAX_COMPRESSED - budget.compressed)
            raw = checked_wheels._local(wheel, cache, limit)
            _require(hashlib.sha256(raw).hexdigest() == wheel.sha256)
            output[purl] = _snapshot(raw, package, tags, root, budget, modules)
        for name in modules:
            _require(all(modules.get(name[:i], True) for i in range(1, len(name))))
        return output
    except (OSError, ValueError, TypeError, LookupError, RuntimeError, OverflowError, EOFError,
            struct.error, zipfile.BadZipFile, zlib.error, checked_wheels._Blocked):
        raise ValueError("Invalid or unsupported Python wheel sources") from None
