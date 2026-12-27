"""Read a bounded, ordinary JVM classpath JAR without extraction or class loading."""
import io
import re
import stat
import struct
import unicodedata
import zipfile
import zlib

from scripts import jvm_class


_MIB = 1024 * 1024
_MAX_JAR = 16 * _MIB
_MAX_EXPANDED = 64 * _MIB
_MAX_ENTRIES = 8192
_MAX_CLASSES = 5120
_MAX_METHODS = 100_000
_MAX_CALLS = 400_000
_MODULE = "META-INF/versions/9/module-info.class"
_MODULE_PATHS = {"META-INF/versions/", "META-INF/versions/9/", _MODULE}
_MAVEN_DIR = re.compile(r"META-INF/maven/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/){0,2}")
_END = struct.Struct("<4s4H2LH")
_LOCAL = struct.Struct("<4s5H3L2H")
_CENTRAL = struct.Struct("<4s24xHHH12x")


def _check(ok):
    if not ok:
        raise ValueError("Invalid JAR")


def _directory(data):
    # Bound central directory allocation before constructing any ZipInfo objects.
    # No prefixed executables, multiple disks, comments or ZIP64 extensions.
    _check(type(data) is bytes and _END.size + 20 <= len(data) <= _MAX_JAR)
    sig, disk, start, count, total, size, offset, comment = _END.unpack_from(data, len(data) - _END.size)
    _check(sig == b"PK\x05\x06" and not disk and not start and count == total and not comment
           and offset + size == len(data) - _END.size and 0 < total <= _MAX_ENTRIES
           and 0 < size <= 2 * _MIB and data[-42:-38] != b"PK\x06\x07")
    # ZipFile can return a short final name, extra field or comment when
    # the declared lengths extend beyond the end of the central directory.
    cursor, end = offset, offset + size
    for _ in range(count):
        _check(cursor + _CENTRAL.size <= end)
        marker, name, extra, note = _CENTRAL.unpack_from(data, cursor)
        _check(marker == b"PK\x01\x02" and name and not note)
        cursor += _CENTRAL.size + name + extra
        _check(cursor <= end)
    _check(cursor == end)
    return count, offset


def _extra(raw):
    # jar emits the JAR marker and some writers include timestamps. Exclude
    # path overrides, alternate encodings and metadata that changes semantics.
    seen = set()
    offset = 0
    while offset < len(raw):
        key, size = struct.unpack_from("<HH", raw, offset)
        _check(key not in seen and ((key == 0xCAFE and size == 0)
                                    or (key == 0x5455 and size in (1, 5, 9, 13))
                                    or (key == 0x000A and size == 32)))
        seen.add(key)
        offset += 4 + size
    _check(offset == len(raw))


def _member(item, names, dirs):
    name = item.orig_filename
    _check(name == item.filename and name.isprintable() and len(name) <= 1024
           and "\\" not in name and ":" not in name and (name.isascii() or item.flag_bits & 0x800))
    parts = name.removesuffix("/").split("/")
    _check(len(parts) <= 64 and not item.volume and not item.comment and not item.reserved
           and not item.flag_bits & ~0x808 and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
    _extra(item.extra)
    directory = item.is_dir()
    mode = stat.S_IFMT(item.external_attr >> 16)
    # Clojure spec JARs use an unspecified Unix mode for empty Maven
    # metadata directories. Keep this exception out of class/resource paths.
    maven_dir = (directory and item.create_system == 3 and item.external_attr == 0xFFFF0010
                 and item.compress_type == zipfile.ZIP_STORED and item.file_size == item.compress_size == 0
                 and _MAVEN_DIR.fullmatch(name))
    _check((maven_dir or mode in (0, stat.S_IFDIR if directory else stat.S_IFREG))
           and not item.external_attr & (stat.FILE_ATTRIBUTE_REPARSE_POINT | 8)
           and (directory or not item.external_attr & stat.FILE_ATTRIBUTE_DIRECTORY))
    # Also track implied directories. A/B.class cannot coexist with a as a
    # plain file, even if the archive lacks a directory entry for A/.
    parent = ""
    for i, part in enumerate(parts):
        _check(part and len(part.encode()) <= 255 and part == part.strip()
               and not part.endswith(".") and part == unicodedata.normalize("NFC", part))
        current = parent + part
        key = current.casefold()
        if i == len(parts) - 1:
            _check(key not in names)
            names.add(key)
        if directory or i < len(parts) - 1:
            _check(dirs.setdefault(key, current) == current)
        else:
            _check(key not in dirs)
            dirs[key] = None
        parent = current + "/"
    lower = name.casefold()
    if lower.startswith("meta-inf/versions/"):
        _check(name in _MODULE_PATHS)
    _check(not lower.endswith((".jar", ".war", ".ear")))
    if lower.startswith("meta-inf/"):
        _check(name.startswith("META-INF/"))
    _check(lower != "meta-inf/manifest.mf" or name == "META-INF/MANIFEST.MF")
    limit = 0 if directory else 2 * _MIB if lower.endswith(".class") else 8 * _MIB
    _check(item.file_size <= limit and item.file_size <= item.compress_size * 200)


def _body(stream, item):
    # Verify both headers and consume exactly one complete member. A ZIP
    # reader can otherwise stop at a declared prefix of a DEFLATE stream.
    _check(stream.tell() == item.header_offset)
    sig, version, flags, method, _, _, crc, packed, size, n, extra = _LOCAL.unpack(stream.read(_LOCAL.size))
    _check(sig == b"PK\x03\x04" and version == item.extract_version and flags == item.flag_bits
           and method == item.compress_type and stream.read(n) == item.filename.encode())
    expected = item.CRC, item.compress_size, item.file_size
    _check((crc, packed, size) == ((0, 0, 0) if flags & 8 else expected))
    local = stream.read(extra)
    _check(len(local) == extra)
    # Groovy 4 repeats both ordinary sizes in a local ZIP64 field even
    # for small entries. Never use that field as a source of sizes.
    if local.startswith(b"\x01\x00"):
        _check(version == 10 and not flags and method == zipfile.ZIP_DEFLATED and not item.extra
               and local == struct.pack("<HHQQ", 1, 16, size, packed))
    else:
        _extra(local)
    raw = stream.read(item.compress_size)
    _check(len(raw) == item.compress_size)
    if method == zipfile.ZIP_DEFLATED:
        decoder = zlib.decompressobj(-15)
        raw = decoder.decompress(raw, item.file_size + 1)
        _check(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail)
    _check(len(raw) == item.file_size and zlib.crc32(raw) == item.CRC)
    if flags & 8:
        _check(stream.read(16) == struct.pack("<4sIII", b"PK\x07\x08", *expected))
    return raw


def _manifest(raw, *, module_only):
    _check(0 < len(raw) <= 256 * 1024 and b"\0" not in raw)
    text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    # Unfold continuation lines before interpreting case-insensitive keys.
    multi_release = None
    main_section = True
    for line in text.replace("\n ", "").split("\n"):
        if not line:
            main_section = False
            continue
        key, sep, value = line.partition(": ")
        _check(sep and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,69}", key))
        key = key.lower()
        _check(key not in {"class-path", "extension-list", "launcher-agent-class"})
        if key == "multi-release":
            _check(main_section and multi_release is None and value.lower() in ("true", "false"))
            multi_release = value.lower() == "true"
    _check(bool(multi_release) == module_only)


def _clojure_source(name, raw):
    # Recognize a nonempty resource on a namespace path. Never parse forms.
    stem, _, suffix = name.rpartition(".")
    if suffix not in ("clj", "cljc") or not all(p.isidentifier() for p in stem.split("/")) or b"\0" in raw:
        return False
    try:
        return bool(raw.decode("utf-8-sig").strip())
    except UnicodeDecodeError:
        return False


def read(data: bytes, *, java: int, allow_clojure_sources: bool = False) -> dict[str, jvm_class.ClassFile]:
    """Return owner bindings, or an empty mapping for an opted-in source-only dependency."""
    try:
        _check(type(java) is int and 8 <= java <= 21 and type(allow_clojure_sources) is bool)
        count, start = _directory(data)
        stream = io.BytesIO(data)
        with zipfile.ZipFile(stream) as jar:
            members = jar.infolist()
            # Classpath analysis ignores the Java 9 module descriptor, as it
            # does the root descriptor. No versioned code or resources.
            entries = {m.filename for m in members}
            module_only = _MODULE in entries
            if entries & _MODULE_PATHS:
                _check(module_only and "META-INF/MANIFEST.MF" in entries)
            _check(jar.start_dir == start and len(members) == count
                   and sum(m.file_size for m in members) <= _MAX_EXPANDED)
            names, dirs, classes = set(), {}, {}
            source = False
            methods = calls = 0
            stream.seek(0)
            for item in sorted(members, key=lambda x: x.header_offset):
                _member(item, names, dirs)
                raw = _body(stream, item)
                name = item.filename
                if name == "META-INF/MANIFEST.MF":
                    _manifest(raw, module_only=module_only)
                if item.is_dir() or name.startswith("META-INF/") or name == "module-info.class":
                    continue
                if name.casefold().endswith(".class"):
                    _check(name.endswith(".class") and len(classes) < _MAX_CLASSES and raw)
                    cls = jvm_class.parse(raw, java=java)
                    _check(cls.owner + ".class" == name and cls.owner not in classes)
                    methods += len(cls.methods)
                    calls += sum(len(m.calls) for m in cls.methods.values())
                    _check(methods <= _MAX_METHODS and calls <= _MAX_CALLS)
                    classes[cls.owner] = cls
                elif allow_clojure_sources and not classes and not source:
                    source = _clojure_source(name, raw)
            _check(stream.tell() == start)
            if not classes:
                _check(source and not any(name.casefold().endswith(".class") for name in entries))
            return classes
    except (ValueError, EOFError, OverflowError, NotImplementedError, struct.error,
            zipfile.BadZipFile, zlib.error, RecursionError):
        raise ValueError("invalid_jvm_jar") from None
