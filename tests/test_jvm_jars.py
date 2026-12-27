"""Verify JAR structure independently of the JVM bytecode parser."""
import io
import stat
import struct
from types import SimpleNamespace
import zipfile
import zlib

import pytest

from scripts import jvm_jars


_MAIN = ("sample/Main.class", b"sample/Main")
_MANIFEST = "META-INF/MANIFEST.MF"


class _Streaming(io.BytesIO):
    def seek(self, *args):
        raise io.UnsupportedOperation


@pytest.fixture(autouse=True)
def isolate(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("JAR inspection must use in-memory bytes only")

    for operation in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system",
                      "zipfile.ZipFile.extractall", "zipfile.ZipFile.extract"):
        monkeypatch.setattr(operation, forbidden)

    def parse(raw, java):
        return SimpleNamespace(owner=raw.decode(), java=java, methods={"test": SimpleNamespace(calls=[1])})

    monkeypatch.setattr(jvm_jars.jvm_class, "parse", parse)


def _jar(*entries, buffer=io.BytesIO, method=zipfile.ZIP_STORED):
    out = buffer()
    with zipfile.ZipFile(out, "w", method) as jar:
        for name, body in entries:
            jar.writestr(name, body)
    return out.getvalue()


def _reject(data, *, java=21):
    with pytest.raises(ValueError, match="^invalid_jvm_jar$"):
        jvm_jars.read(data, java=java)


@pytest.mark.parametrize("buffer", [io.BytesIO, _Streaming])
@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED])
def test_ordinary_jars_preserve_exact_owners_and_forward_java(buffer, method):
    marker = zipfile.ZipInfo("META-INF/")
    marker.extra = b"\xfe\xca\x00\x00"
    raw = _jar((marker, b""), (_MANIFEST, b"Manifest-Version: 1.0\r\nCreated-By: JDK\r\n\r\n"),
               ("META-INF/services/example.App", b"no provider loading"),
               ("module-info.class", b"descriptor only"), ("sample/", b""), _MAIN,
               ("sample/Main$Small.class", b"sample/Main$Small"),
               ("sample/Caf\u00e9.class", "sample/Caf\u00e9".encode()),
               buffer=buffer, method=method)
    classes = jvm_jars.read(raw, java=17)
    assert set(classes) == {"sample/Main", "sample/Main$Small", "sample/Caf\u00e9"}
    assert all(value.owner == key and value.java == 17 for key, value in classes.items())


@pytest.mark.parametrize("entry", [
    "../outside.class", "sample/../Main.class", "/absolute", "C:/file",
    "sample//Main.class", "sample/./file", "sample/unsafe.", "sample/ unsafe", "./file",
    "sample/\u202efile", "sample/Cafe\u0301.class", "sample/Main.CLASS",
    "Sample/Other.class", "sample/MAIN.class", "sample", "sample/Main.class/alias",
    "meta-inf/manifest.mf", "META-INF/Manifest.MF", "META-INF/versions/11/sample/Main.class",
    "META-INF/versions/", "BOOT-INF/lib/app.jar", "inside.WAR", "lib.ear", "a/" * 64 + "resource",
])
def test_ambiguous_names_and_hidden_archives_are_rejected(entry):
    _reject(_jar(_MAIN, (entry, b"unused")))
    _reject(_jar((entry, b"unused"), _MAIN))


def test_duplicate_name_and_inconsistent_owner_reject_even_when_one_entry_matches():
    with pytest.warns(UserWarning):
        _reject(_jar(_MAIN, _MAIN))
    _reject(_jar(_MAIN, ("shaded/Main.class", b"sample/Main")))
    _reject(_jar(("sample/Other.class", b"sample/Main")))
    _reject(_jar(("sample/Main.class", b"")))
    _reject(_jar(("sample/", b"not empty"), _MAIN))
    _reject(_jar(("module-info.class", b"descriptor only")))
    _reject(_jar((_MANIFEST, b"Manifest-Version: 1.0\n")))


@pytest.mark.parametrize("field", [
    b"Class-Path: lib/other.jar", b"cLaSS-paTh: hidden", b"Class-\r\n Path: hidden",
    b"Multi-Release: true", b"Multi-Release: TRU\n E", b"Launcher-Agent-Class: sample.Plugin",
    b"Extension-List: another", b"Broken", b"X: \x00hidden",
])
def test_manifest_cannot_extend_the_approved_classpath(field):
    _reject(_jar(_MAIN, (_MANIFEST, b"Manifest-Version: 1.0\r\n" + field + b"\r\n\r\n")))


def test_java9_descriptor_does_not_override_classpath_code():
    manifest = (_MANIFEST, b"Manifest-Version: 1.0\nMulti-Release: true\n\n")
    descriptor = ("META-INF/versions/9/module-info.class", b"descriptor only")
    entries = [_MAIN, manifest, descriptor]
    assert set(jvm_jars.read(_jar(*entries), java=17)) == {"sample/Main"}
    for name in ("9/sample/Main.class", "11/module-info.class", "9/config.properties", "9/Module-Info.class"):
        _reject(_jar(*entries, ("META-INF/versions/" + name, b"override")))
    _reject(_jar(_MAIN, descriptor))
    for fields in (b"", b"Multi-Release: false", b"Multi-Release: true\nMulti-Release: true",
                   b"\nName: X\nMulti-Release: true", b"Multi-Release: true\nClass-Path: foreign.jar"):
        _reject(_jar(_MAIN, descriptor, (_MANIFEST, b"Manifest-Version: 1.0\n" + fields + b"\n\n")))


@pytest.mark.parametrize("mode", [
    stat.S_IFLNK << 16, stat.S_IFDIR << 16, stat.S_IFIFO << 16, stat.FILE_ATTRIBUTE_REPARSE_POINT,
    stat.FILE_ATTRIBUTE_DIRECTORY, 8,
])
def test_non_regular_members_including_resources(mode):
    item = zipfile.ZipInfo("assets/data")
    item.external_attr = mode
    _reject(_jar(_MAIN, (item, b"somewhere")))


@pytest.mark.parametrize("extra", [
    b"\x75\x70\x01\x00x", b"\xfe\xca\x00\x00" * 2, b"\xfe\xca\x00", b"\x01\x00\x00\x00",
])
def test_name_overrides_zip64_and_malformed_extra_fields(extra):
    item = zipfile.ZipInfo("note")
    item.extra = extra
    _reject(_jar(_MAIN, (item, b"resource")))


def _groovy_jar(*, version=10, flags=0, method=zipfile.ZIP_DEFLATED, central=b"", change=lambda x: x):
    """Reproduce the redundant local sizes found in the Groovy distribution."""
    data = bytearray(_jar(_MAIN, method=method))
    index = data.index(b"PK\x01\x02")
    packed, size, length = struct.unpack_from("<IIH", data, 18)
    extra = change(struct.pack("<HHQQ", 1, 16, size, packed))
    struct.pack_into("<HH", data, 4, version, flags)
    struct.pack_into("<H", data, 28, len(extra))
    struct.pack_into("<HH", data, index + 6, version, flags)
    struct.pack_into("<H", data, index + 30, len(central))
    data[-22:-22] = central
    data[30 + length:30 + length] = extra
    start = index + len(extra)
    struct.pack_into("<II", data, len(data) - 10, len(data) - 22 - start, start)
    return bytes(data)


def test_groovy_local_sizes_only_repeat_the_ordinary_member_sizes():
    raw = _groovy_jar()
    assert set(jvm_jars.read(raw, java=21)) == {"sample/Main"}
    for pos in range(20):
        broken = bytearray(raw)
        broken[30 + len(_MAIN[0]) + pos] ^= 1
        _reject(bytes(broken))
    for field in (14, 18, 22):
        broken = bytearray(raw)
        struct.pack_into("<I", broken, field, 0xFFFFFFFF)
        _reject(bytes(broken))


@pytest.mark.parametrize("changes", [
    {"version": 45}, {"flags": 0x800}, {"method": zipfile.ZIP_STORED},
    {"change": lambda x: x + x}, {"change": lambda x: x[:12]}, {"change": lambda x: x[:-1]},
    {"change": lambda x: x + b"\xfe\xca\x00\x00"}, {"change": lambda x: b"\xfe\xca\x00\x00" + x},
    {"central": b"\xfe\xca\x00\x00"},
    {"central": struct.pack("<HHQQ", 1, 16, len(_MAIN[1]), len(_MAIN[1]) + 2)},
])
def test_redundant_sizes_cannot_change_archive_interpretation(changes):
    _reject(_groovy_jar(**changes))


@pytest.mark.parametrize("groovy", [False, True])
@pytest.mark.parametrize("field", [28, 30, 32], ids=["name", "extra", "comment"])
def test_last_central_member_cannot_claim_absent_bytes(groovy, field):
    data = _groovy_jar() if groovy else _jar(_MAIN)
    offset = data.index(b"PK\x01\x02") + field
    before, = struct.unpack_from("<H", data, offset)
    for value in (before + 1, before + 256, 65535):
        invalid = bytearray(data)
        struct.pack_into("<H", invalid, offset, value)
        _reject(bytes(invalid))


def test_large_class_library_still_has_a_per_archive_limit():
    entries = [(f"A{i}.class", f"A{i}".encode()) for i in range(5120)]
    assert len(jvm_jars.read(_jar(*entries), java=21)) == 5120
    _reject(_jar(*entries, _MAIN))


def test_every_member_is_verified_and_ambiguous_layouts_are_rejected():
    data = _jar(_MAIN, ("note", b"unchecked?"))
    _reject(data.replace(b"sample/Main.class", b"sample\\Main.class"))
    _reject(data.replace(b"unchecked?", b"corrupted!"))
    _reject(data.replace(b"note", b"no\x00e"))
    _reject(data.replace(b"note", b"nope", 1))
    _reject(data[:-1])
    _reject(data + b"\0")
    _reject(b"prefix" + data)
    _reject(_jar(_MAIN, method=zipfile.ZIP_BZIP2))
    streaming = _jar(_MAIN, buffer=_Streaming)
    _reject(streaming.replace(b"PK\x07\x08", b"PK\x07\x09"))
    _reject(_jar())
    _reject(b"")


def test_deflated_resource_cannot_hide_a_longer_stream_behind_a_short_crc():
    raw = bytearray(_jar(_MAIN, ("note", b"longer"), method=zipfile.ZIP_DEFLATED))
    # Both headers consistently describe a four-byte prefix with a valid CRC.
    # The compressed stream still contains six bytes.
    local = raw.rindex(b"PK\x03\x04")
    central = raw.rindex(b"PK\x01\x02")
    for offset in (local + 14, central + 16):
        struct.pack_into("<I", raw, offset, zlib.crc32(b"long"))
        struct.pack_into("<I", raw, offset + 8, 4)
    _reject(bytes(raw))


def test_budgets_are_applied_before_accepting_partial_results(monkeypatch):
    _reject(_jar(_MAIN, ("resource", b"A" * 200_000), method=zipfile.ZIP_DEFLATED))
    _reject(_jar(_MAIN, ("huge.class", b"x" * (2 * 1024 * 1024 + 1))))
    pair = _jar(_MAIN, ("Other.class", b"Other"))
    for attr in ("_MAX_EXPANDED", "_MAX_ENTRIES", "_MAX_CLASSES", "_MAX_JAR", "_MAX_METHODS", "_MAX_CALLS"):
        with monkeypatch.context() as context:
            context.setattr(jvm_jars, attr, 1)
            _reject(pair)


@pytest.mark.parametrize("java", [None, "17", True, 7, 22, 21.0])
def test_invalid_targets_do_not_parse_members(java):
    _reject(_jar(_MAIN), java=java)
