"""Verify literal Zig package data, identity boundaries and unsupported declarations."""
import base64
import struct
import zlib

import pytest

from scripts import zig_manifest


_MINIMAL = b'.{.name=.sample,.version="1.0.0",.paths=.{""}}'
_FINGERPRINT = 0xF10B76C3_12345678
# Captured with Zig 0.15.2 on an authored two-file selection.
_TOKEN = "sample-1.0.0-eFY0EpsAAADdU1U2PBdqdOmmPMp5kRR3hjiufGPSa4Dv"


def _extra(fields):
    return _MINIMAL[:-1] + b"," + fields.encode() + b"}"


def _manifest(entries):
    return _extra(".dependencies=.{" + entries + "},")


def _token(name="sample", version="1.0.0", low=0x12345678, size=155):
    payload = struct.pack("<II", low, size) + b"\xff" + b"\xfb\xef\xff" * 8
    return name + "-" + version + "-" + base64.urlsafe_b64encode(payload).decode("ascii")


@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_keep_aliases_lazy_flags_and_opaque_sources(eol):
    text = '''// π and a disabled dependency .hidden=.{.path="/hidden"},
.{
    .fingerprint = 0xF10B76C3_12345678, // Removing this changes identity.
    .dependencies = .{
        .@"http-client" = .{
            .hash = "TOKEN",
            .lazy = true,
            .url = "https://github.com/acme/demo/archive/a.tar.gz",
        },
        .@"test" = .{ .path = "../private", .lazy = false },
        .sameName = .{ .url = "git+https://example.invalid/same#branch", .hash = "opaque" },
        .no_hash = .{ .url = "file:///never-read" }
    },
    .name = .sample,
    .minimum_zig_version = "0.15.2",
    .version = "1.0.0",
    .paths = .{ "build.zig.zon", "src", "extra/status.json", },
} // no newline'''
    raw = text.replace("TOKEN", _TOKEN).replace("\n", eol).encode()
    assert zig_manifest.read(raw) == {
        "name": "sample", "version": "1.0.0", "fingerprint": _FINGERPRINT,
        "paths": ["build.zig.zon", "src", "extra/status.json"],
        "dependencies": {
            "http-client": {"url": "https://github.com/acme/demo/archive/a.tar.gz",
                            "path": None, "hash": _TOKEN, "lazy": True},
            "test": {"url": None, "path": "../private", "hash": None, "lazy": False},
            "sameName": {"url": "git+https://example.invalid/same#branch", "path": None,
                         "hash": "opaque", "lazy": False},
            "no_hash": {"url": "file:///never-read", "path": None, "hash": None, "lazy": False},
        },
    }


@pytest.mark.parametrize("name", ["x", "_sample", "a" * 32, "Upper_123"])
def test_optional_root_fingerprint_and_empty_dependencies(name):
    raw = _MINIMAL.replace(b"sample", name.encode())
    expected = {"name": name, "version": "1.0.0", "fingerprint": None, "paths": [""], "dependencies": {}}
    assert zig_manifest.read(raw) == expected
    with_empty = raw[:-1] + b", .dependencies = . {}, .minimum_zig_version = \"0.0.0\", }"
    assert zig_manifest.read(with_empty) == expected
    fp = zlib.crc32(name.encode()) << 32 | 1
    actual = raw[:-1] + f",.fingerprint={fp:#x}".encode() + b"}"
    assert zig_manifest.read(actual) == dict(expected, fingerprint=fp)


def test_native_token_decodes_fixed_length_payload():
    assert zig_manifest.identity(_TOKEN) == ("sample", "1.0.0", _FINGERPRINT, 155)
    token = _token("A" * 32, "999999.999999.999999", 0xfffffffe, 32 << 20)
    assert "-" in token[-44:] and "_" in token[-44:]
    fp = zlib.crc32(b"A" * 32) << 32 | 0xfffffffe
    assert zig_manifest.identity(token) == ("A" * 32, "999999.999999.999999", fp, 32 << 20)
    assert zig_manifest.identity(_token("x", "0.0.0", 1, 1)) == ("x", "0.0.0", zlib.crc32(b"x") << 32 | 1, 1)


@pytest.mark.parametrize("token", [
    None, 1, {}, [], b"token", "", _TOKEN + "=", _TOKEN + "\n", _TOKEN[1:-1],
    _TOKEN[:-1] + "+", _TOKEN[:-1] + "/", _TOKEN[:-1] + "ü", _TOKEN.replace("-eFY", "_eFY"),
    "N-V-__8AAAYAAAB4JJEcCp3tOTV_C8hWakTpG08sM67DtIti", _token(low=0), _token(low=0xffffffff),
    _token(size=0), _token(size=(32 << 20) + 1), _token(name="a" * 33), _token(name="struct"),
    _token(name="a/b"), _token(name="2bad"), _token(name="dep-x"), _token(name="foo.bar"),
    _token(version="v1.0.0"), _token(version="00.0.0"), _token(version="1.0.0-dev"),
    _token(version="1.0.0+build"), _token(version="1000000.0.0"), "x" * 5000,
])
def test_reject_unsupported_or_malformed_identities(token):
    with pytest.raises(ValueError):
        zig_manifest.identity(token)


@pytest.mark.parametrize("raw", [
    1, True, None, [], {}, bytearray(_MINIMAL), _MINIMAL.decode(), b"", b".{}", b"{}", b".{.paths=.{\"\"}}",
    b"//nothing\n", b"\xff" + _MINIMAL, b"\xef\xbb\xbf" + _MINIMAL, _MINIMAL + b"\r",
    _MINIMAL + b"\0", _MINIMAL + b",", _MINIMAL + b";", _MINIMAL * 2, _MINIMAL + b" unexpected",
    b"/// doc\n" + _MINIMAL, b"//! doc\n" + _MINIMAL, b"// hidden\t" + _MINIMAL,
    "// hidden\u2028".encode() + _MINIMAL, "// hidden\u2029".encode() + _MINIMAL,
    "// hidden\u0085".encode() + _MINIMAL, b"// x\x00\n" + _MINIMAL,
    _MINIMAL.replace(b".name", b".namex"), _MINIMAL.replace(b".name", b". name.unknown"),
    _MINIMAL.replace(b"sample", b"sample-x"), _MINIMAL.replace(b"sample", b'@"sample-x"'),
    _MINIMAL.replace(b"sample", b"error"), _MINIMAL.replace(b"sample", b"z" * 33),
    _MINIMAL.replace(b".sample", b'"sample"'), _MINIMAL.replace(b".sample", b"sample"),
    _MINIMAL.replace(b".sample", b".0sample"), _MINIMAL.replace(b".sample", b".sample()"),
    _MINIMAL.replace(b".sample", b".sample //,.version"), _MINIMAL.replace(b".version", b"..version"),
    _MINIMAL.replace(b",.", b" ."), _MINIMAL.replace(b",.", b",,."), _MINIMAL.replace(b",.", b"; ."),
    _MINIMAL.replace(b"=", b"=="), _MINIMAL.replace(b"=", b":"), _MINIMAL.replace(b".paths", b".packages"),
    _MINIMAL.replace(b".paths", b'.@"paths"'), _MINIMAL.replace(b".paths", b".path"),
    _MINIMAL.replace(b'.paths=.{""}', b'.dependencies=.{}'),
    _MINIMAL.replace(b'.version="1.0.0"', b'.dependencies=.{}'),
    _MINIMAL.replace(b'.name=.sample', b'.dependencies=.{}'),
    _extra(".name=.sample"), _extra('.version="1.0.0"'), _extra(".dependencies=.{},.dependencies=.{}"),
    _extra(".paths=.{\"src\"}"), _extra(".fingerprint=null"), _extra(".fingerprint=0x0000000012345678"),
    _extra(".fingerprint=0xf10b76c300000000"), _extra(".fingerprint=0xf10b76c3ffffffff"),
    _extra(".fingerprint=0xf10b76c3__12345678"), _extra(".fingerprint=0xf10b76c312345678_"),
    _extra(".fingerprint=0x0f10b76c312345678"), _extra(".fingerprint=0xf10b76c312345678+0"),
    _extra(".fingerprint=0xF10B76C312345678,.fingerprint=0xF10B76C312345678"),
    _extra('.minimum_zig_version="0.15.3"'), _extra('.minimum_zig_version="0.15.2-dev"'),
    _extra('.custom="not supported"'), _extra('.dependencies=@import("never")'),
    _extra('.dependencies=.{.a=.{.path="x"}} ++ .{}'), _extra(".dependencies=" + ".{" * 10000 + "}" * 10000),
])
def test_invalid_literal_documents_fail_closed(raw):
    with pytest.raises(ValueError):
        zig_manifest.read(raw)


@pytest.mark.parametrize("version", [
    "", "1", "1.0", "v1.0.0", "1.0.0-beta", "1.0.0+test", "1.0.0 ", "0.00.1",
    "01.2.3", "1.0.09", "1000000.0.0", "1.0.١", "1.0.0\\n", "1.0.0\n", '1" ++ ".0.0',
])
def test_only_canonical_stable_versions(version):
    with pytest.raises(ValueError):
        zig_manifest.read(_MINIMAL.replace(b"1.0.0", version.encode()))


@pytest.mark.parametrize("entries", [
    '.codec=.{.path="x"},.codec=.{.path="x"}', '.codec=.{.path="x"},.@"codec"=.{.path="y"}',
    '.@"codec"=.{.path="x"},.codec=.{.url="y"}', '.@"alias/name"=.{.path="x"}',
    '.@"alias.name"=.{.path="x"}', '.@ "alias"=.{.path="x"}', '.@"a\\x62"=.{.path="x"}',
    '.@"1_"=.{}', '.@"a-b"=.{}', '.2fast=.{.path="x"}', '.test=.{.path="x"}',
    '.pkg-x=.{.path="x"}', '.a=.{.hash="opaque"}', '.a=.{.lazy=true}',
    '.a=.{.path=""}', '.a=.{.url=""}', '.a=.{.url="x",.hash=""}',
    '.a=.{.path="x",.url="x"}', '.a=.{.path="x",.hash="x"}', '.a=.{.url="x",.url="z"}',
    '.a=.{.url="x",.hash="b",.hash="c"}', '.a=.{.path="x",.lazy=true,.lazy=false}',
    '.a=.{.lazy=1,.path="x"}', '.a=.{.lazy=True,.path="x"}', '.a=.{.lazy="false",.path="x"}',
    '.a=.{.lazy=false or true,.url="x"}', '.a=.{.url="x" ++ "y"}', '.a=.{.url=@import("x")}',
    '.a=.{.url="x",.unknown="y"}', '.a=.{.url="x",.lazy=true,.path="y",.hash="x"}',
    '.a=.{.url="https://private.invalid/a b"}', '.a=.{.url="never\\\\touch"}',
    '.a=.{.url="x",.hash="x\\n"}', '.a=.{.url="x",.hash="y\nz"}', '.a=.{.url="ü"}',
    '.a=.{.url="x",.hash="' + "x" * 257 + '"}', '.a=.{.url="' + "x" * 2049 + '"}',
    '.' + "a" * 129 + '=.{.path="x"}', '.@"' + "a" * 129 + '"=.{.path="x"}',
    '.a=.{.url="private" //\t,.hash="x"\n}', '.a=.{.url="private",.lazy=false // }\n',
])
def test_decline_ambiguous_or_unmodeled_references(entries):
    with pytest.raises(ValueError) as error:
        zig_manifest.read(_manifest(entries))
    assert "private" not in str(error.value)


@pytest.mark.parametrize("paths", [
    "", '"", "src"', '"src","src"', '"src","SRC"', '"src/"', '"src//internal"', '"/src"', '"."',
    '"src/.."', '"../src"', '"./src"', '"src/./data"', '"src/../other"', '"\\x73rc"', '"src\\\\test"',
    '"D:/src"', '"src:thing"', '"é"', '"hidden\\x00"', '"a b"', '"src."',
    '"' + "a" * 129 + '"', '"' + "part/" * 105 + 'end"', '"src"+"other"', '.{.dir="src"}', 'foo()',
])
def test_ambiguous_path_filters_are_never_applied(paths):
    with pytest.raises(ValueError):
        zig_manifest.read(_MINIMAL.replace(b'""', paths.encode()))


def test_document_dependency_and_path_limits_are_inclusive():
    limit = (256 << 10) - len(_MINIMAL) - 2
    raw = _MINIMAL + b"//" + b"x" * limit
    assert zig_manifest.read(raw)["name"] == "sample"
    with pytest.raises(ValueError):
        zig_manifest.read(raw + b"x")
    entries = ",".join(f'.d{i}=.{{.path="local"}}' for i in range(512))
    assert len(zig_manifest.read(_manifest(entries))["dependencies"]) == 512
    with pytest.raises(ValueError):
        zig_manifest.read(_manifest(entries + ',.extra=.{.path="local"}'))
    paths = b",".join(f'"file{i}"'.encode() for i in range(128))
    assert len(zig_manifest.read(_MINIMAL.replace(b'""', paths))["paths"]) == 128
    with pytest.raises(ValueError):
        zig_manifest.read(_MINIMAL.replace(b'""', paths + b',"one-more"'))
