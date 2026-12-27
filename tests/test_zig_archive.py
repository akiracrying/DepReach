"""Verify Zig package projections in memory using authored USTAR records."""
from base64 import urlsafe_b64encode
import gzip
from hashlib import sha256
import tarfile

import pytest

from scripts import zig_archive, zig_manifest


_COMMIT = "abcd" * 10
_COMMENT = f"52 comment={_COMMIT}\n".encode()
_SPEC = (b'.{\n    .name = .sample,\n    .version = "1.0.0",\n    .fingerprint = 0xf10b76c312345678,\n'
         b'    .dependencies = .{},\n    .paths = .{"build.zig.zon", "src"},\n}\n')
_WRAPPER = "pkg-" + _COMMIT + "/"
_FILE = _WRAPPER + "build.zig.zon"
_END = bytes(1024)


def _entry(name, body=b"", kind=b"0", *, mode=0o644):
    row = tarfile.TarInfo(name)
    row.type = kind
    row.mode = mode
    row.size = len(body)
    return row.tobuf(tarfile.USTAR_FORMAT) + body + bytes(-len(body) % 512)


def _pack(*rows):
    return gzip.compress(b"".join(rows) + _END, mtime=0)


def _replace(row, offset, raw):
    data = bytearray(row)
    data[offset:offset + len(raw)] = raw
    data[148:156] = b" " * 8
    data[148:156] = f"{sum(data[:512]):06o}\0 ".encode("ascii")
    return bytes(data)


def _refuse(raw, commit=_COMMIT):
    with pytest.raises(ValueError, match="^Invalid Zig source archive$"):
        zig_archive.inspect(raw, commit)


def test_frozen_native_sample_with_git_comment_and_ignored_sibling(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A source archive must stay in memory")

    raw = _pack(_entry("pax_global_header", _COMMENT, b"g"), _entry(_WRAPPER, kind=b"5"),
                _entry(_FILE, _SPEC), _entry(_WRAPPER + "src/data.txt", b"a"),
                _entry(_WRAPPER + "README.md", b"unselected"))
    monkeypatch.setattr(tarfile, "open", forbidden)
    monkeypatch.setattr("subprocess.run", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    manifest, token, size = zig_archive.inspect(raw, _COMMIT)
    assert manifest == zig_manifest.read(_SPEC)
    assert size == len(gzip.decompress(raw))
    # Zig 0.15.2 fetch with the same manifest and one selected byte under src/.
    assert token == "sample-1.0.0-eFY0EpsAAADdU1U2PBdqdOmmPMp5kRR3hjiufGPSa4Dv"
    assert zig_manifest.identity(token) == ("sample", "1.0.0", 0xf10b76c312345678, 155)


@pytest.mark.parametrize("paths,selected", [
    ('""', ["README.md", "src/z", "src/a", "src/sub/file", "src2/a", "a.txt"]),
    ('"build.zig.zon"', []),
    ('"build.zig.zon","src"', ["src/z", "src/a", "src/sub/file"]),
    ('"build.zig.zon","src/sub"', ["src/sub/file"]),
    ('"build.zig.zon","src","src/sub"', ["src/z", "src/a", "src/sub/file"]),
    ('"src/a","build.zig.zon","README.md"', ["src/a", "README.md"]),
    ('"build.zig.zon","missing"', []),
])
def test_only_selected_names_and_bytes_are_hashed_in_lexical_order(paths, selected):
    spec = _SPEC.replace(b'"build.zig.zon", "src"', paths.encode())
    files = {"README.md": b"", "src/z": b"zero", "src/a": b"a", "src/sub/file": b"other",
             "a.txt": bytes(range(256)), "src2/a": b"no prefix matches", "build.zig.zon": spec}
    rows = [_entry(_WRAPPER + name, body) for name, body in files.items()]
    names = sorted([*selected, "build.zig.zon"])
    digests = b"".join(sha256(name.encode() + b"\0\0" + files[name]).digest() for name in names)
    size = sum(len(files[name]) for name in names)
    value = b"\x78\x56\x34\x12" + size.to_bytes(4, "little") + sha256(digests).digest()[:25]
    expected = "sample-1.0.0-" + urlsafe_b64encode(value).decode()
    for ordering in (rows, list(reversed(rows))):
        assert zig_archive.inspect(_pack(*ordering), _COMMIT)[1] == expected


@pytest.mark.parametrize("commit", [None, False, 7, b"a" * 40, "", "a" * 39, "a" * 41, "F" * 40, "g" * 40, "0" * 40])
def test_commit_must_be_a_canonical_full_identifier(commit):
    _refuse(_pack(_entry(_FILE, _SPEC)), commit)


@pytest.mark.parametrize("name,body", [
    ("pax_global_header", _COMMENT.replace(_COMMIT.encode(), b"b" * 40)),
    ("pax_global_header", b"52 comment=" + _COMMIT.upper().encode() + b"\n"),
    ("pax_global_header", b"10 path=x\n"),
    ("pax_global_header", b"10 size=1\n" + _COMMENT),
    ("pax_global_header", _COMMENT + _COMMENT),
    ("pax_global_header", _COMMENT.rstrip()),
    ("pax_global_header", _COMMENT.replace(b"52", b"51")),
    ("other", _COMMENT),
])
def test_global_pax_comment_must_bind_the_same_commit(name, body):
    _refuse(_pack(_entry(name, body, b"g"), _entry(_FILE, _SPEC)))


def test_global_header_is_unique_and_first():
    pax = _entry("pax_global_header", _COMMENT, b"g")
    _refuse(_pack(_entry(_FILE, _SPEC), pax))
    _refuse(_pack(pax, pax, _entry(_FILE, _SPEC)))


@pytest.mark.parametrize("path", [
    "..", ".", "../other", "src/./data", "src/../file", "src//x", "src//", "src/",
    "src/CON", "src/com1.txt", "aux.dat", "NUL", "LPT2", "src/f.", "src/ f.txt", "src/f ", "src/con .txt",
    "src/file:attr", "C:/file", "src\\file", "src/\nname", "src/~file", "/etc", "src/x*",
    "src/\tentry", "/hidden/file", "a/" * 32 + "b", "src/" + "a" * 60 + "/" + "b/" * 33 + "x",
])
def test_refuse_nonportable_or_unsafe_paths_even_when_unselected(path):
    _refuse(_pack(_entry(_FILE, _SPEC), _entry(_WRAPPER + path)))


@pytest.mark.parametrize("paths", [
    ("src/a", "src/a"), ("src/a", "src/A"), ("src/a", "Src/b"),
    ("src", "src/a"), ("src/a", "src"), ("Build.zig.zon",), ("build.zig.zon",),
])
def test_implicit_parents_and_explicit_names_cannot_collide(paths):
    _refuse(_pack(_entry(_FILE, _SPEC), *(_entry(_WRAPPER + name) for name in paths)))


def test_directory_records_must_be_unique_empty_and_unambiguous():
    directory = _entry(_WRAPPER + "src/", kind=b"5")
    spec = _entry(_FILE, _SPEC)
    _refuse(_pack(spec, directory, directory))
    _refuse(_pack(spec, _entry(_WRAPPER + "src/", b"data", b"5")))
    _refuse(_pack(spec, _entry(_WRAPPER + "src//", kind=b"5")))
    _refuse(_pack(spec, _entry(_WRAPPER + "src"), directory))
    _refuse(_pack(spec, directory, _entry(_WRAPPER + "src")))
    raw = _pack(spec, _entry(_WRAPPER + "src/info", b"data"), directory)
    assert zig_archive.inspect(raw, _COMMIT)[0] == zig_manifest.read(_SPEC)


@pytest.mark.parametrize("name", ["build.zig.zon", "wrapper", "/root/path", "./root/path", "other/sub/file",
                                  "private/header", "other/pkg/build.zig.zon"])
def test_all_entries_require_the_same_single_wrapper(name):
    _refuse(_pack(_entry(_FILE, _SPEC), _entry(name, b"data")))


@pytest.mark.parametrize("kind", [b"\0", b"1", b"2", b"3", b"4", b"6", b"7", b"S", b"K", b"L", b"x", b"X"])
def test_unsupported_records_cannot_change_path_or_contents(kind):
    _refuse(_pack(_entry(_FILE, _SPEC), _entry(_WRAPPER + "ignored", kind=kind)))


@pytest.mark.parametrize("offset,body", [
    (0, b"\0"), (0, b"\xff"), (65, b"\0hidden"), (100, b"0004755\0"),
    (108, b"0000009\0"), (116, b"9"), (124, b"\x80"), (124, b"77777777777\0"),
    (136, b"Z"), (157, b"link"), (257, b"ustar "), (263, b"01"),
    (329, b"0000001\0"), (337, b"0000001\0"), (345, b"../"), (345, b"\0name"), (505, b"X"),
])
def test_unsupported_or_ambiguous_ustar_fields_are_rejected_after_checksum(offset, body):
    _refuse(_pack(_replace(_entry(_FILE, _SPEC), offset, body)))


def test_refuse_nonzero_tar_padding_and_missing_or_ambiguous_eof():
    record = _entry(_FILE, _SPEC)
    _refuse(_pack(b"z" + record[1:]))
    _refuse(_pack(record[:-1] + b"z"))
    for tail in (b"", bytes(512), bytes(1023), _END + b"z", _END + b"z" * 512, _END + record):
        _refuse(gzip.compress(record + tail))


@pytest.mark.parametrize("bad", [b"", b"\xff" * 12, b"opaque", None, True, 0, {}, [], "archive"])
def test_reject_non_archive_input_without_disclosing_data(bad):
    _refuse(bad)


def test_refuse_truncated_corrupt_or_concatenated_streams():
    raw = _pack(_entry(_FILE, _SPEC))
    for data in (raw[:-1], raw[:15], raw[:-8] + bytes(8), raw + b"\0", raw + raw, raw + gzip.compress(b"")):
        _refuse(data)


@pytest.mark.parametrize("paths", [b'""', b'"src"', b'"build.zig.zon"', b'"Build.zig.zon"'])
def test_selected_manifest_must_remain_in_the_native_package(paths):
    raw = _pack(_entry(_FILE, _SPEC.replace(b'"build.zig.zon", "src"', paths)))
    if paths in (b'""', b'"build.zig.zon"'):
        assert zig_archive.inspect(raw, _COMMIT)[0]["name"] == "sample"
    else:
        _refuse(raw)


def test_missing_or_unusable_identity_cannot_bind_archive():
    _refuse(_pack(_entry(_WRAPPER + "src/build.zig.zon", _SPEC)))
    _refuse(_pack(_entry(_FILE, kind=b"5")))
    for spec in (b"", b" ", _SPEC.replace(b".fingerprint = 0xf10b76c312345678,", b""),
                 _SPEC.replace(b"f10b76c3", b"f10b76ca"), _SPEC + b" " * (256 << 10)):
        _refuse(_pack(_entry(_FILE, spec)))


def test_entry_limit_and_byte_limits_apply_before_filtering(monkeypatch):
    spec = _entry(_FILE, _SPEC)
    rows = [_entry(_WRAPPER + f"unselected/{i}") for i in range(4095)]
    raw = _pack(spec, *rows)
    size = len(gzip.decompress(raw))
    assert zig_archive.inspect(raw, _COMMIT)[2] == size
    _refuse(_pack(spec, *rows, _entry(_WRAPPER + "extra")))
    monkeypatch.setattr(zig_archive, "_EXPANDED", size)
    monkeypatch.setattr(zig_archive, "_COMPRESSED", len(raw))
    assert zig_archive.inspect(raw, _COMMIT)[2] == size
    monkeypatch.setattr(zig_archive, "_COMPRESSED", len(raw) - 1)
    _refuse(raw)
    monkeypatch.setattr(zig_archive, "_COMPRESSED", len(raw))
    monkeypatch.setattr(zig_archive, "_EXPANDED", size - 1)
    _refuse(raw)
