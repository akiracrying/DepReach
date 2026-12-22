"""Use synthetic requirements bytes only. No package manager, files or downloads."""
import codecs

import pytest

from scripts.hashed_pins import Pin, parse_hashed, render_hashed


_OLD = "aB" * 32
_NEW = "cD" * 32
_HASH = "--hash=sha256:" + _OLD
_ONE = "demo==1.0 " + _HASH


def test_original_spelling_physical_lines_and_byte_exact_token_changes():
    def source(first, last):
        return codecs.BOM_UTF8 + (
            f"# coding: utf-8\r\n# Совпадение 1.0 {_HASH}\r\n \t\r\n"
            f"\tAcme_Pkg.name \t==\t{first[0]}  \\\r\n  --hash=sha256:{first[1]}  # keep 1.0 {_OLD}\r\n"
            f" {_ONE}   \n# unchanged\n"
            f"last=={last[0]} --hash=sha256:{last[1]}\t# no final newline"
        ).encode()

    raw = source(("1.0", _OLD), ("1.2.3.4", _OLD))
    assert parse_hashed(raw) == {
        "acme-pkg-name": Pin(4, "Acme_Pkg.name", "1.0", _OLD.lower()),
        "demo": Pin(6, "demo", "1.0", _OLD.lower()),
        "last": Pin(8, "last", "1.2.3.4", _OLD.lower()),
    }
    updates = {"last": ("2", "0" * 64), "acme-pkg-name": ("20.40.60", _NEW)}
    assert render_hashed(raw, updates) == source(("20.40.60", _NEW.lower()), ("2", "0" * 64))
    assert render_hashed(raw, {}) == raw


@pytest.mark.parametrize("separator", [" ", "   ", " \\\n", "\\\n  ", " \\\r\n    "])
def test_pip_has_a_literal_space_after_joining(separator):
    raw = f"X==0.1{separator}{_HASH}\n".encode()
    assert parse_hashed(raw) == {"x": Pin(1, "X", "0.1", _OLD.lower())}
    assert render_hashed(raw, {"x": ("1.2", _NEW)}) == f"X==1.2{separator}--hash=sha256:{_NEW.lower()}\n".encode()


@pytest.mark.parametrize("separator", [
    "", "\t", " \t", "\\\n", " \\\n\t", " \\ \n ", " \\\n\n ", " \\\n  \\\n  ", " # hidden ", " \\\n# ",
    "\n ", "\r", "\xa0", "\u2009", "\u2028", "\x0b", "\f",
])
def test_ambiguous_or_unjoined_options_are_rejected(separator):
    assert parse_hashed(f"demo==1{separator}{_HASH}".encode()) is None


@pytest.mark.parametrize("row", [
    "demo==1.0", "demo==1.0 # " + _HASH, "-r private.txt", "-c constraints.txt", "--require-hashes",
    "--index-url https://example.invalid", "-e ./demo", "git+https://example.invalid/project#egg=demo",
    "demo @ file:///demo.whl " + _HASH, "demo[extra]==1 " + _HASH, "demo==1; python_version > '3' " + _HASH,
    "demo>=1 " + _HASH, "demo===1 " + _HASH, ".demo==1 " + _HASH, "demo-==1 " + _HASH,
    "a" * 201 + "==1 " + _HASH, _ONE + " --no-deps", _ONE + " --config-settings=key=value",
    _ONE + " " + _HASH, _ONE + " \\\n    " + _HASH, _ONE + " \\", _ONE + " \\# comment",
    _ONE + "# no separator", _ONE + " # hidden \\  ", "# hidden \\\n" + _ONE,
    _ONE.replace("sha256", "sha512"), _ONE.replace("--hash=", "--hash "), _ONE.replace("=", " = "),
    _ONE[:-1], _ONE + "a", _ONE[:-1] + "z", _ONE + "\nplain==1",
    "Acme.Name==1 " + _HASH + "\nacme_name==2 " + _HASH, _ONE + "\n" + _ONE,
])
def test_reject_entire_file_on_any_unsupported_row(row):
    raw = ("good==1 " + _HASH + "\n" + row + "\n").encode()
    assert parse_hashed(raw) is None
    with pytest.raises(ValueError, match="^Invalid hashed requirements update$"):
        render_hashed(raw, {"good": ("2", _NEW)})


@pytest.mark.parametrize("version", [
    "", "01", "1.00", "1.", "1..2", "2.*", "v2", "1!2", "2rc1", "2.post1", "2+local", "2,!=3",
    "2\nprivate==1", "1" * 81,
])
def test_stable_numeric_versions_are_required_for_both_sides(version):
    assert parse_hashed(f"demo=={version} {_HASH}".encode()) is None
    with pytest.raises(ValueError, match="^Invalid hashed requirements update$"):
        render_hashed(_ONE.encode(), {"demo": (version, _NEW)})


@pytest.mark.parametrize("bad", [
    b"\xff", b"\x00", b"\x1f", b"\x7f", b"\xc2\x85", b"\r", "\u2028".encode(), "\u2029".encode(),
    "\u202e".encode(), "\ufeff".encode(), b"coding: utf-7", b"-*- coding: private-codec -*-",
])
def test_no_hidden_lines_or_ambiguous_codec_in_comments(bad):
    assert parse_hashed(b"# header\n# " + bad + b" comment\n" + _ONE.encode()) is None


def test_ascii_header_requires_ascii_contents():
    raw = b"# -*- coding: ascii -*-\n" + _ONE.encode()
    assert render_hashed(raw, {}) == raw
    assert parse_hashed(raw + " # версия".encode()) is None


@pytest.mark.parametrize("raw", [None, "", b"", b"\n # comment only", bytearray(_ONE.encode())])
def test_require_nonempty_bytes_with_at_least_one_pin(raw):
    assert parse_hashed(raw) is None
    with pytest.raises(ValueError):
        render_hashed(raw, {})


@pytest.mark.parametrize("updates", [
    None, [], {"Demo": ("2", _NEW)}, {"missing": ("2", _NEW)}, {"demo": None}, {"demo": ("2",)},
    {"demo": ["2", _NEW]}, {"demo": (2, _NEW)}, {"demo": ("2", None)}, {"demo": ("2", _NEW[:-1])},
    {"demo": ("2", "private" + _NEW)}, {"demo": ("2", "g" * 64)}, {"demo": ("2", _NEW + "\n")},
])
def test_render_requires_known_canonical_keys_and_exact_token_pairs(updates):
    with pytest.raises(ValueError, match="^Invalid hashed requirements update$"):
        render_hashed(_ONE.encode(), updates)


def test_file_pin_and_rendered_size_limits():
    raw = "".join(f"pkg{i}==1 {_HASH}\n" for i in range(63)).encode()
    assert len(parse_hashed(raw)) == 63
    assert parse_hashed(raw + _ONE.encode()) is None
    exact = raw + b"#" + b"x" * (1024 * 1024 - len(raw) - 1)
    assert render_hashed(exact, {}) == exact
    assert parse_hashed(exact + b"x") is None
    with pytest.raises(ValueError):
        render_hashed(exact, {"pkg0": ("1.1", _NEW)})
