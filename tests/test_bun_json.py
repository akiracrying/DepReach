"""Synthetic Bun lock syntax and package manifest boundaries."""
import json

import pytest

from scripts import bun_json


def _reject(raw, *, jsonc=True):
    with pytest.raises(ValueError, match="^invalid_bun_json$") as exc:
        bun_json.load(raw, jsonc=jsonc)
    assert exc.value.__context__ is None


def test_bun_lock_preserves_urls_and_quoted_comment_markers():
    raw = br'''// Generated lock
    {
      "lockfileVersion" /* key */ : 1,
      "workspaces": {
        "": {"dependencies": {"@demo/app": "^1.0.0",},},
      }, /* "duplicate": [,
               braces } ] and // a comment */
      "packages": {
        "@demo/app": [
          "@demo/app@1.2.3",
          "https://example.invalid/a//b/*literal*/?q=,]",
          {"quoted": "\"// not a comment,}\"", "slashes": "\\\\",},
          "sha512-a//*z==", // final item
        ] /**/,
      },
    } // EOF'''
    lock = bun_json.load(b"\xef\xbb\xbf" + raw)
    assert lock == {
        "lockfileVersion": 1,
        "workspaces": {"": {"dependencies": {"@demo/app": "^1.0.0"}}},
        "packages": {"@demo/app": ["@demo/app@1.2.3", "https://example.invalid/a//b/*literal*/?q=,]",
                                    {"quoted": '"// not a comment,}"', "slashes": "\\\\"}, "sha512-a//*z=="]},
    }


@pytest.mark.parametrize("line_end", [b"\n", b"\r", b"\r\n"])
def test_line_comment_stops_at_each_json_newline(line_end):
    assert bun_json.load(b'{// private' + line_end + b'"name":/**/"demo"//x' + line_end + b'}') == {"name": "demo"}


@pytest.mark.parametrize("jsonc", [True, False])
@pytest.mark.parametrize("ascii_only", [True, False])
def test_manifest_scalars_and_unicode(jsonc, ascii_only):
    data = {"name": "demo", "private": True, "scripts": {"test": 'echo "/*,//*/"'},
            "description": "π 🔐", "homepage": "https://example.invalid/",
            "extra": [None, False, [], {}, 0, -(2**53 - 1), 2**53 - 1]}
    raw = json.dumps(data, ensure_ascii=ascii_only).encode()
    assert bun_json.load(raw, jsonc=jsonc) == data
    assert bun_json.load(b"\xef\xbb\xbf" + raw, jsonc=jsonc) == data


@pytest.mark.parametrize("raw", [
    b"// comment\n{}", b"{}/*end*/", b"{/**/}", b'{"a":1,}', b'{"a":[1,]}', b'{"a":[1,/*tail*/]}',
])
def test_extensions_are_restricted_to_lockfiles(raw):
    assert isinstance(bun_json.load(raw), dict)
    _reject(raw, jsonc=False)


@pytest.mark.parametrize("raw", [
    b'{"n":1/**/2}', b'{"n":-/**/1}', b'{"a":tr/**/ue}', b'{"a":nu// x\nll}',
    b'{"a":"x"/*join*/"y"}', b'{"a":1/*missing comma*/"b":2}', b'{"a"/*no colon*/1}',
    b'{"a":1,/*x*/"a":2}', b'{/*x*/,}', b'{"a":[/**/,]}', b'{"a":[1,/*x*/,]}',
    b'{}/*', b'{}/*/', b'{"a":1// missing closing brace}', b'{/a/}', b'{} // x\n {}',
])
def test_comments_cannot_join_tokens_or_hide_missing_syntax(raw):
    _reject(raw)


@pytest.mark.parametrize("raw", [
    b"", b" ", b"[]", b"null", b"false", b'"private-secret"', b"{}{}", b'{"a":true}x',
    b"{a:1}", b"{'a':1}", b"{,}", b'{"a":}', b'{"a":1,,}', b'{"a":[,]}', b'{"a":[1,,2]}',
    b'{"private-secret":1,"private-secret":2}', br'{"p":{"key":1,"\u006bey":2}}',
    b'{"a":"private-secret\x00"}', b'{"a":"\x1f"}', b'{"a":"\n"}', b'{"a":"\xff"}',
    br'{"a":"\x20"}', br'{"a":"\uD800"}', br'{"\udc00":0}', br'{"s":"\udfff\ud800"}',
    b'\xef\xbb\xbf\xef\xbb\xbf{}', b'\x0b{}', b'\xc2\xa0{}', b'{"x":\xef\xbb\xbf0}',
    b"\xff\xfe{\x00}\x00", b'{"private-secret": ["unfinished',
])
def test_malformed_or_ambiguous_documents_have_one_redacted_error(raw):
    for mode in (True, False):
        _reject(raw, jsonc=mode)


@pytest.mark.parametrize("token", [
    b"1.0", b"1e3", b"1e9999", b"+1", b"01", b"0x1", b"NaN", b"Infinity", b"-Infinity",
    b"9007199254740992", b"-9007199254740992", b"9" * 10000,
], ids=lambda token: token.decode()[:22])
def test_numbers_must_be_exact_safe_integers(token):
    for mode in (True, False):
        _reject(b'{"n":' + token + b"}", jsonc=mode)


def test_limits_include_root_object_keys_containers_and_values():
    def nested(levels):
        return b'{"a":' + b"[" * levels + b"0" + b"]" * levels + b"}"

    def array(size):
        return b'{"a":[' + b"0," * (size - 1) + b"0]}"

    assert bun_json.load(nested(46))
    _reject(nested(47))
    _reject(nested(10000))
    assert len(bun_json.load(array(249997))["a"]) == 249997
    _reject(array(249998))


def test_byte_limit_applies_before_decode_and_includes_comments_and_bom():
    raw = b"\xef\xbb\xbf{}//".ljust(16 * 1024 * 1024)
    assert bun_json.load(raw) == {}
    _reject(raw + b" ")
