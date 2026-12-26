"""The edit is byte-local even for escaped keys and repeated sibling names."""
import json

import pytest

from scripts.flag_edit import Blocked, disable


def _reject(raw, reason, keys=None):
    with pytest.raises(Blocked) as caught:
        disable(raw, ["enabled"] if keys is None else keys)
    assert caught.value.reason == str(caught.value) == reason
    assert caught.value.args == (reason,)


def test_only_selected_token_changes_with_multibyte_prefix_crlf_and_decoys():
    prefix = (
        ' \r\n{\r\n\t"note" : "привет 🌳 你好 \\"enabled\\":true",\r\n'
        '  "other" : { "enabled":true, "ratio": 1.2300e+02 },\r\n'
        '  "modes": [ {"enabled": true}, "true", false, null ],\r\n'
        '  "features": {"other": {"enabled": true}, "enabled" \t:\r\n\t'
    ).encode()
    suffix = ', "name": "\\u0436" },\r\n  "enabled":true, "end": "⚑"\r\n}\r\n'.encode()
    raw = prefix + b"true" + suffix
    keys = ["features", "enabled"]
    updated = disable(raw, keys)
    assert updated == prefix + b"false" + suffix
    assert disable(updated, keys) is updated
    assert keys == ["features", "enabled"]
    expected = json.loads(raw)
    expected["features"]["enabled"] = False
    assert json.loads(updated) == expected


def test_decoded_path_handles_escapes_in_values_and_keys_without_rewriting():
    raw = (br'{"message":"\\ \" : } { [ ] , true","mo\u0064es":{"\u0065nabled":true},'
           br'"literal":"\ud83d\ude00","\u0065nabled":true}')
    assert disable(raw, ["modes", "enabled"]) == raw.replace(b":true}", b":false}", 1)


def test_flag_already_false_leaves_original_bytes_including_other_true_tokens():
    raw = b'{ "enabled": false, "other": {"enabled":true}, "text":"true" }\r\n'
    assert disable(raw, ["enabled"]) is raw


@pytest.mark.parametrize("spaces", ["", " ", "\t", "\r\n", " \t\r\n "])
@pytest.mark.parametrize("sibling", ["true", "false", '"true"', "{}", "[]", "null", "-0", "1.0e-03"])
def test_skip_whole_siblings_and_whitespace(spaces, sibling):
    prefix = f'{spaces}{{{spaces}"value"{spaces}:{spaces}{sibling}{spaces},{spaces}"enabled"{spaces}:{spaces}'
    suffix = f'{spaces}}}{spaces}'
    assert disable((prefix + "true" + suffix).encode(), ["enabled"]) == (prefix + "false" + suffix).encode()


def test_maximum_path_length_and_repeated_segments():
    keys = ["A_" + "1" * 60 + "-", "B", "a-2", "same", "same", "same", "flag_3", "Z"]
    parts = "".join('{"other":true,"' + key + '":' for key in keys)
    assert disable((parts + "true" + "}" * 8).encode(), keys) == (parts + "false" + "}" * 8).encode()


@pytest.mark.parametrize("keys", [
    (), ("enabled",), "enabled", [], ["enabled"] * 9, [None], [b"enabled"], ["enabled", 1],
    [""], ["a" * 64], ["0"], ["_name"], ["-flag"], ["a.b"], ["a/b"], ["name "], ["n\n"],
    ["a\x00"], ["é"], ["а"], ["__proto__"], ["constructor"], ["cache", "PrOtOtYpE"],
    ["CONSTRUCTOR", "enabled"],
])
def test_invalid_or_reserved_selector(keys):
    _reject(b'{"private":true}', "invalid_flag_path", keys)


@pytest.mark.parametrize("raw", [
    b"{}", b'{"Enabled":true}', b'{"features":{"enabled":true}}',
    br'{"private":"\"enabled\":true"}', br'{"private":[{"enabled":true}]}',
])
def test_missing_path_never_uses_text_or_descendant_matches(raw):
    _reject(raw, "flag_path_missing")


def test_missing_nested_value_with_same_named_sibling():
    _reject(b'{"flags":{},"enabled":true}', "flag_path_missing", ["flags", "enabled"])


@pytest.mark.parametrize("value", [b"1", b"0", b"null", b'"true"', b'"false"', b"[]", b"{}", b"[true]"])
def test_only_a_boolean_can_be_disabled(value):
    _reject(b'{"enabled":' + value + b"}", "flag_not_boolean")


@pytest.mark.parametrize("value", [b"null", b"true", b"1", b'"private"', b'[{"enabled":true}]'])
def test_root_and_intermediate_values_must_be_objects(value):
    _reject(value, "flag_not_object")
    _reject(b'{"private":' + value + b"}", "flag_not_object", ["private", "enabled"])


@pytest.mark.parametrize("raw", [
    b'{"enabled":true,"enabled":true}',
    br'{"enabled":true,"e\u006eabled":false}',
    br'{"pri\u0076ate":1,"private":2,"enabled":true}',
    b'{"enabled":false,"other":[{"private":1,"private":null}]}',
    b'{"enabled":true,"other":{"nested":{"private":false,"private":true}}}',
    '{"enabled":true,"😀":3,"\\ud83d\\ude00":4}'.encode(),
])
def test_duplicate_decoded_keys_anywhere_block_even_noop(raw):
    _reject(raw, "duplicate_flag_key")


@pytest.mark.parametrize("raw", [
    b"", b" ", b'{"enabled":true}{}', b'{"enabled":true,}', b'{"enabled": true //comment\n}',
    b'{enabled:true}', b'{"enabled":True}', b'{"enabled":true\x00}', b'{"enabled":true, "private":"\t"}',
    b'{"enabled":true,"private":01}', b'{"enabled":false,"private":NaN}',
    b'{"enabled":true,"other":[Infinity]}', b'{"enabled":true,"other":-Infinity}',
    b'{"enabled":true,"other":1e9999}', b'{"enabled":true} private token',
])
def test_malformed_and_nonfinite_values_anywhere(raw):
    _reject(raw, "invalid_flag_json")


@pytest.mark.parametrize("raw", [
    b'\xef\xbb\xbf{"enabled":true}', b'{"enabled":true, "private":"\xff"}',
    b'{"enabled":true, "private":"\xed\xa0\x80"}', br'{"enabled":true,"private":"\ud800"}',
    br'{"enabled":true,"\udc00":0}', '{"enabled":true}'.encode("utf-16"),
    '{"enabled":true}', bytearray(b'{"enabled":true}'), None,
])
def test_encoding_must_be_utf8_bytes_without_bom_or_unpaired_surrogates(raw):
    _reject(raw, "invalid_flag_encoding")


def test_input_and_result_limit_uses_bytes_and_counts_boolean_growth():
    prefix = '{"private":"🌳", "enabled":'.encode()
    before = (prefix + b"true}").ljust(128 * 1024 - 1)
    after = (prefix + b"false}").ljust(128 * 1024)
    assert disable(before, ["enabled"]) == after
    assert disable(after, ["enabled"]) is after
    _reject(before + b" ", "flag_file_limit")
    _reject(after + b" ", "flag_file_limit")


@pytest.mark.parametrize("sibling", [
    b"[" * 34 + b"0" + b"]" * 34,
    b'{"node":' * 33 + b"false" + b"}" * 33,
    b"[" + b"0," * 8192 + b"0]",
    b"1" * 257,
])
def test_structure_limits_apply_to_unrelated_values(sibling):
    _reject(b'{"enabled":false,"private":' + sibling + b"}", "flag_file_limit")
