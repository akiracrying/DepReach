"""Disable a single explicitly selected JSON boolean in captured UTF-8 bytes."""
import json
import math
import re


_MAX_BYTES = 128 * 1024
_MAX_DEPTH = 32
_MAX_VALUES = 8192
_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,62}")
_SPACE = re.compile(r"[ \t\r\n]*")


class Blocked(Exception):
    """Only fixed reason codes cross the caller boundary."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Blocked("duplicate_flag_key")
        result[key] = value
    return result


def _integer(token):
    if len(token) > 256:
        raise Blocked("flag_file_limit")
    return int(token)


_DECODER = json.JSONDecoder(object_pairs_hook=_unique, parse_int=_integer)


def _document(text):
    root = _DECODER.decode(text)
    pending = [(root, 0)]
    count = 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if count > _MAX_VALUES or depth > _MAX_DEPTH:
            raise Blocked("flag_file_limit")
        if isinstance(value, dict):
            for key, child in value.items():
                key.encode("utf-8")  # Reject lone surrogates in JSON escapes.
                pending.append((child, depth + 1))
        elif isinstance(value, list):
            pending.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            value.encode("utf-8")
        elif isinstance(value, float) and not math.isfinite(value):
            raise Blocked("invalid_flag_json")
    return root


def _after(text, cursor, delimiter):
    cursor = _SPACE.match(text, cursor).end()
    if text[cursor:cursor + 1] != delimiter:
        raise Blocked("invalid_flag_json")
    return _SPACE.match(text, cursor + 1).end()


def _locate(text, root, keys):
    # The complete document has already passed strict validation. Skip whole
    # sibling values with the same decoder, including any nested string decoys.
    cursor, current = 0, root
    for key in keys:
        if not isinstance(current, dict):
            raise Blocked("flag_not_object")
        if key not in current:
            raise Blocked("flag_path_missing")
        cursor = _after(text, cursor, "{")
        while True:
            label, end = _DECODER.raw_decode(text, cursor)
            cursor = _after(text, end, ":")
            if label == key:
                break
            _, end = _DECODER.raw_decode(text, cursor)
            cursor = _after(text, end, ",")
        current = current[key]
    if type(current) is not bool:
        raise Blocked("flag_not_boolean")
    return current, cursor


def disable(raw: bytes, keys: list[str]) -> bytes:
    """Preserve every original byte except the selected true token, if present."""
    if (type(keys) is not list or not 1 <= len(keys) <= 8
            or any(type(key) is not str or not _KEY.fullmatch(key)
                   or key.lower() in {"constructor", "prototype"} for key in keys)):
        raise Blocked("invalid_flag_path")
    if type(raw) is not bytes or raw.startswith(b"\xef\xbb\xbf"):
        raise Blocked("invalid_flag_encoding")
    if len(raw) > _MAX_BYTES:
        raise Blocked("flag_file_limit")
    try:
        text = raw.decode("utf-8")
        root = _document(text)
        enabled, cursor = _locate(text, root, keys)
        if not enabled:
            return raw
        if len(raw) == _MAX_BYTES:
            raise Blocked("flag_file_limit")
        # JSONDecoder reports character offsets. Slice the original bytes so
        # whitespace, escapes, number spelling and all other keys are untouched.
        start = len(text[:cursor].encode("utf-8"))
        if raw[start:start + 4] != b"true":
            raise Blocked("invalid_flag_json")
        return raw[:start] + b"false" + raw[start + 4:]
    except UnicodeError:
        raise Blocked("invalid_flag_encoding") from None
    except RecursionError:
        raise Blocked("flag_file_limit") from None
    except (ValueError, OverflowError):
        raise Blocked("invalid_flag_json") from None
