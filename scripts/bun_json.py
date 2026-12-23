"""Bounded JSON for package.json and JSON with comments and trailing commas for bun.lock."""
import json
import re


_MAX_BYTES = 16 * 1024 * 1024
_MAX_NODES = 250_000
_MAX_DEPTH = 48
_SPACE = re.compile(r"[ \t\r\n]*")
_LINE = re.compile(r"[^\r\n\u2028\u2029]*")
_SURROGATE = re.compile(r"[\ud800-\udfff]")


def _integer(token):
    if len(token) > 17:  # At most 16 decimal digits and an optional minus sign.
        raise ValueError
    value = int(token)
    if abs(value) >= 2**53:
        raise ValueError
    return value


def _unsupported_number(token):
    raise ValueError


_SCALAR = json.JSONDecoder(parse_int=_integer, parse_float=_unsupported_number, parse_constant=_unsupported_number)


class _Reader:
    """Consume comments only where whitespace is legal, never inside a token."""

    def __init__(self, text, jsonc):
        self.text = text
        self.jsonc = jsonc
        self.nodes = self.pos = 0
        self._space()

    def _space(self):
        while True:
            self.pos = _SPACE.match(self.text, self.pos).end()
            if not self.jsonc:
                return
            if self.text.startswith("//", self.pos):
                self.pos = _LINE.match(self.text, self.pos + 2).end()
            elif self.text.startswith("/*", self.pos):
                end = self.text.find("*/", self.pos + 2)
                if end < 0:
                    raise ValueError
                self.pos = end + 2
            else:
                return

    def _take(self, char):
        if not self.text.startswith(char, self.pos):
            return False
        self.pos += 1
        self._space()
        return True

    def value(self, depth):
        # Count keys as nodes too. Never pass a container to the unbounded decoder.
        self.nodes += 1
        if self.nodes > _MAX_NODES or depth > _MAX_DEPTH or self.pos == len(self.text):
            raise ValueError
        char = self.text[self.pos]
        if char not in "{[":
            result, self.pos = _SCALAR.raw_decode(self.text, self.pos)
            if isinstance(result, str) and _SURROGATE.search(result):
                raise ValueError
            self._space()
            return result
        self.pos += 1
        self._space()
        result, close = ({}, "}") if char == "{" else ([], "]")
        if self._take(close):
            return result
        while True:
            if char == "{":
                if not self.text.startswith('"', self.pos):
                    raise ValueError
                key = self.value(depth + 1)
                if key in result or not self._take(":"):
                    raise ValueError
                result[key] = self.value(depth + 1)
            else:
                result.append(self.value(depth + 1))
            if self._take(close):
                return result
            if not self._take(","):
                raise ValueError
            if self.jsonc and self._take(close):
                return result


def load(raw: bytes, *, jsonc: bool = True) -> dict:
    """Decode a single object, accepting only integers in the JavaScript safe range."""
    if type(raw) is bytes and len(raw) <= _MAX_BYTES and type(jsonc) is bool:
        try:
            reader = _Reader(raw.decode("utf-8-sig"), jsonc)
            result = reader.value(1)
            if type(result) is dict and reader.pos == len(reader.text):
                return result
        except (ValueError, RecursionError):
            pass
    # Do not retain decoder exceptions containing the input or its path.
    raise ValueError("invalid_bun_json")
