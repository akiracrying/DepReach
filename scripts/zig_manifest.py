"""Read a bounded literal subset of Zig 0.15.2 package manifests as data."""
import base64
import re
import zlib


_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,31}")
_KEYWORDS = frozenset((
    "addrspace align allowzero and anyframe anytype asm break callconv catch comptime const continue "
    "defer else enum errdefer error export extern fn for if inline noalias noinline nosuspend opaque "
    "or orelse packed pub resume return linksection struct suspend switch test threadlocal try union "
    "unreachable var volatile while"
).split())
_NUMBER = r"(?:0|[1-9][0-9]{0,5})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_ENCODED = re.compile(r"[A-Za-z0-9_-]{44}")
_BARE = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,127}")
_ALIAS = re.compile(r"[A-Za-z_0-9][A-Za-z_0-9-]{0,127}")
_FINGERPRINT = re.compile(r"0x[0-9A-Fa-f](?:_?[0-9A-Fa-f]){0,15}")
_STRING = re.compile(r'"([^"\\\n]{0,2048})"')
_PART = re.compile(r"[A-Za-z0-9_.+-]{1,128}")
_SPACE = re.compile(r"[ \t\n]+|//(?![!/])[^\n]*")


def _require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported Zig package metadata")


def _fingerprint(name, low):
    _require(_NAME.fullmatch(name) and name not in _KEYWORDS and 0 < low < 0xffffffff)
    return (zlib.crc32(name.encode("ascii")) << 32) | low


def identity(token: str) -> tuple[str, str, int, int]:
    """Decode a native package identity. The archive must still verify the content digest."""
    # A hyphen can also occur inside the fixed-width URL-safe base64 suffix.
    _require(type(token) is str and 52 <= len(token) <= 98 and token[-45] == "-"
             and _ENCODED.fullmatch(token[-44:]))
    name, _, version = token[:-45].partition("-")
    _require(_VERSION.fullmatch(version))
    payload = base64.urlsafe_b64decode(token[-44:])
    fingerprint = _fingerprint(name, int.from_bytes(payload[:4], "little"))
    size = int.from_bytes(payload[4:8], "little")
    _require(0 < size <= 32 << 20)
    return name, version, fingerprint, size


class _Reader:
    """Consume only fixed-depth fields with explicit separators and no expressions."""

    def __init__(self, text):
        self.text = text
        self.pos = 0

    def skip(self):
        while match := _SPACE.match(self.text, self.pos):
            _require(not (match[0].startswith("//") and "\t" in match[0]))
            self.pos = match.end()

    def take(self, literal):
        self.skip()
        if not self.text.startswith(literal, self.pos):
            return False
        self.pos += len(literal)
        return True

    def match(self, pattern, *, adjacent=False):
        if not adjacent:
            self.skip()
        match = pattern.match(self.text, self.pos)
        _require(match)
        self.pos = match.end()
        return match[0]

    def items(self, limit):
        _require(self.take(".") and self.take("{"))
        count = 0
        while not self.take("}"):
            _require(count < limit)
            count += 1
            yield
            if not self.take(","):
                _require(self.take("}"))
                break

    def fields(self, limit, *, aliases=False):
        seen = set()
        for _ in self.items(limit):
            _require(self.take("."))
            if self.take("@"):
                _require(aliases)
                key = self.match(_STRING, adjacent=True)[1:-1]
                _require(_ALIAS.fullmatch(key))
            else:
                key = self.match(_BARE)
                _require(key not in _KEYWORDS)
            _require(key not in seen and self.take("="))
            seen.add(key)
            yield key

    def string(self):
        value = self.match(_STRING)[1:-1]
        _require(value.isascii() and value.isprintable())
        return value

    def paths(self):
        paths, seen = [], set()
        for _ in self.items(128):
            path = self.string()
            _require(len(path) <= 512 and path.lower() not in seen)
            if path:
                _require(all(_PART.fullmatch(part) and not part.endswith(".") for part in path.split("/")))
            seen.add(path.lower())
            paths.append(path)
        _require(paths and ("" not in paths or len(paths) == 1))
        return paths

    def dependency(self):
        dependency = {"url": None, "path": None, "hash": None, "lazy": False}
        for key in self.fields(3):
            _require(key in dependency)
            if key == "lazy":
                dependency[key] = self.take("true")
                _require(dependency[key] or self.take("false"))
            else:
                value = self.string()
                _require(value and " " not in value and (key != "hash" or len(value) <= 256))
                dependency[key] = value
        # A local path is an opaque declaration. Never dereference it.
        if dependency["path"] is not None:
            _require(dependency["url"] is None and dependency["hash"] is None)
        else:
            _require(dependency["url"] is not None)
        return dependency

    def manifest(self):
        result = {"fingerprint": None, "dependencies": {}}
        for key in self.fields(6):
            if key == "name":
                _require(self.take("."))
                name = self.match(_NAME)
                _require(name not in _KEYWORDS)
                result[key] = name
            elif key in ("version", "minimum_zig_version"):
                version = self.string()
                _require(_VERSION.fullmatch(version))
                if key == "minimum_zig_version":
                    _require(tuple(map(int, version.split("."))) <= (0, 15, 2))
                else:
                    result[key] = version
            elif key == "fingerprint":
                result[key] = int(self.match(_FINGERPRINT), 16)
            elif key == "paths":
                result[key] = self.paths()
            elif key == "dependencies":
                result[key] = {alias: self.dependency() for alias in self.fields(512, aliases=True)}
            else:
                raise ValueError("Unsupported Zig package field")
        self.skip()
        _require(self.pos == len(self.text) and {"name", "version", "paths"} <= result.keys())
        if (value := result["fingerprint"]) is not None:
            _require(value == _fingerprint(result["name"], value & 0xffffffff))
        return result


def read(raw: bytes) -> dict:
    """Project literal declarations without loading build scripts, resolving paths or fetching URLs."""
    _require(type(raw) is bytes and 0 < len(raw) <= 256 << 10)
    try:
        text = raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeError:
        raise ValueError("Invalid Zig package encoding") from None
    _require(not re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]", text))
    return _Reader(text).manifest()
