"""Read literal LuaRocks lock tables and compare numeric versions without executing Lua."""
import re

from scripts import purl_catalog
from scripts.review_catalog import _text


SCOPES = ("dependencies", "build_dependencies", "test_dependencies")
MAX_REQUIREMENT = 4096
_MAX_BYTES = 16 * 1024 * 1024
_MAX_ENTRIES = 10_000
_KEYWORDS = frozenset(("and break do else elseif end false for function goto if in local nil not "
                       "or repeat return then true until while").split())
_NAME = re.compile(r"(?:[a-z0-9][a-z0-9_.-]{0,127}/)?[a-z0-9][a-z0-9_.-]{0,213}")
_VERSION = re.compile(r"([0-9]{1,9}(?:[._][0-9]{1,9})*)(?:-([1-9][0-9]{0,8}))?")
_LUA = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,2}(?:-1)?")
_TERM = re.compile(r"(==|=|~=|!=|>=|<=|>|<|~>)? *([0-9._-]+)")
_SPACE = re.compile(r"[ \t\r\n]*")
_KEY = re.compile(r'(?:([a-z][a-z0-9_]{0,213})|\[[ \t\r\n]*"([a-z0-9_./-]{1,343})"[ \t\r\n]*\])')
_VALUE = re.compile(r'"([0-9._-]{1,256})"')


def _require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported LuaRocks lock data")


def valid_name(name):
    return (_text(name, 343, _NAME) and ".." not in name
            and all(not part.endswith(".") for part in name.split("/")))


def _parts(version):
    _require(_text(version, 256))
    match = _VERSION.fullmatch(version)
    _require(match)
    return tuple(map(int, match[1].replace("_", ".").split("."))), int(match[2]) if match[2] else None


def purl(name, version):
    """Return a candidate identity. The lock alone does not establish a public source."""
    _require(valid_name(name) and name != "lua" and _parts(version)[1] is not None)
    value = f"pkg:luarocks/{name}@{version}"
    purl_catalog.coordinate(value)
    return value


def _terms(requirement):
    if requirement == "":
        return []
    _require(_text(requirement, MAX_REQUIREMENT) and requirement.count(",") < 32)
    terms = []
    for text in requirement.split(","):
        match = _TERM.fullmatch(text.strip(" "))
        _require(match)
        terms.append((match[1] or "==", *_parts(match[2])))
    return terms


def validate_requirement(requirement):
    _terms(requirement)


def _matches(parts, revision, op, requested, wanted):
    # LuaRocks __eq compares part counts, unlike __lt, which pads missing parts.
    if op in ("==", "=", "~=", "!="):
        equal = parts == requested and (revision is None or wanted is None or revision == wanted)
        return equal if op in ("==", "=") else not equal
    width = max(len(parts), len(requested))
    parts += (0,) * (width - len(parts))
    if op == "~>":
        return parts[:len(requested)] == requested and (wanted is None or revision == wanted)
    requested += (0,) * (width - len(requested))
    if revision is not None and wanted is not None:
        parts += (revision,)
        requested += (wanted,)
    if op == ">":
        return parts > requested
    if op == ">=":
        return parts >= requested
    if op == "<":
        return parts < requested
    return parts <= requested


def satisfies(version, requirement):
    """Apply all numeric LuaRocks constraints, including optional rockspec revisions."""
    parts, revision = _parts(version)
    return all(_matches(parts, revision, *term) for term in _terms(requirement))


def read_lock(text):
    """Read only the two literal table levels emitted by persist.save_as_module."""
    _require(type(text) is str and len(text) <= _MAX_BYTES and text.isascii())
    pos = _SPACE.match(text).end()

    def consume(token):
        nonlocal pos
        if not text.startswith(token, pos):
            return False
        pos = _SPACE.match(text, pos + len(token)).end()
        return True

    def keys():
        nonlocal pos
        _require(consume("{"))
        while not consume("}"):
            key = _KEY.match(text, pos)
            _require(key and key[1] not in _KEYWORDS)
            pos = _SPACE.match(text, key.end()).end()
            _require(consume("="))
            yield key[1] or key[2]
            if not consume(","):
                _require(consume("}"))
                break

    _require(consume("return"))
    result = {}
    remaining = _MAX_ENTRIES
    for scope in keys():
        _require(scope in SCOPES and scope not in result)
        table = result[scope] = {}
        scoped = set()
        for name in keys():
            _require(remaining and valid_name(name) and name not in table)
            # A bare key may already have lost its namespace during lock creation.
            if "/" in name:
                basename = name.split("/")[1]
                _require(basename not in table)
                scoped.add(basename)
            else:
                _require(name not in scoped)
            value = _VALUE.match(text, pos)
            _require(value)
            version = value[1]
            if name == "lua":
                # The interpreter provided by LuaRocks can carry a synthetic -1.
                _require(_LUA.fullmatch(version))
            else:
                _require(_parts(version)[1] is not None)
            table[name] = version
            remaining -= 1
            pos = _SPACE.match(text, value.end()).end()
    _require(pos == len(text))
    return result
