"""Read exact, single-hash requirements without following any pip directives."""
import re
from dataclasses import dataclass

from packaging.utils import canonicalize_name


_MAX_BYTES = 1024 * 1024
_MAX_PINS = 63
_DIGEST = re.compile(r"[0-9a-fA-F]{64}")
_INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)")
_CODING = re.compile(r"coding[:=][ \t]*([-\w.]+)", re.ASCII)
_SPACE = re.compile(r"[ \t\r\n]+")
# pip joins continuations before splitting options on literal spaces.
_ROW = re.compile(
    r"(?:([A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?)[ \t]*==[ \t]*([0-9.]{1,80})"
    r"(?: +(?:\\\r?\n *)?|\\\r?\n +)"
    rf"--hash=sha256:({_DIGEST.pattern})(?:[ \t]+(?:#[^\r\n]*)?)?"
    r"|#[^\r\n]*)(?:\r?\n|\Z)"
)
_ERROR = "Invalid hashed requirements update"


@dataclass(frozen=True)
class Pin:
    line: int
    name: str
    version: str
    sha256: str


def _version(value):
    from scripts.remediation import _release
    return type(value) is str and _release(value, "pypi") is not None


def _scan(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_BYTES:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    pos = int(text.startswith("\ufeff"))
    if _INVALID.search(text) or (not text.isascii() and any(ord(c) > 127 and not c.isprintable() for c in text[pos:])):
        return None
    # Never look up or invoke a codec named by a supplied requirements file.
    for row in text[pos:].split("\n", 2)[:2]:
        coding = _CODING.search(row) if row.lstrip().startswith("#") else None
        if coding:
            codec = coding[1].lower().replace("_", "-")
            if codec not in {"utf8", "utf-8"} and not (codec == "ascii" and text.isascii()):
                return None
    records = {}
    line = 1
    while pos < len(text):
        match = _SPACE.match(text, pos) or _ROW.match(text, pos)
        if not match or match[0].rstrip().endswith("\\"):
            return None
        if match.re is _ROW and match[1]:
            name, version, digest = match.groups()
            key = canonicalize_name(name)
            if key in records or len(records) >= _MAX_PINS or not _version(version):
                return None
            records[key] = (Pin(line, name, version, digest.lower()), match.span(2), match.span(3))
        line += text.count("\n", pos, match.end())
        pos = match.end()
    return (text, records) if records else None


def parse_hashed(raw: bytes) -> dict[str, Pin] | None:
    """Return all hashed pins keyed by canonical name, or abstain on the entire file."""
    parsed = _scan(raw)
    if parsed is None:
        return None
    return {key: record[0] for key, record in parsed[1].items()}


def render_hashed(raw: bytes, updates: dict[str, tuple[str, str]]) -> bytes:
    """Revalidate the original bytes and edit only the requested version and digest spans."""
    parsed = _scan(raw)
    if parsed is None or type(updates) is not dict:
        raise ValueError(_ERROR)
    text, records = parsed
    if len(updates) > len(records) or any(type(k) is not str or k not in records for k in updates):
        raise ValueError(_ERROR)
    parts = []
    start = 0
    for key, (_, (v0, v1), (h0, h1)) in records.items():
        if key not in updates:
            continue
        pair = updates[key]
        if (type(pair) is not tuple or len(pair) != 2 or not _version(pair[0])
                or type(pair[1]) is not str or not _DIGEST.fullmatch(pair[1])):
            raise ValueError(_ERROR)
        parts.extend((text[start:v0], pair[0], text[v1:h0], pair[1].lower()))
        start = h1
    result = "".join([*parts, text[start:]]).encode("utf-8")
    if len(result) > _MAX_BYTES:
        raise ValueError(_ERROR)
    return result
