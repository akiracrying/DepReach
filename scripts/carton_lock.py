"""Read the static Carton 1.0 projection and compare numeric Perl module versions."""
import re

from scripts import purl_catalog
from scripts.review_catalog import _text


ARCHIVE_SUFFIXES = (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip")
MAX_REQUIREMENT = 4096
_MAX_BYTES = 16 * 1024 * 1024
_MAX_DISTS = 10_000
_MAX_MODULES = 50_000
_HEADER = "# carton snapshot format: version 1.0"
_MODULE = re.compile(r"[A-Za-z_][A-Za-z_0-9]*(?:::[A-Za-z_0-9]+)*")
_PATH_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_AUTHOR = re.compile(r"[A-Z][A-Z0-9]{1,63}")
_VERSION = re.compile(r"v?[0-9]+(?:\.[0-9]+)*(?:_[0-9]+)?")
_TERM = re.compile(r"(>=|<=|==|!=|>|<)? *([v0-9._]+)")


def _require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported Carton snapshot")


def valid_module(name):
    return _text(name, 256, _MODULE)


def _parts(text):
    """Match version.pm decimal triples and dotted versions without using floats."""
    _require(_text(text, 256, _VERSION) and ("_" not in text or "." in text))
    digits = text.removeprefix("v").replace("_", "")
    if text.startswith("v") or digits.count(".") != 1:
        parts = [int(item) for item in digits.split(".")]
    else:
        whole, fraction = digits.split(".")
        parts = [int(whole)]
        for index in range(0, len(fraction), 3):
            parts.append(int(fraction[index:index + 3].ljust(3, "0")))
    # Larger components overflow Perl's comparison domain.
    _require(max(parts) <= 2_147_483_647)
    while parts and not parts[-1]:
        parts.pop()
    return tuple(parts)


def valid_version(text):
    try:
        _parts(text)
    except ValueError:
        return False
    return True


def _bounds(requirement):
    _require(_text(requirement, MAX_REQUIREMENT) and requirement.count(",") < 32)
    # Break ties at equal versions in favor of the stricter term. The lower
    # bound carries an exclusive flag and the upper bound an inclusive flag.
    lower = upper = None
    excluded = set()
    for term in requirement.split(","):
        match = _TERM.fullmatch(term.strip(" "))
        _require(match)
        op, version = match[1] or ">=", _parts(match[2])
        if op == "!=":
            excluded.add(version)
        if op in (">", ">=", "=="):
            lower = max(lower or (version, False), (version, op == ">"))
        if op in ("<", "<=", "=="):
            upper = min(upper or (version, True), (version, op != "<"))
    if lower and upper:
        _require(lower[0] < upper[0] or (
            lower[0] == upper[0] and not lower[1] and upper[1] and lower[0] not in excluded))
    return lower, upper, excluded


def satisfies(version, requirement):
    """Compare the provided module version, independently of the distribution release."""
    lower, upper, excluded = _bounds(requirement)
    if version == "undef":
        # Only Carton's literal unversioned requirement can use an unknown version.
        return requirement == "0"
    current = _parts(version)
    return (current not in excluded and (lower is None or (current, False) >= lower)
            and (upper is None or (current, True) <= upper))


def _identity(path):
    _require(_text(path, 1024) and path.count("/") <= 3)
    *folders, filename = path.split("/")
    suffix = next((s for s in ARCHIVE_SUFFIXES if filename.endswith(s)), None)
    _require(suffix and all(_text(part, 128, _PATH_PART) and ".." not in part for part in folders))
    dist = filename.removesuffix(suffix)
    name, _, version = dist.rpartition("-")
    _require(_text(name, 214, _PATH_PART) and ".." not in name and not name.endswith((".", "-"))
             and valid_version(version))
    if len(folders) != 3:
        return dist, None
    first, pair, author = folders
    _require(_AUTHOR.fullmatch(author) and first == author[0] and pair == author[:2])
    purl = f"pkg:cpan/{name}@{version}?author={author}"
    purl_catalog.coordinate(purl)
    return dist, purl


def pathname(path):
    """Return a CPAN identity candidate. Only a separate build can approve its origin."""
    return _identity(path)[1]


def read_lock(text):
    """Keep declarations separate. The snapshot contains no application roots."""
    _require(type(text) is str and len(text) <= _MAX_BYTES and text.isascii()
             and text.count("\n") <= 2 + 4 * _MAX_DISTS + 2 * _MAX_MODULES)
    lines = text.replace("\r\n", "\n").removesuffix("\n").split("\n")
    _require(lines[:2] == [_HEADER, "DISTRIBUTIONS"])
    dists = {}
    remaining = {"provides": _MAX_MODULES, "requirements": _MAX_MODULES}
    pos = 2
    while pos < len(lines):
        _require(len(dists) < _MAX_DISTS and len(lines) - pos >= 4
                 and lines[pos + 1].startswith("    pathname: "))
        path = lines[pos + 1].removeprefix("    pathname: ")
        dist, purl = _identity(path)
        _require(lines[pos] == "  " + dist and dist not in dists)
        pos += 2
        item = {"pathname": path, "purl": purl}
        for field in ("provides", "requirements"):
            _require(pos < len(lines) and lines[pos] == f"    {field}:")
            pos += 1
            modules = {}
            while pos < len(lines) and lines[pos].startswith("      "):
                name, _, value = lines[pos][6:].partition(" ")
                _require(remaining[field] and valid_module(name) and name not in modules)
                if field == "provides":
                    _require(name != "perl" and (value == "undef" or valid_version(value)))
                else:
                    _bounds(value)
                modules[name] = value
                pos += 1
                remaining[field] -= 1
            item[field] = modules
        dists[dist] = item
    return dists
