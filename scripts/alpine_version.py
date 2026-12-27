"""Bounded Alpine source identities and apk-tools 3 version ordering."""
import re


_SUFFIXES = ("alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p")
_VERSION = re.compile(
    r"([0-9]{1,18})((?:\.[0-9]{1,18})*)([a-z]?)"
    r"((?:_[a-z]+[0-9]{0,18})*)(?:~([0-9a-f]+))?(?:-r([0-9]{1,18}))?"
)


def valid_name(value) -> bool:
    return type(value) is str and re.fullmatch(r"[a-z0-9][a-z0-9+._-]{0,127}", value) is not None


def valid_release(value) -> bool:
    return type(value) is str and re.fullmatch(r"3\.(?:0|[1-9][0-9]?)", value) is not None


def key(value: str) -> tuple:
    """Keep the original spelling for identity. Compare tokens using their type and value."""
    if type(value) is not str or len(value) > 256 or not (parts := _VERSION.fullmatch(value)):
        raise ValueError("Invalid or unsupported Alpine version")
    initial, digits, letter, suffixes, commit, revision = parts.groups()
    tokens = []
    for number in digits.split(".")[1:]:
        # A leading zero in a dotted component selects string ordering.
        tokens.append((6, 0, number) if number.startswith("0") else (6, 1, int(number)))
    if letter:
        tokens.append((5, letter))
    for suffix, number in re.findall(r"_([a-z]+)([0-9]*)", suffixes):
        if suffix not in _SUFFIXES:
            raise ValueError("Unsupported Alpine version suffix")
        rank = _SUFFIXES.index(suffix)
        # Prereleases sort below the end marker and every other token type.
        tokens.append((-1 if rank < 4 else 4, rank))
        if number:
            tokens.append((3, int(number)))
    if commit:
        tokens.append((2, commit))
    if revision:
        tokens.append((1, int(revision)))
    tokens.append((0,))
    return int(initial), tuple(tokens)
