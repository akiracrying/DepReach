"""Case-sensitive opam package names and version ordering."""
import re


_NAME = re.compile(r"[A-Za-z0-9_+-]{1,100}")
_VERSION = re.compile(r"[A-Za-z0-9._+~-]{1,256}")
_TOKEN = re.compile(r"[0-9]+|.")
_ZERO = (1, 0)


def valid_name(value) -> bool:
    return (type(value) is str and _NAME.fullmatch(value) is not None
            and any(c.isalpha() for c in value))


def _part(text):
    tokens = []
    for token in _TOKEN.findall(text):
        if token == "~":
            tokens.append((0, 0))
        elif token.isdigit():
            tokens.append((1, int(token)))
        else:
            tokens.append((2 if token.isalpha() else 3, ord(token)))
    # At end of input a missing numeric run compares as zero. A second
    # sentinel handles a tilde following that zero, e.g. a0~ < a == a0.
    if not tokens or tokens[-1] != _ZERO:
        tokens.append(_ZERO)
    tokens.append(_ZERO)
    return tuple(tokens)


def key(value: str) -> tuple:
    """Compare the upstream version before the optional final hyphen revision."""
    if type(value) is not str or _VERSION.fullmatch(value) is None:
        raise ValueError("Invalid or unsupported opam package version")
    upstream, separator, revision = value.rpartition("-")
    return (_part(upstream), _part(revision)) if separator else (_part(value), _part(""))
