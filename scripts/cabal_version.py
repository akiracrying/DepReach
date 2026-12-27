"""Case-sensitive public Hackage names and numeric Cabal version ordering."""
import re


_NAME_PART = re.compile(r"[0-9]*[A-Za-z][A-Za-z0-9]*")
_VERSION_PART = re.compile(r"0|[1-9][0-9]{0,8}")


def valid_name(value) -> bool:
    """Each hyphen-separated part must contain at least one ASCII letter."""
    return (type(value) is str and 0 < len(value) <= 100
            and all(_NAME_PART.fullmatch(part) for part in value.split("-")))


def key(value: str) -> tuple[int, ...]:
    """Compare canonical versions lexicographically, retaining trailing zero segments."""
    if type(value) is str and 0 < len(value) <= 256:
        parts = value.split(".")
        if all(_VERSION_PART.fullmatch(part) for part in parts):
            return tuple(map(int, parts))
    raise ValueError("Invalid or unsupported Cabal package version")
