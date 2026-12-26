"""Case-sensitive CRAN names and bounded R package_version comparisons."""
import re


_NAME = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,99}")
_VERSION = re.compile(r"[0-9]+(?:[.-][0-9]+)+")
_INVALID = "Invalid or unsupported R package version"


def valid_name(value) -> bool:
    return (type(value) is str and value != "R" and not value.endswith(".")
            and _NAME.fullmatch(value) is not None)


def key(value: str) -> tuple[int, ...]:
    """Compare numeric parts like R while preserving the original spelling in reports."""
    if type(value) is not str or len(value) > 256 or not _VERSION.fullmatch(value):
        raise ValueError(_INVALID)
    parts = [int(part) for part in value.replace("-", ".").split(".")]
    if max(parts) > 2**31 - 1:
        raise ValueError(_INVALID)
    # R pads the shorter sequence with zeros. Keep the two required parts.
    while len(parts) > 2 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)
