"""A bounded subset of NuGetVersion and VersionComparer.VersionRelease for OSV."""
import re


_LABELS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
_VERSION = re.compile(r"([0-9]+(?:\.[0-9]+){0,3})" + rf"(?:-({_LABELS}))?(?:\+{_LABELS})?")
_INVALID = "Invalid or unsupported NuGet version"


def _number(text):
    digits = text.lstrip("0") or "0"
    if len(digits) > 10 or len(digits) == 10 and digits > "2147483647":
        raise ValueError(_INVALID)
    return int(digits)


def _label(text):
    if text.isdigit():
        if len(text) > 1 and text.startswith("0"):
            raise ValueError(_INVALID)
        return 0, _number(text)
    # Avoid interpreting a signed integer according to the host culture.
    if text.startswith("-") and text[1:].isdigit():
        raise ValueError(_INVALID)
    return 1, text.upper()


def key(raw: str) -> tuple:
    """Order up to 256 ASCII characters. Validate and discard build metadata."""
    if not isinstance(raw, str) or not 1 <= len(raw) <= 256:
        raise ValueError(_INVALID)
    match = _VERSION.fullmatch(raw)
    if not match:
        raise ValueError(_INVALID)
    parts = tuple(_number(part) for part in match[1].split("."))
    core = parts + (0,) * (4 - len(parts))
    labels = tuple(_label(label) for label in match[2].split(".")) if match[2] else ()
    # Compare revision first. At equal numeric versions the stable release sorts last.
    return core, not labels, labels
