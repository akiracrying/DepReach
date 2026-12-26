"""Bounded public Julia identities and canonical VersionNumber ordering."""
import re


_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,99}")
_UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
_ZERO = "00000000-0000-0000-0000-000000000000"
_IDS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
_VERSION = re.compile(rf"([0-9]+)\.([0-9]+)\.([0-9]+)(?:-({_IDS}))?(?:\+({_IDS}))?")
_INVALID = "Invalid or unsupported Julia package version"


def valid_name(value) -> bool:
    return type(value) is str and _NAME.fullmatch(value) is not None


def valid_uuid(value) -> bool:
    return type(value) is str and value != _ZERO and _UUID.fullmatch(value) is not None


def _number(raw, bits):
    number = int(raw)
    if number >= 1 << bits or str(number) != raw:
        raise ValueError(_INVALID)
    return number


def _identifiers(raw):
    if raw is None:
        return ()
    # Numeric identifiers precede textual identifiers. Text is case sensitive.
    return tuple((0, _number(part, 64)) if part.isdigit() else (1, part) for part in raw.split("."))


def key(value: str) -> tuple:
    """Compare exact releases, including Julia's significant build identifiers."""
    if type(value) is not str or len(value) > 256 or not (match := _VERSION.fullmatch(value)):
        raise ValueError(_INVALID)
    major, minor, patch, pre, build = match.groups()
    # A release follows all its prereleases. Missing build metadata sorts first.
    return (_number(major, 32), _number(minor, 32), _number(patch, 32),
            pre is None, _identifiers(pre), _identifiers(build))
