"""Bounded ComparableVersion ordering for Maven OSV ECOSYSTEM ranges.

The supported forms follow Maven Artifact 3.9.9 ComparableVersion, in
particular StringItem aliases, parseVersion's sublists and ListItem.normalize.
An unsupported label is a gap in range evidence.
"""
import re


_VERSION = re.compile(
    r"([0-9]{1,9}(?:\.[0-9]{1,9}){0,15})"
    r"(?:([.-]?)([A-Za-z]{1,9})(?:(-?)([0-9]{1,9}))?)?"
)
_ORDER = {"alpha": 0, "beta": 1, "milestone": 2, "rc": 3, "snapshot": 4, "": 5, "sp": 6}
_ALIASES = {"cr": "rc", "ga": "", "final": "", "release": ""}
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}


def key(raw: str) -> tuple:
    """Return a sortable key or decline versions requiring other Maven rules."""
    match = _VERSION.fullmatch(raw) if isinstance(raw, str) and len(raw) <= 180 else None
    if not match:
        raise ValueError("Unsupported Maven version")
    core, separator, label, hyphen, ordinal = match.groups()
    label = (label or "").lower()
    # Maven expands single letters only immediately before digits.
    if ordinal and not hyphen:
        label = _SHORT.get(label, label)
    label = _ALIASES.get(label, label)
    # -RC-1 and -RC1 have the same sublist structure. .RC-1 and
    # .RC.1 can place the qualifier or number at a different level.
    if (label not in _ORDER or (ordinal and label in ("", "snapshot"))
            or (hyphen and separator != "-")):
        raise ValueError("Unsupported Maven version")

    # Trailing zeroes disappear even before a qualifier. A remaining numeric
    # component sorts after any qualifier sublist, including a service pack.
    numbers = [int(part) for part in core.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers), _ORDER[label], int(ordinal or 0)
