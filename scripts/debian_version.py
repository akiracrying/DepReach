"""Bounded Debian source identities and Debian Policy 5.6.12 version order."""
import re


# Fixed series only, from https://www.debian.org/releases/
SERIES = {"4": "etch", "5": "lenny", "6": "squeeze", "7": "wheezy", "8": "jessie", "9": "stretch",
          "10": "buster", "11": "bullseye", "12": "bookworm", "13": "trixie", "14": "forky", "15": "duke"}
RELEASES = {series: number for number, series in SERIES.items()}


def valid_name(value) -> bool:
    return type(value) is str and re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,127}", value) is not None


def valid_release(value) -> bool:
    return type(value) is str and re.fullmatch(r"[1-9][0-9]?", value) is not None


def _part(text):
    # A numeric run sorts between '~' and letters. All other punctuation
    # sorts after letters. A missing run compares as zero, even before '~'.
    result = []
    for token in re.findall(r"[0-9]+|.", text):
        if token.isdigit():
            result.extend((0, int(token)))
        elif token == "~":
            result.append(-1)
        else:
            result.append(ord(token) if token.isalpha() else ord(token) + 256)
    if not text[-1].isdigit():
        result.extend((0, 0))
    result.append(0)
    return tuple(result)


def key(value: str) -> tuple:
    """Return a comparison key only. Keep the original spelling for package identity."""
    if type(value) is not str or not 1 <= len(value) <= 256:
        raise ValueError("Invalid Debian version")
    epoch, _, release = value.rpartition(":")
    if ":" in value and (not re.fullmatch(r"[0-9]+", epoch) or int(epoch) > 2**31 - 1):
        raise ValueError("Invalid Debian epoch")
    upstream, separator, revision = release.rpartition("-")
    if not separator:
        upstream, revision = release, "0"
    if (not re.fullmatch(r"[0-9][A-Za-z0-9.+~-]*", upstream)
            or not re.fullmatch(r"[A-Za-z0-9.+~]+", revision)):
        raise ValueError("Invalid or unsupported Debian version")
    return int(epoch or "0"), _part(upstream), _part(revision)
