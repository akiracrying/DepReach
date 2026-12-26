"""Bounded local catalogs for explicit, version-specific static evidence."""
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from scripts.polyglot import _invalid_constant, _unique


_SHA = re.compile(r"[a-f0-9]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.]*-[A-Za-z0-9][A-Za-z0-9:_.-]*")


def _text(value, limit, pattern=None):
    return (isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()
            and value == value.strip() and (pattern is None or bool(pattern.fullmatch(value))))


def _reference(url):
    if not _text(url, 1024) or not url.isascii() or not url.startswith("https://") or " " in url or "\\" in url:
        return False
    try:
        parts = urlsplit(url)
        return bool(parts.hostname and parts.username is None and parts.password is None and parts.port in {443, None}
                    and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                            for label in parts.hostname.split(".")))
    except ValueError:
        return False


def _exact(value, fields):
    return isinstance(value, dict) and len(value) == len(fields) and value.keys() == fields


def read_catalog(path, *, max_bytes):
    path = Path(path).absolute()
    for location in (*reversed(path.parents), path):
        info = location.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Linked reviewed catalog")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > max_bytes:
        raise ValueError("Expected bounded regular reviewed catalog")
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Reviewed catalog changed")
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("Reviewed catalog size limit exceeded")
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        raise ValueError("Invalid reviewed JSON") from None
    return data, raw
