"""Read local CISA KEV and FIRST EPSS snapshots without contacting their publishers.

Only the selected CVE fields and a small provenance record leave this module.
The SHA-256 identifies the original file, including the gzip envelope if used.
"""
import hashlib
import json
import os
import re
import stat
import zlib
from datetime import date, datetime
from pathlib import Path

from scripts.discovery import check_path, redirected


_MIB = 1024 * 1024
_MAX_KEV_BYTES = 128 * _MIB
_MAX_EPSS_BYTES = 144 * _MIB
_MAX_EPSS_GZIP = 64 * _MIB
_MAX_KEV_RECORDS = 100_000
_MAX_EPSS_RECORDS = 2_000_000
_CHUNK = 64 * 1024
_MAX_LINE = 256
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_DATE = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
_UTC = re.compile(rf"({_DATE})T([0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}})(?:\.[0-9]{{1,9}})?(?:Z|\+00:?00)")
_VERSION = r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}"
_HEADER = re.compile(rf"#model_version *: *(v{_VERSION}), *score_date *: *([0-9.T:+Z-]+)")
_SCORE = re.compile(rb"(?:0(?:\.[0-9]{1,15})?|1(?:\.0{1,15})?)")
_REQUIRED = ("vendorProject", "product", "vulnerabilityName", "shortDescription", "requiredAction")


def _require(condition):
    if not condition:
        raise ValueError("Invalid snapshot")


def _day(value):
    _require(isinstance(value, str) and re.fullmatch(_DATE, value))
    return date.fromisoformat(value).isoformat()


def _published(value, *, date_only=False):
    _require(isinstance(value, str))
    if date_only and len(value) == 10:
        return _day(value)
    match = _UTC.fullmatch(value)
    _require(match)
    return datetime.fromisoformat(match[1] + "T" + match[2]).date().isoformat()


def _regular(current, expected=None):
    _require(stat.S_ISREG(current.st_mode) and not redirected(current) and current.st_nlink == 1)
    if expected is not None:
        _require(os.path.samestat(expected, current) and current.st_size == expected.st_size
                 and current.st_mtime_ns == expected.st_mtime_ns and current.st_ctime_ns == expected.st_ctime_ns)


def _blocks(stream, size, digest):
    while size:
        block = stream.read(min(size, _CHUNK))
        _require(block)
        size -= len(block)
        digest.update(block)
        yield block
    _require(not stream.read(1))


def _read(path, source):
    try:
        path = Path(path).absolute()
        compressed = source == "epss" and path.suffix.lower() == ".gz"
        limit = _MAX_KEV_BYTES if source == "kev" else _MAX_EPSS_GZIP if compressed else _MAX_EPSS_BYTES
        _require(".." not in path.parts and not str(path).startswith(("\\\\", "//")))
        check_path(path)
        before = path.lstat()
        _regular(before)
        _require(0 < before.st_size <= limit)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        digest = hashlib.sha256()
        with os.fdopen(os.open(path, flags), "rb") as stream:
            _regular(os.fstat(stream.fileno()), before)
            blocks = _blocks(stream, before.st_size, digest)
            if source == "kev":
                index, published, version = _kev(blocks)
            else:
                index, published, version = _epss(_inflate(blocks) if compressed else blocks)
            _regular(os.fstat(stream.fileno()), before)
            check_path(path)
            _regular(path.lstat(), before)
        return index, {"source": source, "sha256": digest.hexdigest(), "date": published,
                       "version": version, "records": len(index)}
    except (OSError, ValueError, TypeError, RecursionError, OverflowError, zlib.error):
        # Parser and filesystem exceptions can contain private text and local paths.
        raise ValueError(f"Invalid {source.upper()} snapshot") from None


def _invalid_number(_):
    raise ValueError("Invalid JSON number")


def _integer(value):
    # count is the only integer required by the catalog schema.
    _require(len(value) <= 6)
    return int(value)


def check_version(source, version, published):
    """Require the catalog or scoring model to exist by its publication date."""
    _require(isinstance(version, str))
    if source == "kev":
        _require(re.fullmatch(rf"{_VERSION}(?:[.-][0-9]{{1,4}})?", version))
        value = version[:10]
    else:
        _require(source == "epss" and re.fullmatch(rf"v{_VERSION}", version))
        value = version[1:]
    _require(_day(value.replace(".", "-")) <= _day(published))


def _kev(blocks):
    objects = 0

    def unique(pairs):
        nonlocal objects
        objects += 1
        _require(objects <= _MAX_KEV_RECORDS + 1)
        result = dict(pairs)
        _require(len(result) == len(pairs))
        return result

    data = json.loads(b"".join(blocks).decode("utf-8-sig"), object_pairs_hook=unique,
                      parse_int=_integer, parse_float=_invalid_number, parse_constant=_invalid_number)
    _require(isinstance(data, dict))
    version = data.get("catalogVersion")
    published = _published(data.get("dateReleased"))
    check_version("kev", version, published)
    rows = data.get("vulnerabilities")
    count = data.get("count")
    _require(type(count) is int and isinstance(rows, list) and 0 < count == len(rows) <= _MAX_KEV_RECORDS)
    index = {}
    for row in rows:
        _require(isinstance(row, dict))
        key = row.get("cveID")
        _require(isinstance(key, str) and _CVE.fullmatch(key) and key not in index)
        added = _day(row.get("dateAdded"))
        _require(added <= published and added <= _day(row.get("dueDate")))
        _require(all(isinstance(row.get(k), str) and row[k].strip() for k in _REQUIRED))
        _require(isinstance(row.get("notes", ""), str)
                 and row.get("knownRansomwareCampaignUse", "Unknown") in ("Known", "Unknown")
                 and row.get("forensicTriage", "No") in ("Yes", "No"))
        cwes = row.get("cwes", [])
        _require(isinstance(cwes, list) and all(isinstance(item, str) and re.fullmatch(r"CWE-[0-9]+", item)
                                               for item in cwes))
        index[key] = added
    return index, published, version


def _inflate(blocks):
    """Bound each allocation and total output. Require one complete gzip member with a valid CRC."""
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    remaining = _MAX_EPSS_BYTES
    for block in blocks:
        _require(not decoder.eof)
        while block:
            chunk = decoder.decompress(block, min(_CHUNK, remaining + 1))
            remaining -= len(chunk)
            _require(remaining >= 0 and not decoder.unused_data)
            if chunk:
                yield chunk
            block = decoder.unconsumed_tail
    _require(decoder.eof)


def _lines(blocks):
    pending = b""
    for block in blocks:
        rows = (pending + block).split(b"\n")
        pending = rows.pop()
        _require(len(pending) <= _MAX_LINE)
        for line in rows:
            _require(0 < len(line) <= _MAX_LINE)
            yield line.removesuffix(b"\r")
    if pending:
        yield pending


def _epss(blocks):
    rows = _lines(blocks)
    header = next(rows, b"").removeprefix(b"\xef\xbb\xbf").decode("ascii")
    match = _HEADER.fullmatch(header)
    _require(match and next(rows, b"") == b"cve,epss,percentile")
    version = match[1]
    published = _published(match[2], date_only=True)
    check_version("epss", version, published)
    index = {}
    for line in rows:
        # FIRST's daily file consists of three plain ASCII fields. In
        # particular, do not accept exponent notation or round 1+epsilon to 1.
        fields = line.split(b",")
        _require(len(fields) == 3 and len(index) < _MAX_EPSS_RECORDS)
        key = fields[0].decode("ascii")
        _require(_CVE.fullmatch(key) and key not in index)
        _require(_SCORE.fullmatch(fields[1]) and _SCORE.fullmatch(fields[2]))
        index[key] = (float(fields[1]), float(fields[2]))
    _require(index)
    return index, published, version


def read_kev(path: Path) -> tuple[dict[str, str], dict]:
    """Return KEV dateAdded by CVE and provenance from a local CISA JSON catalog."""
    return _read(path, "kev")


def read_epss(path: Path) -> tuple[dict[str, tuple[float, float]], dict]:
    """Return probability and percentile by CVE from a dated FIRST CSV or CSV.GZ."""
    return _read(path, "epss")
