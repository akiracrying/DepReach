"""Read exact release metadata from an explicit snapshot or crates.io sparse index.

Snapshots are JSON arrays of index records. A sparse response is one JSON
object per line for one crate. Neither format authorizes fetching a crate,
a dependency, a registry from a record, or any other referenced resource.
"""
import hashlib
import json
import os
import re
import stat
import time
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from threading import Lock

import requests
from semver import Version

from scripts.discovery import check_path, redirected


_MIB = 1024 * 1024
_MAX_SNAPSHOT = 16 * _MIB
_MAX_CRATE = 8 * _MIB
_MAX_NETWORK = 32 * _MIB
_MAX_RECORDS = 50_000
_MAX_REQUESTS = 64
_TIMEOUT = 120
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])", re.ASCII | re.I)
_FIELDS = {"name", "vers", "deps", "cksum", "features", "yanked", "links", "v",
           "features2", "rust_version", "pubtime"}
_DEP_FIELDS = {"name", "req", "features", "optional", "default_features", "target",
               "kind", "registry", "package"}


def _require(condition):
    if not condition:
        raise ValueError("Invalid Cargo index data")


def _coordinate(name, version):
    if (not isinstance(name, str) or not _NAME.fullmatch(name) or _DEVICE.fullmatch(name)
            or not isinstance(version, str) or len(version) > 256 or not version.isascii()
            or not version.isprintable() or not Version.is_valid(version)):
        raise ValueError("Invalid Cargo release coordinates")
    # Cargo represents the major, minor and patch parts as unsigned 64-bit integers.
    if any(int(part) >= 2**64 for part in re.split("[-+]", version, maxsplit=1)[0].split(".")):
        raise ValueError("Invalid Cargo release coordinates")


def _strings(values):
    return isinstance(values, list) and all(_text(item) for item in values)


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= 4096 and value.isprintable()


def _dependency(dep):
    # Preserve the requirement string. A caller must separately establish
    # whether the requirement, target and features allow a proposed change.
    _require(isinstance(dep, dict) and not dep.keys() - _DEP_FIELDS and _text(dep.get("req"))
             and isinstance(dep.get("name"), str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", dep["name"])
             and _strings(dep.get("features", [])) and isinstance(dep.get("optional", False), bool)
             and isinstance(dep.get("default_features", True), bool)
             and dep.get("kind") in (None, "normal", "build", "dev"))
    for key in ("target", "registry", "package"):
        _require(dep.get(key) is None or _text(dep[key]))
    if dep.get("package") is not None:
        _require(_NAME.fullmatch(dep["package"]) and not _DEVICE.fullmatch(dep["package"]))


def _validate(row):
    _require(isinstance(row, dict) and not row.keys() - _FIELDS)
    _coordinate(row.get("name"), row.get("vers"))
    _require(isinstance(row.get("cksum"), str) and re.fullmatch(r"[0-9a-f]{64}", row["cksum"])
             and isinstance(row.get("yanked"), bool) and isinstance(row.get("deps"), list))
    for dep in row["deps"]:
        _dependency(dep)
    schema = row.get("v", 1)
    _require(type(schema) is int and schema in (1, 2) and ("features2" not in row or schema == 2))
    for key in ("features", "features2"):
        features = row.get(key, {})
        _require(isinstance(features, dict) and all(_text(k) and _strings(v) for k, v in features.items()))
    _require(row.get("links") is None or _text(row["links"]))
    if row.get("rust_version") is not None:
        _require(_text(row["rust_version"]) and re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", row["rust_version"]))
    if row.get("pubtime") is not None:
        value = row["pubtime"]
        _require(_text(value) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value))
        datetime.fromisoformat(value[:-1])


def _unique(pairs):
    record = dict(pairs)
    _require(len(record) == len(pairs))
    return record


def _invalid_number(_):
    raise ValueError("Unexpected Cargo index number")


def _integer(value):
    # The only numeric field in the supported index schema is the u32 schema version.
    _require(len(value) <= 10)
    return int(value)


def _decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                      parse_int=_integer, parse_constant=_invalid_number, parse_float=_invalid_number)


def _parse(raw, name=None):
    # Bound allocation for compact documents made up of tiny containers.
    _require(raw.count(b"[") + raw.count(b"{") <= 250_000 and raw.count(b",") <= 1_500_000)
    if name is None:
        rows = _decode(raw)
        _require(isinstance(rows, list) and len(rows) <= _MAX_RECORDS)
    else:
        _require(raw and raw.count(b"\n") <= _MAX_RECORDS)
        rows = (_decode(line) for line in raw.removesuffix(b"\n").split(b"\n"))
    names, versions, index = {}, set(), {}
    for row in rows:
        _validate(row)
        crate, version = row["name"], row["vers"]
        _require(name is None or crate == name)
        # crates.io disallows collisions differing only in case or '-' vs '_'.
        alias = crate.lower().replace("-", "_")
        _require(names.setdefault(alias, crate) == crate)
        # Build metadata is significant for lookup but cannot create a second release.
        identity = crate, version.partition("+")[0]
        _require(identity not in versions and len(index) < _MAX_RECORDS)
        versions.add(identity)
        index[crate, version] = row
    return index


def _regular(info, expected):
    _require(stat.S_ISREG(info.st_mode) and not redirected(info) and info.st_nlink == 1
             and 0 < info.st_size <= _MAX_SNAPSHOT and os.path.samestat(info, expected)
             and info.st_size == expected.st_size and info.st_mtime_ns == expected.st_mtime_ns
             and info.st_ctime_ns == expected.st_ctime_ns)


def _snapshot(path):
    try:
        path = Path(path).absolute()
        _require(".." not in path.parts and not str(path).startswith(("\\\\", "//"))
                 and not any(":" in part for part in path.parts[1:]))
        check_path(path)
        before = path.lstat()
        _regular(before, before)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            _regular(os.fstat(stream.fileno()), before)
            raw = stream.read(before.st_size + 1)
            _require(len(raw) == before.st_size)
            _regular(os.fstat(stream.fileno()), before)
        check_path(path)
        _regular(path.lstat(), before)
        return _parse(raw), hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        raise ValueError("Invalid Cargo release snapshot") from None


def _url(name):
    lower = name.lower()
    if len(lower) < 3:
        prefix = str(len(lower))
    elif len(lower) == 3:
        prefix = f"3/{lower[0]}"
    else:
        prefix = f"{lower[:2]}/{lower[2:4]}"
    return f"https://index.crates.io/{prefix}/{lower}"


def _status(response, **_):
    # A response hook runs before requests may consume the body of a redirect
    # to prepare Response.next, even with allow_redirects=False.
    if response.status_code not in (200, 404, 410):
        response.close()
        raise ValueError("Unexpected Cargo index status")


def _length(headers, limit):
    _require("Content-Range" not in headers and headers.get("Content-Encoding", "identity").lower() == "identity")
    size = headers.get("Content-Length")
    if "Transfer-Encoding" in headers:
        _require(headers["Transfer-Encoding"].lower() == "chunked" and size is None)
    if size is not None:
        _require(re.fullmatch(r"[0-9]{1,12}", size) and 0 < int(size) <= limit)
        return int(size)
    return None


class CargoReleases:
    """Cache one complete index per requested name for the lifetime of a scan."""

    def __init__(self, snapshot: Path | None = None, network: bool = False):
        if type(network) is not bool:
            raise ValueError("Expected explicit Cargo network setting")
        self._network = network and snapshot is None
        self._records = {}
        self._loaded = {}
        self._failed = set()
        self._lock = Lock()
        self._deadline = None
        self._remaining = _MAX_NETWORK
        self.info = {"source": "cargo", "mode": "network" if self._network else "disabled"}
        if snapshot is not None:
            self._records, digest = _snapshot(snapshot)
            self.info.update(mode="snapshot", sha256=digest, records=len(self._records))

    def _fetch(self, name):
        now = time.monotonic()
        if self._deadline is None:
            self._deadline = now + _TIMEOUT
        remaining = self._deadline - now
        _require(remaining > 0 and self._remaining > 0)
        limit = min(_MAX_CRATE, self._remaining)
        with requests.Session() as session:
            session.trust_env = False
            session.cookies.clear()
            with session.request("GET", _url(name), stream=True, allow_redirects=False,
                                 timeout=(min(5, remaining), min(15, remaining)),
                                 headers={"Accept-Encoding": "identity", "User-Agent": "DepReach"},
                                 hooks={"response": _status}) as response:
                _status(response)
                _require(time.monotonic() < self._deadline)
                if response.status_code in (404, 410):
                    return {}
                expected = _length(response.headers, limit)
                body = bytearray()
                for block in response.iter_content(chunk_size=65536):
                    self._remaining -= len(block)
                    _require(len(body) + len(block) <= (expected or limit) and time.monotonic() < self._deadline)
                    body.extend(block)
                _require(expected is None or len(body) == expected)
        records = _parse(bytes(body), name)
        _require(time.monotonic() < self._deadline and len(self._records) + len(records) <= _MAX_RECORDS)
        return records

    def lookup(self, name: str, version: str) -> dict | None:
        """Return a fresh exact record, including yanked status. Errors raise ValueError."""
        _coordinate(name, version)
        with self._lock:
            # Use the lowercase sparse path for caching, but never substitute
            # a different spelling for the case-sensitive index identity.
            key = name.lower()
            if self._network and key not in self._loaded:
                if key in self._failed or len(self._loaded) + len(self._failed) >= _MAX_REQUESTS:
                    raise ValueError("Cargo index unavailable or invalid")
                try:
                    records = self._fetch(name)
                except (OSError, requests.RequestException, ValueError, TypeError, RecursionError, OverflowError):
                    self._failed.add(key)
                    raise ValueError("Cargo index unavailable or invalid") from None
                self._records.update(records)
                self._loaded[key] = name if records else None
            if self._loaded.get(key) not in (None, name):
                raise ValueError("Cargo index unavailable or invalid")
            return deepcopy(self._records.get((name, version)))
