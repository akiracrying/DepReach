"""Verify a local image transfer without opening its contents as an archive.

Usage: python -I -S -B scripts/image_export_receiver.py DIRECTORY RECEIPT_SHA256 VERSION REVISION WHEEL_SHA256
Supply all expected values independently of the transfer.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


def _require(condition):
    if not condition:
        raise ValueError


def _unique(items):
    result = {}
    for key, value in items:
        _require(key not in result)
        result[key] = value
    return result


def _invalid_number(_):
    raise ValueError


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) and value != "0" * 64


def _identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns


def _stamp(info):
    # Windows can report different ctimes via path and handle. Compare each
    # to its own earlier observation and match the common fields across APIs.
    return _identity(info), info.st_ctime_ns


def _snapshot(folder):
    for path in (*reversed(folder.parents), folder):
        info = path.lstat()
        _require(stat.S_ISDIR(info.st_mode)
                 and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    result = {folder: _stamp(info)}
    expected = {"receipt.json", "image.tar"}
    with os.scandir(folder) as entries:
        for entry in entries:
            _require(entry.name in expected)
            expected.remove(entry.name)
            path = folder / entry.name
            info = path.lstat()
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                     and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
            result[path] = _stamp(info)
    _require(not expected)
    return result


def _verify_file(path, snapshot, digest, *, size=None):
    """Keep only the bounded receipt. Hash the opaque image in fixed-size chunks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    data = bytearray()
    sha = hashlib.sha256()
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        path_identity, _ = snapshot[path]
        _require(_identity(info) == path_identity)
        remaining = info.st_size
        if size is None:
            _require(0 < remaining <= 4096)
        else:
            _require(remaining == size)
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            _require(chunk)
            remaining -= len(chunk)
            sha.update(chunk)
            if size is None:
                data.extend(chunk)
        _require(not stream.read(1) and _stamp(os.fstat(stream.fileno())) == _stamp(info))
    _require(sha.hexdigest() == digest)
    return data


def verify_evidence(directory, receipt_sha, version, revision, wheel_sha):
    """Return the configuration ID and kit digest from one verified receipt."""
    folder = Path(directory)
    # Match offline_install._safe_path without importing the checkout. Check
    # the normalized root so mixed Windows separators cannot hide a UNC path.
    _require(folder.is_absolute() and not str(folder).startswith(("\\\\", "//"))
             and str(folder).isprintable() and ".." not in folder.parts)
    for part in folder.parts[1:]:
        _require(":" not in part and not part.endswith((" ", "."))
                 and not re.fullmatch(r"(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", part))
    _require(_digest(receipt_sha) and _digest(wheel_sha))
    _require(len(version) <= 63 and version != "0.0.0"
             and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version))
    _require(re.fullmatch(r"[0-9a-f]{40}", revision) and revision != "0" * 40)
    snapshot = _snapshot(folder)
    raw = _verify_file(folder / "receipt.json", snapshot, receipt_sha)
    record = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                        parse_constant=_invalid_number, parse_float=_invalid_number)
    _require(isinstance(record, dict) and record.keys() == {"schema", "smoke", "archive"}
             and record["schema"] == "depreach.local-image-export.v1")
    smoke, archive = record["smoke"], record["archive"]
    _require(isinstance(smoke, dict) and isinstance(archive, dict) and archive.keys() == {"size", "sha256"})
    size, digest = archive["size"], archive["sha256"]
    _require(type(size) is int and 0 < size < 2**63 and _digest(digest))
    image = smoke.pop("image_config_id", None)
    _require(isinstance(image, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", image) and len(set(image[7:])) > 1)
    kit = smoke.pop("kit_manifest_sha256", None)
    _require(_digest(kit))
    _require(smoke == {
        "schema": "depreach.local-image-smoke.v1", "smoke": "passed", "platform": "linux/amd64",
        "version": version, "revision": revision, "wheel_sha256": wheel_sha,
    })
    _verify_file(folder / "image.tar", snapshot, digest, size=size)
    _require(_snapshot(folder) == snapshot)
    return image, kit


def verify(directory, receipt_sha, version, revision, wheel_sha):
    image, _ = verify_evidence(directory, receipt_sha, version, revision, wheel_sha)
    return image


def main():
    try:
        config_id = verify(*sys.argv[1:])
    except (OSError, TypeError, ValueError, RecursionError):
        print("Invalid DepReach image transfer.", file=sys.stderr)
        return 4
    print(config_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
