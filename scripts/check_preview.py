"""Verify an unopened DepReach preview against independent CI outputs.

Run this file from a trusted checkout with python -I -S, before installing
anything from the bundle. The builder checks package metadata and contents.
Here the trusted SHA256SUMS hash binds both payloads to those checked bytes.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import zipfile


_NUMBER = r"(?:0|[1-9][0-9]*)"
_VERSION = rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:\.post{_NUMBER})?(?:\.dev{_NUMBER})?"
_SUMS = re.compile(
    rf"([a-f0-9]{{64}})  (depreach-({_VERSION})-py3-none-any\.whl)\n"
    r"([a-f0-9]{64})  (depreach-local-preview-[a-z0-9.-]+\.tgz)\n"
)
_LIMIT = 64 * 1024 * 1024
_STAMP = "scripts/action_commit.json"


def _require(condition):
    if not condition:
        raise ValueError("Invalid preview")


def _anchors(sha256, commit):
    _require(re.fullmatch(r"[a-f0-9]{64}", sha256) and re.fullmatch(r"[a-f0-9]{40}", commit)
             and commit != "0" * 40)


def _ordinary(path, *, folder=False):
    for location in (*reversed(path.parents), path):
        info = location.lstat()
        _require(not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
                 and (stat.S_ISDIR(info.st_mode) if folder or location != path
                      else stat.S_ISREG(info.st_mode) and info.st_nlink == 1))
    return info


def _unchanged(before, after):
    _require(os.path.samestat(before, after) and before.st_nlink == after.st_nlink
             and before.st_mtime_ns == after.st_mtime_ns and before.st_size == after.st_size)


def _verified(path, digest, limit, *, keep=True):
    before = _ordinary(path)
    _require(0 < before.st_size <= limit)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    data = io.BytesIO()
    checksum = hashlib.sha256()
    with os.fdopen(os.open(path, flags), "rb") as stream:
        _unchanged(before, os.fstat(stream.fileno()))
        remaining = before.st_size
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            _require(chunk)
            remaining -= len(chunk)
            checksum.update(chunk)
            if keep:
                data.write(chunk)
        _require(not stream.read(1))
        _unchanged(before, os.fstat(stream.fileno()))
    _unchanged(before, _ordinary(path))
    _require(checksum.hexdigest() == digest)
    return data, before


def _check_stamp(data, commit):
    expected = b'{"repository":"akiracrying/DepReach","sha":"' + commit.encode("ascii") + b'"}\n'
    # Bound central-directory allocations before ZipFile builds its index.
    # The preview builder writes a single-disk wheel without a ZIP comment.
    footer = struct.Struct("<4s4H2LH")
    offset = data.seek(-footer.size, io.SEEK_END)
    magic, disk, start, entries, count, size, position, comment = footer.unpack(data.read())
    _require(magic == b"PK\x05\x06" and disk == start == comment == 0 and 0 < entries == count <= 10000
             and 0 < size <= 4 * 1024 * 1024 and position + size == offset)
    with zipfile.ZipFile(data) as archive:
        _require(len(archive.infolist()) == count)
        stamp = None
        for row in archive.infolist():
            path = row.orig_filename
            _require(path == row.filename and "\\" not in path and ":" not in path
                     and all(part not in ("", ".", "..") and not part.endswith((" ", "."))
                             for part in path.removesuffix("/").split("/")))
            if path.removesuffix("/").rsplit("/", 1)[-1].casefold() == "action_commit.json":
                _require(stamp is None and path == _STAMP)
                stamp = row
        _require(stamp is not None and stat.S_IFMT(stamp.external_attr >> 16) in (0, stat.S_IFREG)
                 and not stamp.external_attr & 0x10 and not stamp.flag_bits & 1
                 and stamp.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                 and stamp.file_size == len(expected) and 0 < stamp.compress_size <= 1024)
        with archive.open(stamp) as stream:
            _require(stream.read(len(expected) + 1) == expected)


def verify(folder: Path, *, sha256: str, commit: str) -> dict:
    """Return only validated identifiers and basenames. Never extract either archive."""
    _anchors(sha256, commit)
    _require(folder.is_absolute() and ".." not in folder.parts and str(folder).isprintable()
             and not str(folder).startswith(("//", "\\\\"))
             and all(":" not in part and not part.endswith((" ", ".")) for part in folder.parts[1:]))
    directory = _ordinary(folder, folder=True)
    sums = folder / "SHA256SUMS"
    contents, original = _verified(sums, sha256, 1024)
    match = _SUMS.fullmatch(contents.getvalue().decode("ascii"))
    _require(match)
    wheel_sha, wheel, version, npm_sha, npm = match.groups()
    npm_version = version if version.count(".") == 2 else "0.0.0-dev.sha-" + wheel_sha[:12]
    _require(npm == f"depreach-local-preview-{npm_version}.tgz" and max(len(npm), len(wheel)) <= 255)
    names = {sums.name, wheel, npm}
    with os.scandir(folder) as listing:
        for entry in listing:
            _require(entry.name in names)
            names.remove(entry.name)
    _require(not names)
    data, wheel_info = _verified(folder / wheel, wheel_sha, _LIMIT)
    _, npm_info = _verified(folder / npm, npm_sha, _LIMIT, keep=False)
    _check_stamp(data, commit)
    _unchanged(directory, _ordinary(folder, folder=True))
    for path, before in ((sums, original), (folder / wheel, wheel_info), (folder / npm, npm_info)):
        _unchanged(before, _ordinary(path))
    return {"sha": commit, "version": version, "wheel": wheel, "npm": npm, "checksums_sha256": sha256}


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        _require(len(args) == 5 and set(args[1::2]) == {"--sha256", "--commit"})
        folder = Path(args[0])
        _require(folder.is_absolute())
        options = dict(zip(args[1::2], args[2::2]))
        sha256, commit = options["--sha256"], options["--commit"]
        _anchors(sha256, commit)
    except (ValueError, TypeError):
        print("Expected an absolute preview directory, --sha256 HASH and --commit SHA.", file=sys.stderr)
        return 2
    try:
        result = verify(folder, sha256=sha256, commit=commit)
    except Exception:
        print("DepReach preview verification failed.", file=sys.stderr)
        return 4
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
