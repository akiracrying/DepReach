"""Use the GitHub Action revision shipped beside the installed scanner."""
import argparse
import base64
import csv
import hashlib
import io
import os
import re
import stat
import subprocess
import sys
from pathlib import Path


_REPOSITORY = "akiracrying/DepReach"
_PREFIX = b'{"repository":"' + _REPOSITORY.encode("ascii") + b'","sha":"'
_SUFFIX = b'"}\n'
_SIZE = len(_PREFIX) + 40 + len(_SUFFIX)
_MAX_RECORD = 1024 * 1024
_ERROR = "invalid_action_pin"


def _valid(sha):
    return re.fullmatch(r"[0-9a-f]{40}", sha) and sha != "0" * 40


def _unlinked(info):
    return not (stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _path():
    path = Path(__file__).with_name("action_commit.json")
    if not path.is_absolute() or ".." in path.parts or str(path).startswith(("\\\\", "//")):
        raise ValueError(_ERROR)
    for parent in reversed(path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or not _unlinked(info):
            raise ValueError(_ERROR)
    return path


def _read(path, before, *, allow_hardlinks=False):
    def check(info):
        if not (_unlinked(info) and stat.S_ISREG(info.st_mode) and (info.st_nlink == 1 or allow_hardlinks)
                and os.path.samestat(info, before) and info.st_size == before.st_size):
            raise ValueError(_ERROR)

    check(before)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        check(os.fstat(stream.fileno()))
        data = stream.read(before.st_size + 1)
    check(path.lstat())
    if len(data) != before.st_size:
        raise ValueError(_ERROR)
    return data


def _record_hash(path):
    """Only inspect adjacent metadata. RECORD names are data, never paths to open."""
    record = None
    with os.scandir(path.parent.parent) as entries:
        for entry in entries:
            if not re.fullmatch(r"depreach-.*\.dist-info", entry.name, re.ASCII | re.I):
                continue
            info = entry.stat(follow_symlinks=False)
            if record or not stat.S_ISDIR(info.st_mode) or not _unlinked(info):
                raise ValueError(_ERROR)
            record = Path(entry.path) / "RECORD"
    if record is None:
        return None
    info = record.lstat()
    if not 0 < info.st_size <= _MAX_RECORD:
        raise ValueError(_ERROR)
    rows = io.StringIO(_read(record, info).decode("utf-8"), newline="")
    expected = None
    for name, digest, size in csv.reader(rows, strict=True):
        name = name.replace("\\", "/")
        if name.rsplit("/", 1)[-1].casefold() != path.name:
            continue
        if (expected is not None or name != "scripts/" + path.name or size != str(_SIZE)
                or not re.fullmatch(r"sha256=[A-Za-z0-9_-]{43}", digest)):
            raise ValueError(_ERROR)
        expected = digest
    if expected is None:
        raise ValueError(_ERROR)
    return expected


def read_pin() -> str | None:
    """Return None only for an unstamped install. Never consult the project or Git."""
    try:
        path = _path()
        try:
            before = path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(before.st_mode) or before.st_size != _SIZE:
            raise ValueError(_ERROR)
        expected = _record_hash(path)
        data = _read(path, before, allow_hardlinks=expected is not None)
        if expected is not None:
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
            if expected != "sha256=" + digest:
                raise ValueError(_ERROR)
        sha = data[len(_PREFIX):-len(_SUFFIX)].decode("ascii")
        if data == _PREFIX + sha.encode("ascii") + _SUFFIX and _valid(sha):
            return sha
    except (OSError, ValueError, csv.Error):
        pass
    raise ValueError(_ERROR)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Stamp an official release checkout.", allow_abbrev=False)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--sha", required=True)
    args = parser.parse_args(argv)
    if args.repository != _REPOSITORY or not _valid(args.sha):
        parser.error("Expected the official repository and a full lowercase release commit SHA.")
    try:
        path = _path()
        root = path.parent.parent
        # Restrict Git to this checkout even if invoked from a different repository.
        result = subprocess.run(
            ["git", "--no-replace-objects", "rev-parse", "--verify", "HEAD^{commit}"],
            cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, timeout=15, env={"GIT_DIR": str(root / ".git"), "GIT_NO_LAZY_FETCH": "1",
                                         "GIT_ALLOW_PROTOCOL": "", "GIT_TERMINAL_PROMPT": "0"},
        )
        sha = args.sha.encode("ascii")
        if result.stdout != sha + b"\n":
            raise ValueError(_ERROR)
        with path.open("xb") as stream:
            stream.write(_PREFIX + sha + _SUFFIX)
        return 0
    except (ValueError, OSError, subprocess.SubprocessError):
        print("Cannot stamp this checkout with the requested GitHub Action commit.", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
