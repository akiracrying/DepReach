"""Bound one Go download to the selected build list and one stable update.

The transport provides untrusted bytes. Materialization validates framing,
coordinates and receipt syntax. Artifacts and go_contract.prepare still have
to verify the contents, the h1 sums and the complete dependency graph.
"""
import json
import os
import re
from contextlib import contextmanager
from pathlib import Path

from scripts import go_artifacts, go_contract, go_releases


_MAX_RAW = 74 * 1024 * 1024
_HEADER = re.compile(rb"([1-9][0-9]{0,7})\n")


def _check(condition, reason="go_download_requests"):
    if not condition:
        raise ValueError(reason)


def _validate(requests):
    """Revalidate all path components even when given a detached response."""
    _check(type(requests) is tuple and 2 <= len(requests) <= go_artifacts._MAX_MODULES)
    majors = {}
    for pair in requests:
        _check(type(pair) is tuple and len(pair) == 2 and go_contract._valid(*pair))
        name, version = pair
        major = go_contract._order(version)[0]
        _check(majors.setdefault(name, major) == major)
    _check(len(majors) == len(requests) - 1 and tuple(sorted(set(requests))) == requests)


def requests_for(mod: bytes, sums: bytes, name: str, version: str) -> tuple[tuple[str, str], ...]:
    """Do not disclose the root, historical sums or a name absent from go.mod."""
    root = go_contract._parse(mod, root=True)
    check = go_contract._check
    check(go_contract._valid(name, version) and name in root.requires, "go_target_invalid")
    old, new = go_contract._order(root.requires[name][0]), go_contract._order(version)
    check(new[0] == old[0] and new > old, "go_not_upgrade")
    check(any(not indirect for _, indirect in root.requires.values()), "go_graph_disconnected")
    rows, _ = go_contract._sums(sums)
    selected = [(module, current) for module, (current, _) in root.requires.items()]
    for module, current in selected:
        check(all((module, go_contract._order(current), metadata) in rows for metadata in (False, True)),
              "go_sum_missing")
    requests = tuple(sorted([*selected, (name, version)]))
    _validate(requests)
    return requests


def _receipts(data, requests):
    try:
        raw = bytes(data)
        # A Go command writes a stream of objects. The general-purpose
        # offline loader also supports arrays, which are not part of this wire.
        if not raw.lstrip(b" \r\n\t").startswith(b"{"):
            raise ValueError
        records = go_releases._index(raw)
        if records.keys() != set(requests):
            raise ValueError
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ValueError("go_download_receipts") from None
    # The index projects only Path, Version, Sum and GoModSum. No cache
    # directory, proxy URL, provenance text or user-controlled filename.
    return b"".join(json.dumps(records[key], separators=(",", ":")).encode("ascii") + b"\n"
                    for key in requests)


def _decode(requests, raw):
    _check(type(raw) is bytes, "go_download_protocol")
    _check(len(raw) <= _MAX_RAW, "go_download_limit")
    data = memoryview(raw)
    offset = 0

    def frame(limit):
        nonlocal offset
        match = _HEADER.match(raw, offset)
        _check(match, "go_download_protocol")
        length = int(match[1])
        _check(length <= limit, "go_download_limit")
        offset = match.end() + length
        _check(offset <= len(raw), "go_download_protocol")
        return data[match.end():offset]

    receipts = _receipts(frame(go_releases._MAX_BYTES), requests)
    proxy = {}
    remaining = go_artifacts._MAX_TOTAL
    for name, version in requests:
        folder = proxy
        for part in (*name.split("/"), "@v"):
            folder = folder.setdefault(part, {})
        for suffix, limit in ((".mod", go_artifacts._MAX_MOD), (".zip", go_artifacts._MAX_ZIP)):
            payload = frame(min(remaining, limit))
            remaining -= len(payload)
            folder[version + suffix] = payload
    _check(offset == len(raw), "go_download_protocol")
    return {"proxy": proxy, "downloads.json": receipts}


@contextmanager
def _directory(folder, parent, expected):
    # Pin every parent directory on the Linux download path. On Windows,
    # which lacks dir_fd, validate the entire private path at each descent.
    if os.name == "nt":
        if go_artifacts._directories(folder)[-1] != expected:
            raise ValueError
        yield None
        return
    fd = os.open(folder if parent is None else folder.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                 dir_fd=parent)
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != expected:
            raise ValueError
        yield fd
    finally:
        os.close(fd)


def _write(folder, tree, parent, chain, states):
    with _directory(folder, parent, chain[-1]) as fd:
        location = folder if fd is None else fd
        with os.scandir(location) as entries:
            if next(entries, None) is not None:
                raise ValueError
        for name, data in tree.items():
            path = folder / name
            entry = path if fd is None else name
            if fd is None and go_artifacts._directories(folder) != chain:
                raise ValueError
            if isinstance(data, dict):
                os.mkdir(entry, 0o700, dir_fd=fd)
                child = go_artifacts._directories(path)
                if child[:-1] != chain:
                    raise ValueError
                _write(path, data, fd, child, states)
                continue
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(entry, flags, 0o600, dir_fd=fd), "wb") as stream:
                initial = go_artifacts._file(os.fstat(stream.fileno()))
                if stream.write(data) != len(data):
                    raise ValueError
            final = go_artifacts._file(path.lstat())
            if initial[:2] != final[:2] or final[2] != len(data):
                raise ValueError
            states[path] = chain, final, data
        if go_artifacts._directories(folder) != chain:
            raise ValueError
        with os.scandir(location) as entries:
            if any(entry.name not in tree for entry in entries):
                raise ValueError


def materialize(folder: Path, requests: tuple, raw: bytes) -> tuple[Path, Path]:
    """Write a complete framed response to a caller-owned empty temporary directory."""
    _validate(requests)
    tree = _decode(requests, raw)
    try:
        if (not isinstance(folder, Path) or not folder.is_absolute()
                or any(part.endswith((" ", ".")) for part in folder.parts[1:])):
            raise ValueError
        chain = go_artifacts._directories(folder)
        states = {}
        _write(folder, tree, None, chain, states)
        # Bind the files back to the original frames, including a candidate
        # receipt for which the project might not yet carry a checksum.
        for path, (parents, state, data) in states.items():
            if go_artifacts._directories(path.parent) != parents:
                raise ValueError
            with go_artifacts._open(path, state) as stream:
                size = go_artifacts._CHUNK
                for pos in range(0, len(data), size):
                    if stream.read(size) != data[pos:pos + size]:
                        raise ValueError
        for path, (parents, state, _) in states.items():
            if go_artifacts._directories(path.parent) != parents or go_artifacts._file(path.lstat()) != state:
                raise ValueError
    except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
        raise ValueError("go_download_unsafe_path") from None
    return folder / "proxy", folder / "downloads.json"
