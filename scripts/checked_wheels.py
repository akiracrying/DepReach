"""Stage hash-checked universal wheels for two isolated CPython 3.11 checks.

Only a trusted metadata provider can bind an expected SHA-256 to a release.
No archive is opened, installed or executed here. The caller owns the
private temporary parent directory and the lifetime of the staged files.
"""
import hashlib
import os
import re
import stat
import time
from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

import requests
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_wheel_filename

from scripts.discovery import check_path, redirected
from scripts.hashed_pins import parse_hashed
from scripts.remediation import _pins


_MAX_RELEASES = 64
_MAX_WHEEL = 50 * 1024 * 1024
_MAX_BYTES = 180 * 1024 * 1024
_MAX_SECONDS = 120
_PREFIX = re.compile(r"https://files\.pythonhosted\.org/packages/[a-f0-9]{2}/[a-f0-9]{2}/[a-f0-9]{60}/")
_TAGS = ("-py3-none-any.whl", "-py2.py3-none-any.whl")


class _Blocked(Exception):
    """Fixed diagnostics only. Never propagate arbitrary provider errors."""


def _check(condition, reason):
    if not condition:
        raise _Blocked(reason)


@dataclass(frozen=True)
class _Wheel:
    filename: str
    sha256: str
    size: int | None
    url: str | None


def _requirements(raw):
    """Keep declarations separate from release metadata until the two agree."""
    _check(isinstance(raw, bytes) and len(raw) <= 16 * 1024 * 1024, "unsupported_requirements")
    text = raw.decode("utf-8-sig")
    _check(not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x85\u2028\u2029]", text), "unsupported_requirements")
    pins = _pins(raw)
    if pins is None:
        hashed = parse_hashed(raw)
        _check(hashed, "unsupported_requirements")
        versions = {name: pin.version for name, pin in hashed.items()}
        declared = {(name, pin.version): pin.sha256 for name, pin in hashed.items()}
    else:
        _check(not any(line.rstrip().endswith("\\") for line in text.splitlines()), "unsupported_requirements")
        versions = {name: pin[2] for name, pin in pins.items()}
        declared = {}
    _check(versions and all(len(name) <= 200 and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name)
                            for name in versions), "unsupported_requirements")
    return versions, declared


def _versions(raw):
    return _requirements(raw)[0]


def _python(row):
    spec = row.get("requires_python")
    if spec is None:
        return True
    _check(isinstance(spec, str) and len(spec) <= 4096, "invalid_requires_python")
    try:
        return SpecifierSet(spec).contains("3.11", prereleases=True)
    except ValueError:
        raise _Blocked("invalid_requires_python") from None


def _select(name, version, lookup, download):
    try:
        data = lookup(name, version)
    except Exception:
        raise _Blocked("release_lookup_failed") from None
    info = data.get("info") if isinstance(data, dict) else None
    _check(isinstance(info, dict) and isinstance(info.get("name"), str)
           and canonicalize_name(info["name"]) == name and info.get("version") == version,
           "release_identity_mismatch")
    _check(info.get("yanked") is False, "release_yanked_or_unknown")
    _check(_python(info), "incompatible_requires_python")
    files = data.get("urls")
    _check(isinstance(files, list) and len(files) <= 10000, "invalid_release_files")
    selected = None
    for row in files:
        _check(isinstance(row, dict) and isinstance(row.get("packagetype"), str), "invalid_release_files")
        if row["packagetype"] != "bdist_wheel" or row.get("yanked") is True:
            continue
        filename = row.get("filename")
        _check(isinstance(filename, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,255}", filename),
               "invalid_wheel_filename")
        if not filename.endswith(_TAGS):
            continue
        _check(row.get("yanked") is False, "wheel_yanked_or_unknown")
        try:
            owner, parsed, _, _ = parse_wheel_filename(filename)
        except ValueError:
            raise _Blocked("invalid_wheel_filename") from None
        _check(owner == name and str(parsed) == version and filename.split("-")[1] == version,
               "wheel_identity_mismatch")
        if not _python(row):
            continue
        _check(selected is None, "ambiguous_wheel")
        hashes = row.get("digests")
        digest = hashes.get("sha256") if isinstance(hashes, dict) else None
        _check(isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest), "invalid_wheel_hash")
        size = row.get("size")
        if "size" in row:
            _check(type(size) is int and 0 < size <= _MAX_WHEEL, "wheel_size_limit")
        url = row.get("url")
        if download or "url" in row:
            _check(isinstance(url, str) and url.endswith(filename) and _PREFIX.fullmatch(url[:-len(filename)]),
                   "invalid_wheel_url")
        selected = _Wheel(filename, digest.lower(), size, url)
    _check(selected is not None, "no_compatible_wheel")
    return selected


def _size(wheel, length, limit):
    _check(0 < length <= limit, "wheel_size_limit")
    _check(wheel.size is None or length == wheel.size, "wheel_size_mismatch")


def _local(wheel, directory, limit):
    path = directory / wheel.filename
    try:
        check_path(directory)
        expected = path.lstat()
        _check(not redirected(expected) and stat.S_ISREG(expected.st_mode) and expected.st_nlink == 1,
               "unsafe_wheel_file")
        _size(wheel, expected.st_size, limit)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            actual = os.fstat(stream.fileno())
            _check(stat.S_ISREG(actual.st_mode) and actual.st_nlink == 1 and os.path.samestat(expected, actual),
                   "unsafe_wheel_file")
            raw = stream.read(expected.st_size + 1)
            _check(len(raw) == expected.st_size, "wheel_size_mismatch")
            return raw
    except (OSError, ValueError):
        raise _Blocked("wheel_read_failed") from None


def _download(wheel, limit, deadline):
    try:
        with requests.Session() as session:
            session.trust_env = False
            with session.request("GET", wheel.url, stream=True, allow_redirects=False, timeout=(5, 15),
                                 headers={"Accept-Encoding": "identity"}) as response:
                _check(response.status_code == 200, "wheel_download_failed")
                _check(response.headers.get("Content-Encoding", "identity").lower() == "identity",
                       "unexpected_content_encoding")
                length = response.headers.get("Content-Length")
                if length is not None:
                    _check(re.fullmatch(r"[0-9]{1,12}", length), "wheel_size_mismatch")
                    _size(wheel, int(length), limit)
                raw = bytearray()
                for chunk in response.iter_content(chunk_size=65536):
                    _check(time.monotonic() < deadline, "wheel_time_limit")
                    _check(len(raw) + len(chunk) <= limit, "wheel_size_limit")
                    raw.extend(chunk)
                _check(length is None or len(raw) == int(length), "wheel_size_mismatch")
                return raw
    except _Blocked:
        raise
    except Exception:
        raise _Blocked("wheel_download_failed") from None


def declared_wheels_match(before, after, prepared):
    """Bind both normalized install manifests to every declared name, version and digest."""
    if (not isinstance(prepared, dict) or prepared.get("status") != "prepared"
            or prepared.get("declared_hashes_verified") is not True):
        return False
    for side, raw in (("before", before), ("after", after)):
        pins = parse_hashed(raw)
        record = prepared.get(side)
        if (not pins or not isinstance(record, dict) or type(record.get("wheels")) is not int
                or record["wheels"] != len(pins)):
            return False
        manifest = "".join(f"{name}=={pin.version} --hash=sha256:{pin.sha256}\n"
                           for name, pin in sorted(pins.items())).encode("ascii")
        if record.get("manifest_sha256") != hashlib.sha256(manifest).hexdigest():
            return False
    return True


def _stage(destination, versions, wheels, archives):
    def write(path, data):
        with path.open("xb") as stream:
            cleanup.callback(path.unlink, missing_ok=True)
            stream.write(data)
        path.chmod(0o644)

    result = {}
    check_path(destination.parent)
    with ExitStack() as cleanup:
        destination.mkdir(mode=0o700)
        cleanup.callback(destination.rmdir)
        for side, pins in versions.items():
            directory = destination / side
            directory.mkdir(mode=0o700)
            cleanup.callback(directory.rmdir)
            lines = []
            for name, version in sorted(pins.items()):
                wheel = wheels[name, version]
                write(directory / wheel.filename, archives[name, version])
                lines.append(f"{name}=={version} --hash=sha256:{wheel.sha256}\n")
            manifest = "".join(lines).encode("ascii")
            write(directory / "locked.txt", manifest)
            result[side] = {"wheels": len(lines), "manifest_sha256": hashlib.sha256(manifest).hexdigest()}
            directory.chmod(0o755)
        destination.chmod(0o755)
        cleanup.pop_all()
    return result


def prepare_wheels(before: bytes, after: bytes, destination: Path, *, lookup_release,
                   wheelhouse: Path | None, download: bool) -> dict:
    """Prepare complete before/after inputs. Local mode never falls back to HTTP."""
    result = {"status": "blocked", "reasons": [], "before": {"wheels": 0, "manifest_sha256": None},
              "after": {"wheels": 0, "manifest_sha256": None}}
    try:
        _check(type(download) is bool and download == (wheelhouse is None), "invalid_wheel_source")
        old, old_hashes = _requirements(before)
        new, new_hashes = _requirements(after)
        _check(bool(old_hashes) == bool(new_hashes), "pin_hash_mode_mismatch")
        _check(old.keys() == new.keys(), "pin_set_mismatch")
        # A shared release is looked up only once. Never let a second
        # declaration overwrite a different digest for the same identity.
        _check(all(old_hashes[key] == new_hashes[key] for key in old_hashes.keys() & new_hashes.keys()),
               "declared_hash_mismatch")
        declared = old_hashes | new_hashes
        versions = {"before": old, "after": new}
        copies = Counter(pin for pins in versions.values() for pin in pins.items())
        _check(len(copies) <= _MAX_RELEASES, "release_limit")
        destination = Path(destination).absolute()
        _check(".." not in destination.parts, "unsafe_destination")
        check_path(destination.parent)
        try:
            destination.lstat()
        except FileNotFoundError:
            pass
        else:
            raise _Blocked("destination_exists")
        if wheelhouse is not None:
            wheelhouse = Path(wheelhouse).absolute()
            check_path(wheelhouse)
            _check(".." not in wheelhouse.parts and stat.S_ISDIR(wheelhouse.lstat().st_mode)
                   and not destination.is_relative_to(wheelhouse), "unsafe_wheelhouse")
        deadline = time.monotonic() + _MAX_SECONDS
        wheels, archives = {}, {}
        # Check every release and reserve space for both copies of unchanged
        # packages before any download. Fetch each unique release just once.
        reserved = 0
        for key, count in sorted(copies.items()):
            _check(time.monotonic() < deadline, "wheel_time_limit")
            wheel = _select(*key, lookup_release, download)
            _check(not declared or declared.get(key) == wheel.sha256, "declared_hash_mismatch")
            reserved += count * (wheel.size or 0)
            _check(reserved <= _MAX_BYTES, "wheel_size_limit")
            wheels[key] = wheel
        remaining = _MAX_BYTES
        for key, wheel in wheels.items():
            _check(time.monotonic() < deadline, "wheel_time_limit")
            limit = min(_MAX_WHEEL, remaining // copies[key])
            _check(limit > 0, "wheel_size_limit")
            raw = _download(wheel, limit, deadline) if download else _local(wheel, wheelhouse, limit)
            _size(wheel, len(raw), limit)
            _check(hashlib.sha256(raw).hexdigest() == wheel.sha256, "wheel_hash_mismatch")
            remaining -= copies[key] * len(raw)
            archives[key] = raw
        result.update(_stage(destination, versions, wheels, archives))
        result.update(status="prepared", source="pypi" if download else "wheelhouse",
                      unique_releases=len(wheels), staged_bytes=_MAX_BYTES - remaining)
        if declared:
            result["declared_hashes_verified"] = True
    except _Blocked as exc:
        result["reasons"] = [str(exc)]
    except (OSError, ValueError, TypeError, RecursionError, AttributeError, OverflowError):
        result["reasons"] = ["wheel_preparation_failed"]
    return result
