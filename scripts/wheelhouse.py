"""Verify an offline DepReach wheel set for the running Python and platform.

Only the directory, ZIP member table and distribution headers are inspected.
The SHA-256 binds all bytes to the caller's manifest. This is not a signature
or an assertion that the code in any distribution is safe to run.
"""
import hashlib
import io
import os
import re
import stat
import sys
import zipfile
from collections import deque
from dataclasses import dataclass
from email.parser import BytesHeaderParser
from pathlib import Path

from packaging import tags
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from scripts.offline_install import PARSER_EXTRAS


_MAX_WHEELS = 256
_MAX_WHEEL = 64 * 1024 * 1024
_MAX_TOTAL = 512 * 1024 * 1024
_MAX_MEMBERS = 16000
_MAX_EXPANDED = 256 * 1024 * 1024
_MAX_METADATA = 2 * 1024 * 1024
_MAX_REQUIREMENTS = 8192
_MAX_CHECKS = 65536


class _Rejected(ValueError):
    """Fixed codes only. No path, dependency, URL or archive contents."""


def _check(condition, reason):
    if not condition:
        raise _Rejected(reason)


def _linked(info):
    return (stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _files(directory):
    _check(".." not in directory.parts and not str(directory).startswith(("\\\\", "//")), "unsafe_wheelhouse")
    directory = directory.absolute()
    for path in (*reversed(directory.parents), directory):
        info = path.lstat()
        _check(stat.S_ISDIR(info.st_mode) and not _linked(info), "unsafe_wheelhouse")
    files, size = [], 0
    with os.scandir(directory) as entries:
        for entry in entries:
            path = directory / entry.name
            info = path.lstat()
            _check(stat.S_ISREG(info.st_mode) and not _linked(info) and info.st_nlink == 1, "unsafe_wheel_file")
            _check(re.fullmatch(r"[a-zA-Z0-9._+!-]{1,251}\.whl", path.name), "invalid_wheel_filename")
            size += info.st_size
            _check(len(files) < _MAX_WHEELS and 0 < info.st_size <= _MAX_WHEEL and size <= _MAX_TOTAL,
                   "wheelhouse_limit")
            files.append((path, info))
    return sorted(files)


def _read(path, info):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        current = os.fstat(stream.fileno())
        _check(os.path.samestat(info, current) and stat.S_ISREG(current.st_mode)
               and current.st_nlink == 1 and current.st_size == info.st_size, "unsafe_wheel_file")
        raw = stream.read(info.st_size + 1)
        _check(len(raw) == info.st_size and os.fstat(stream.fileno()).st_mtime_ns == info.st_mtime_ns,
               "wheel_changed")
        return raw


def _name(value):
    _check(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,198}[a-zA-Z0-9])?", value), "invalid_wheel_name")
    return canonicalize_name(value)


def _bounded_tags(value):
    # parse_tag expands a product of interpreters, ABIs and platforms.
    parts = value.split("-")
    count = 1
    for part in parts:
        count *= 1 + part.count(".")
    _check(len(parts) == 3 and count <= 256
           and all(re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", part) for part in parts),
           "invalid_wheel_tag")


def _members(archive, name, version):
    seen, roots, expanded = set(), set(), 0
    _check(len(archive.infolist()) <= _MAX_MEMBERS, "wheel_archive_limit")
    for member in archive.infolist():
        expanded += member.file_size
        _check(expanded <= _MAX_EXPANDED, "wheel_archive_limit")
        path = member.filename.removesuffix("/")
        parts = path.split("/")
        mode = stat.S_IFMT(member.external_attr >> 16)
        _check(member.orig_filename == member.filename and len(path) <= 1024 and path.isprintable()
               and "\\" not in path and ":" not in path and all(p and not p.endswith((".", " ")) for p in parts)
               and mode in (0, stat.S_IFDIR if member.is_dir() else stat.S_IFREG)
               and not member.external_attr & stat.FILE_ATTRIBUTE_REPARSE_POINT
               and not member.flag_bits & 1 and member.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
               "unsafe_wheel_member")
        key = path.casefold()
        _check(key not in seen, "duplicate_wheel_member")
        seen.add(key)
        # A wheel can also place importable files through its .data/ tree.
        install = key.split("/")
        if install[0].endswith(".data") and len(install) >= 3 and install[1] in ("purelib", "platlib"):
            install = install[2:]
        _check(not key.endswith(".pth") and install[0].split(".")[0] not in {"sitecustomize", "usercustomize", "pip"},
               "unsafe_wheel_startup")
        for index, part in enumerate(parts):
            if part.casefold().endswith(".dist-info"):
                _check(index == 0 and part.endswith(".dist-info"), "invalid_dist_info")
                roots.add(part)
    _check(len(roots) == 1, "invalid_dist_info")
    root = roots.pop()
    owner, sep, release = root.removesuffix(".dist-info").partition("-")
    _check(sep and _name(owner) == name and release == version, "wheel_identity_mismatch")
    required = {root + "/" + field for field in ("METADATA", "WHEEL", "RECORD")}
    _check(required <= set(archive.namelist()), "incomplete_wheel")
    return root


def _headers(archive, path, limit):
    member = archive.getinfo(path)
    _check(0 < member.file_size <= limit, "wheel_metadata_limit")
    headers = BytesHeaderParser().parsebytes(archive.read(member))
    _check(not headers.defects, "invalid_wheel_headers")
    return headers


def _values(headers, key):
    values = []
    for value in headers.get_all(key, []):
        _check(isinstance(value, str) and value.isascii() and 0 < len(value) <= 4096,
               "invalid_wheel_headers")
        value = re.sub(r"\r?\n[ \t]+", " ", value).strip(" \t")
        _check(value and value.isprintable(), "invalid_wheel_headers")
        values.append(value)
    return values


def _one(headers, key, *, optional=False):
    values = _values(headers, key)
    if optional and not values:
        return None
    _check(len(values) == 1, "invalid_wheel_headers")
    return values[0]


def _compatibility(headers, expected, build):
    _check(_one(headers, "Wheel-Version") == "1.0"
           and _one(headers, "Root-Is-Purelib").lower() in ("true", "false"), "invalid_wheel_headers")
    declared_build = _one(headers, "Build", optional=True)
    _check(declared_build is None or declared_build == build, "wheel_build_mismatch")
    declared = set()
    values = _values(headers, "Tag")
    _check(0 < len(values) <= 256, "invalid_wheel_tag")
    for value in values:
        _bounded_tags(value)
        declared.update(tags.parse_tag(value))
    _check(declared == expected, "wheel_tag_mismatch")


@dataclass(frozen=True)
class _Distribution:
    record: dict
    provides: set[str]
    dependencies: list[Requirement]


def _distribution(filename, raw, supported):
    pieces = filename.removesuffix(".whl").split("-")
    _check(len(pieces) in (5, 6), "invalid_wheel_filename")
    build = pieces[2] if len(pieces) == 6 else None
    _check(build is None or re.fullmatch(r"[0-9][A-Za-z0-9_]*", build), "invalid_wheel_filename")
    _bounded_tags("-".join(pieces[-3:]))
    name, parsed, _, expected = parse_wheel_filename(filename)
    version = str(parsed)
    _check(_name(pieces[0]) == name and pieces[1] == version, "invalid_wheel_filename")
    _check(name != "pip", "unsafe_wheel_startup")
    _check(expected & supported, "incompatible_wheel_tag")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        root = _members(archive, name, version)
        _compatibility(_headers(archive, root + "/WHEEL", 65536), expected, build)
        meta = _headers(archive, root + "/METADATA", _MAX_METADATA)
    _check(_one(meta, "Metadata-Version") in {"1.2", "2.0", "2.1", "2.2", "2.3", "2.4", "2.5"}
           and not meta.get_all("Requires"), "unsupported_wheel_metadata")
    _check(_name(_one(meta, "Name")) == name and str(Version(_one(meta, "Version"))) == version,
           "wheel_identity_mismatch")
    python = _one(meta, "Requires-Python", optional=True)
    if python is not None:
        specifier = SpecifierSet(python)
        _check(specifier and specifier.contains(".".join(map(str, sys.version_info[:3])), prereleases=True),
               "incompatible_requires_python")
    extras = _values(meta, "Provides-Extra")
    provides = {_name(extra) for extra in extras}
    _check(len(provides) == len(extras) <= 128, "invalid_wheel_extras")
    requirements = _values(meta, "Requires-Dist")
    _check(len(requirements) <= 1024, "wheel_dependency_limit")
    dependencies = []
    for text in requirements:
        _check(text.count("(") <= 32, "wheel_dependency_limit")
        req = Requirement(text)
        _check(req.url is None, "direct_url_dependency")
        _check(len(req.extras) <= 128, "wheel_dependency_limit")
        dependencies.append(req)
    record = {"filename": filename, "name": name, "version": version, "size": len(raw),
              "sha256": hashlib.sha256(raw).hexdigest()}
    return _Distribution(record, provides, dependencies)


def _closure(packages, root_extras):
    _check("depreach" in packages, "missing_depreach")
    # Visit base requirements and each requested extra once. More than one
    # parent can activate different extras on a previously visited package.
    pending = deque()
    scheduled = set()
    checks = 0

    def select(name, extra):
        if extra:
            _check(name != "depreach" or extra in root_extras, "unexpected_depreach_extra")
            _check(extra in packages[name].provides, "missing_wheel_extra")
        if (name, extra) not in scheduled:
            scheduled.add((name, extra))
            pending.append((name, extra))

    select("depreach", "")
    for extra in root_extras:
        select("depreach", extra)
    while pending:
        owner, extra = pending.popleft()
        for req in packages[owner].dependencies:
            checks += 1
            _check(checks <= _MAX_CHECKS, "wheel_dependency_limit")
            if req.marker and not req.marker.evaluate({"extra": extra}):
                continue
            name = _name(req.name)
            _check(name in packages, "missing_wheel_dependency")
            _check(req.specifier.contains(packages[name].record["version"], prereleases=True),
                   "wheel_version_conflict")
            select(name, "")
            for requested in sorted(req.extras):
                select(name, _name(requested))
    _check({name for name, _ in scheduled} == packages.keys(), "unexpected_wheel")


def inspect_wheels(directory: Path, *, node: bool = False, all_parsers: bool = False) -> list[dict]:
    """Return one deterministic record per wheel or reject the entire set."""
    try:
        _check(type(node) is bool and type(all_parsers) is bool and not (node and all_parsers),
               "invalid_wheel_profile")
        root_extras = PARSER_EXTRAS if all_parsers else ("node",) if node else ()
        supported = set(tags.sys_tags())
        packages = {}
        total = 0
        for path, info in _files(Path(directory)):
            distribution = _distribution(path.name, _read(path, info), supported)
            name = distribution.record["name"]
            _check(name not in packages, "duplicate_wheel_project")
            total += len(distribution.dependencies)
            _check(total <= _MAX_REQUIREMENTS, "wheel_dependency_limit")
            packages[name] = distribution
        _closure(packages, root_extras)
        return [packages[name].record for name in sorted(packages)]
    except _Rejected:
        raise
    except OSError:
        raise _Rejected("unreadable_wheelhouse") from None
    except Exception:
        # Never pass ZIP, email or packaging exceptions with input text to CI.
        raise _Rejected("invalid_wheel") from None
