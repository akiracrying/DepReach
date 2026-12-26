"""Stage two npm v3 trees for a disposable Node check without invoking npm.

The caller supplies a private parent directory and mounts each resulting
directory read-only as node_modules. The lock binds artifact bytes, not trust
in the code. Only an external, isolated test worker may load the packages.
"""
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import tarfile
import time
import zlib
from collections import defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

import requests
from packageurl import PackageURL

from scripts.discovery import check_path, redirected
from scripts.npm_constraints import _conditions, satisfies
from scripts.npm_fix import (_Blocked, _check, _CONDITIONS, _dist, _empty_extra_dependencies, _INSTALL,
                             _LOCATION, _NAME, _safe_part, _supported_metadata)
from scripts.npm_inventory import VERSION, _resolve, _unique_object


_MIB = 1024 * 1024
_MAX_PACKAGES = 512
_MAX_EDGES = 8192
_MAX_ARCHIVE = 32 * _MIB
_MAX_TAR = 96 * _MIB
_MAX_COMPRESSED = 128 * _MIB
_MAX_EXPANDED = 384 * _MIB
_MAX_ENTRIES = 50_000
_MAX_SECONDS = 120
_TARGET = {"os": "linux", "cpu": "x64", "libc": "glibc"}
_NODE = "24.22.3"
_NATIVE = re.compile(r"\.(?:node|gyp|gypi|dll|dylib|exe|so(?:\..*)?|wasm|a|o|lib|obj)$", re.I)
_MAGIC = (b"\x7fELF", b"MZ", b"\0asm", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
          b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xca\xfe\xba\xbe")
_FLAGS = {"optional", "devOptional", "peer", "link", "inBundle", "hasShrinkwrap", "gypfile",
          "hasInstallScript", "patched", "packageExtensionsApplied", "npmExtensionApplied"}


def _json(raw, limit):
    _check(isinstance(raw, bytes) and 0 < len(raw) <= limit, "invalid_module_input")
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object,
                          parse_constant=lambda _: _check(False, "invalid_module_json"))
    except (ValueError, RecursionError):
        raise _Blocked("invalid_module_json") from None
    _check(isinstance(data, dict), "invalid_module_json")
    return data


def _package_name(name):
    _check(isinstance(name, str) and len(name) <= 214 and re.fullmatch(_NAME, name)
           and all(_safe_part(part) and part not in {"node_modules", "package.json"}
                   for part in name.split("/")), "unsafe_module_name")


def _shape(row):
    _check(isinstance(row, dict), "invalid_package_record")
    scripts = row.get("scripts", {})
    _check(isinstance(scripts, dict) and not _INSTALL.intersection(scripts), "install_script")
    _check(all(row.get(flag, False) is False for flag in _FLAGS)
           and type(row.get("dev", False)) is bool and _empty_extra_dependencies(row)
           and _supported_metadata(row),
           "unsupported_package_shape")
    _check(not next(_conditions("", row, _TARGET, _NODE), None), "unsupported_package_conditions")
    for field in ("dependencies", "devDependencies"):
        declarations = row.get(field, {})
        _check(isinstance(declarations, dict) and len(declarations) <= _MAX_PACKAGES
               and all(isinstance(s, str) for s in declarations.values()), "invalid_dependencies")


def _match(manifest, locked, *, root=False):
    _shape(manifest)
    if root:
        for field in ("name", "version"):
            _check(field not in locked or (isinstance(locked[field], str)
                                          and manifest.get(field) == locked[field]), "root_identity_mismatch")
        _check(locked.get("devDependencies", {}) == manifest.get("devDependencies", {}),
               "root_dependencies_mismatch")
    _check(locked.get("dependencies", {}) == manifest.get("dependencies", {}), "module_dependencies_mismatch")
    _check(all(locked.get(k) == manifest.get(k) for k in _CONDITIONS if not root or k in locked),
           "module_conditions_mismatch")


def _reachable(edges, roots):
    seen, pending = set(roots), list(roots)
    while pending:
        for child in edges[pending.pop()] - seen:
            pending.append(child)
            seen.add(child)
    return seen


def _graph(packages):
    edges, dev = defaultdict(set), set()
    count = 0
    for owner, row in packages.items():
        declared = row.get("dependencies", {})
        development = row.get("devDependencies", {})
        _check(not (owner and development) and not declared.keys() & development.keys(),
               "ambiguous_dependency_scope")
        count += len(declared) + len(development)
        _check(count <= _MAX_EDGES, "module_edge_limit")
        for name, spec in (declared | development).items():
            _package_name(name)
            target = _resolve(owner, name, packages)
            _check(target and spec.strip() and satisfies(packages[target]["version"], spec) is True,
                   "unresolved_module_dependency")
            (dev if name in development else edges[owner]).add(target)
    production = _reachable(edges, {""})
    _check(not any(packages[loc].get("dev") for loc in production), "ambiguous_dependency_scope")
    _check(production | _reachable(edges, dev) == packages.keys(), "orphan_module")


def _tree(raw, manifest):
    data = _json(raw, 8 * _MIB)
    packages = data.get("packages")
    _check(type(data.get("lockfileVersion")) is int and data["lockfileVersion"] == 3
           and not data.keys() - {"name", "version", "lockfileVersion", "requires", "packages"}
           and data.get("requires", True) is True and isinstance(packages, dict) and "" in packages,
           "unsupported_module_lock")
    _check(1 < len(packages) <= _MAX_PACKAGES + 1, "module_count_limit")
    root = packages[""]
    _shape(root)
    _match(manifest, root, root=True)
    for key in ("name", "version"):
        _check(key not in data or (isinstance(data[key], str) and manifest.get(key, data[key]) == data[key]),
               "root_identity_mismatch")
    for location, row in packages.items():
        if not location:
            continue
        _check(len(location) <= 1024 and location.count("node_modules/") <= 16
               and _LOCATION.fullmatch(location), "unsafe_module_location")
        path = location.removeprefix("node_modules/")
        parent, _, name = path.rpartition("/node_modules/")
        _check(not parent or "node_modules/" + parent in packages, "missing_module_parent")
        _package_name(name)
        _shape(row)
        _check(row.get("name", name) == name, "module_alias_unsupported")
        version = row.get("version")
        _check(isinstance(version, str) and len(version) <= 128 and VERSION.fullmatch(version)
               and satisfies(version, version) is True, "invalid_module_version")
        _dist(name, version, row.get("resolved"), row.get("integrity"))
    _graph(packages)
    return packages


@dataclass(frozen=True)
class _Release:
    name: str
    version: str
    url: str
    integrity: str

    def filename(self):
        # Match npm_sources._archive, including the canonical scoped PURL.
        namespace, _, short_name = self.name.rpartition("/")
        purl = PackageURL(type="npm", namespace=namespace or None, name=short_name, version=self.version)
        key = json.dumps([purl.to_string(), self.url, self.integrity]).encode()
        return hashlib.sha256(key).hexdigest() + ".tgz"


def _group(trees):
    groups, known = defaultdict(list), {}
    for side, tree in trees.items():
        for location, row in tree.items():
            if not location:
                continue
            name = location.removeprefix("node_modules/").split("/node_modules/")[-1]
            release = _Release(name, row["version"], row["resolved"], row["integrity"])
            _check(known.setdefault((name, release.version), release) == release, "conflicting_module_integrity")
            groups[release].append((side, location, row))
    return groups


def _local(cache, release, limit):
    path = cache / release.filename()
    try:
        check_path(cache)
        info = path.lstat()
        _check(stat.S_ISREG(info.st_mode) and not redirected(info) and info.st_nlink == 1, "unsafe_archive_file")
        _check(0 < info.st_size <= limit, "module_archive_limit")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            _check(os.path.samestat(info, opened) and opened.st_nlink == 1 and opened.st_size == info.st_size,
                   "unsafe_archive_file")
            data = stream.read(info.st_size + 1)
            _check(len(data) == info.st_size, "module_archive_changed")
            return data
    except (OSError, ValueError):
        raise _Blocked("module_archive_unavailable") from None


def _time_left(deadline):
    remaining = deadline - time.monotonic()
    _check(remaining > 0, "module_time_limit")
    return remaining


def _download(release, limit, deadline):
    def check_headers(response, **_):
        # Reject redirects before requests tries to consume their bodies.
        _check(response.status_code == 200, "module_download_failed")
        _check(response.headers.get("Content-Encoding", "identity").lower() == "identity",
               "unexpected_content_encoding")
        length = response.headers.get("Content-Length")
        if length is not None:
            _check(re.fullmatch(r"[0-9]{1,12}", length) and 0 < int(length) <= limit, "module_archive_limit")
        return response

    try:
        with requests.Session() as session:
            session.trust_env = False
            left = _time_left(deadline)
            with session.request("GET", release.url, stream=True, allow_redirects=False,
                                 timeout=(min(5, left), min(15, left)), headers={"Accept-Encoding": "identity"},
                                 hooks={"response": check_headers}) as response:
                check_headers(response)
                raw = bytearray()
                for chunk in response.iter_content(chunk_size=65536):
                    _time_left(deadline)
                    _check(len(raw) + len(chunk) <= limit, "module_archive_limit")
                    raw.extend(chunk)
                length = response.headers.get("Content-Length")
                _check(length is None or len(raw) == int(length), "module_download_failed")
                return raw
    except _Blocked:
        raise
    except Exception:
        raise _Blocked("module_download_failed") from None


@dataclass
class _Budget:
    deadline: float
    compressed: int = 0
    expanded: int = 0
    entries: int = 0
    files: int = 0
    staged: int = 0

    def inflate(self, raw, copies):
        _time_left(self.deadline)
        self.compressed += len(raw) * copies
        limit = min(_MAX_TAR, (_MAX_EXPANDED - self.expanded) // copies)
        stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = stream.decompress(raw, limit + 1)
        _check(len(data) <= limit, "module_expansion_limit")
        _check(stream.eof and not stream.unused_data and not stream.unconsumed_tail
               and len(data) % 512 == 0, "invalid_module_tarball")
        self.expanded += len(data) * copies
        return data

    def entry(self, count=1):
        _time_left(self.deadline)
        self.entries += count
        _check(self.entries <= _MAX_ENTRIES, "module_entry_limit")


def _members(data, copies, budget):
    """Parse bounded, ordinary ustar records only. No tar extraction or links."""
    cursor, entries, directories, files = 0, {}, {}, {}
    zero = bytes(512)
    while cursor < len(data):
        block = data[cursor:cursor + 512]
        if block == zero:
            _check(len(data) - cursor >= 1024 and data.count(b"\0", cursor) == len(data) - cursor,
                   "invalid_module_tarball")
            return files
        budget.entry(copies)
        _check(block[257:262] == b"ustar", "unsupported_tar_member")
        for field in (block[:100], block[345:500]):
            _check(not field.partition(b"\0")[2].strip(b"\0"), "unsafe_module_member")
        member = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
        _check(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
               and not member.linkname and (not member.isdir() or member.size == 0),
               "unsupported_tar_member")
        cursor += 512
        end = cursor + member.size
        _check(0 <= member.size <= 16 * _MIB and end <= len(data), "module_file_limit")
        parts = member.name.split("/")
        _check(parts[0] == "package" and (len(parts) > 1 or member.isdir()) and len(parts) <= 33
               and all(_safe_part(part) for part in parts), "unsafe_module_member")
        path = tuple(parts[1:])
        key = "/".join(path).lower()
        _check(key not in entries, "duplicate_module_member")
        entries[key] = member.isdir()
        _check(not any(part.lower() in {"node_modules", ".git", ".npmrc", "npm-shrinkwrap.json"}
                       for part in path), "unsupported_package_shape")
        # Reject ambiguous spellings on case-insensitive staging filesystems.
        for i in range(1, len(path) + int(member.isdir())):
            prefix = path[:i]
            canonical = "/".join(prefix).lower()
            _check(directories.setdefault(canonical, prefix) == prefix and entries.get(canonical, True),
                   "duplicate_module_member")
            _check(len(directories) * copies <= _MAX_ENTRIES, "module_entry_limit")
        if member.isdir():
            if path:
                files[path] = None
        else:
            _check(key not in directories, "duplicate_module_member")
            _check(parts[-1].lower() != "package.json" or path == ("package.json",), "nested_package_manifest")
            _check(not _NATIVE.search(key) and not data.startswith(_MAGIC, cursor, end), "native_module")
            files[path] = memoryview(data)[cursor:end]
        cursor += ((member.size + 511) // 512) * 512
    raise _Blocked("invalid_module_tarball")


def _mkdir(path, root, budget):
    if path == root:
        return
    try:
        info = path.lstat()
    except FileNotFoundError:
        pass
    else:
        _check(not redirected(info) and stat.S_ISDIR(info.st_mode), "unsafe_module_destination")
        return
    _mkdir(path.parent, root, budget)
    budget.entry()
    path.mkdir()
    path.chmod(0o755)


def _stage(destination, groups, cache, budget):
    rows = {"before": [], "after": []}
    for side in rows:
        _mkdir(destination / side, destination, budget)
    for release, instances in groups.items():
        _time_left(budget.deadline)
        copies = len(instances)
        limit = min(_MAX_ARCHIVE, (_MAX_COMPRESSED - budget.compressed) // copies)
        _check(limit > 0, "module_archive_limit")
        raw = _local(cache, release, limit) if cache else _download(release, limit, budget.deadline)
        _check(hashlib.sha512(raw).digest() == base64.b64decode(release.integrity[7:]), "module_hash_mismatch")
        digest = hashlib.sha256(raw).hexdigest()
        files = _members(budget.inflate(raw, copies), copies, budget)
        manifest = files.get(("package.json",))
        _check(manifest and len(manifest) <= _MIB, "missing_module_manifest")
        actual = _json(bytes(manifest), _MIB)
        _check(actual.get("name") == release.name and actual.get("version") == release.version,
               "module_identity_mismatch")
        for side, location, record in instances:
            _match(actual, record)
            base = destination / side / location.removeprefix("node_modules/")
            for parts, content in files.items():
                _time_left(budget.deadline)
                target = base.joinpath(*parts)
                if content is None:
                    _mkdir(target, destination, budget)
                    continue
                _mkdir(target.parent, destination, budget)
                with target.open("xb") as stream:
                    stream.write(content)
                target.chmod(0o644)
                budget.files += 1
                budget.staged += len(content)
            rows[side].append([location, digest])
    _time_left(budget.deadline)
    result = {}
    for side, entries in rows.items():
        canonical = json.dumps(sorted(entries), separators=(",", ":")).encode()
        result[side] = {"packages": len(entries), "manifest_sha256": hashlib.sha256(canonical).hexdigest()}
    return result


def prepare_modules(before: bytes, after: bytes, manifest: bytes, destination: Path, *,
                    archive_cache: Path | None, download: bool) -> dict:
    """Build two independent trees. Local mode never modifies the cache or falls back to HTTP."""
    result = {"status": "blocked", "reasons": [], "before": {"packages": 0, "manifest_sha256": None},
              "after": {"packages": 0, "manifest_sha256": None}}
    try:
        budget = _Budget(time.monotonic() + _MAX_SECONDS)
        _check(type(download) is bool and download == (archive_cache is None), "invalid_module_source")
        package = _json(manifest, _MIB)
        trees = {"before": _tree(before, package), "after": _tree(after, package)}
        _check(trees["before"].keys() == trees["after"].keys(), "module_set_mismatch")
        groups = _group(trees)
        destination = Path(destination).absolute()
        _check(".." not in destination.parts, "unsafe_module_destination")
        check_path(destination.parent)
        if archive_cache is not None:
            archive_cache = Path(archive_cache).absolute()
            check_path(archive_cache)
            _check(".." not in archive_cache.parts and stat.S_ISDIR(archive_cache.lstat().st_mode)
                   and not destination.is_relative_to(archive_cache), "unsafe_archive_cache")
        with ExitStack() as cleanup:
            try:
                destination.mkdir(mode=0o700)
            except FileExistsError:
                raise _Blocked("module_destination_exists") from None
            cleanup.callback(shutil.rmtree, destination)
            sides = _stage(destination, groups, archive_cache, budget)
            destination.chmod(0o755)
            cleanup.pop_all()
        result.update(sides)
        result.update(status="prepared", source="npm" if download else "archive_cache",
                      unique_releases=len(groups), compressed_bytes=budget.compressed,
                      staged_bytes=budget.staged, files=budget.files)
    except _Blocked as exc:
        result["reasons"] = [str(exc)]
    except (tarfile.TarError, zlib.error):
        result["reasons"] = ["invalid_module_tarball"]
    except (OSError, ValueError, TypeError, RecursionError, AttributeError, OverflowError):
        result["reasons"] = ["module_preparation_failed"]
    return result
