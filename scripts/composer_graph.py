"""Recover Composer roots only for a consistent, closed, stable lock graph.

The content hash checks the selected composer.json fields for freshness.
It authenticates neither composer.lock nor any source or installed package.
"""
import hashlib
import json
import re
from graphlib import CycleError, TopologicalSorter


_MANIFEST = "composer_manifest_invalid"
_STALE = "composer_content_hash_mismatch"
_METADATA = "composer_metadata_unsupported"
_SOURCE = "composer_source_unsupported"
_RANGE = "composer_constraint_unsupported"
_MISMATCH = "composer_constraint_mismatch"
_SCOPE = "composer_scope_mismatch"
_GRAPH = "composer_graph_incomplete"
_LIMIT = "composer_graph_limit"
REASONS = frozenset({_MANIFEST, _STALE, _METADATA, _SOURCE, _RANGE, _MISMATCH, _SCOPE, _GRAPH, _LIMIT})

_MAX_PACKAGES = 4096
_MAX_EDGES = 32768
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_NAME = re.compile(r"[a-z0-9]+(?:[_.-][a-z0-9]+)*/[a-z0-9]+(?:(?:[_.]|--?)[a-z0-9]+)*")
_PLATFORM = re.compile(r"php|ext-[a-z0-9][a-z0-9._-]{0,62}")
_MAJOR = r"(?:0|[1-9][0-9]{0,4})"
_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"v?({_MAJOR}\.{_NUMBER}\.{_NUMBER})")
_NEXT = re.compile(rf"([~^])v?({_MAJOR}(?:\.{_NUMBER}){{0,2}})")
_WILDCARD = re.compile(rf"v?({_MAJOR}(?:\.{_NUMBER})?)\.\*")
_PLATFORM_TERM = re.compile(rf"\*|(?:[~^]|[<>]=?)?v?{_MAJOR}(?:\.{_NUMBER}){{0,2}}")
_HASH_KEYS = {"name", "version", "require", "require-dev", "minimum-stability", "prefer-stable"}
_INFO = {"type", "description", "authors", "keywords", "homepage", "license", "time", "support", "readme",
         "funding", "autoload", "autoload-dev", "bin", "suggest"}
_ROOT_KEYS = _HASH_KEYS | _INFO | {"$schema", "_comment", "config"}
_PACKAGE_KEYS = _INFO | {"name", "version", "source", "dist", "require", "require-dev", "notification-url", "abandoned"}
_LOCK_KEYS = {"_readme", "content-hash", "packages", "packages-dev", "minimum-stability", "prefer-stable",
              "prefer-lowest", "platform", "platform-dev", "aliases", "stability-flags", "plugin-api-version"}


def _check(condition, reason=_METADATA):
    if not condition:
        raise ValueError(reason)


def _number_error(_):
    raise ValueError(_MANIFEST)


def _unique(items):
    result = {}
    for key, value in items:
        _check(key not in result and not _SURROGATE.search(key), _MANIFEST)
        result[key] = value
    return result


def _parse(raw):
    _check(type(raw) is bytes, _MANIFEST)
    _check(len(raw) <= 1024 * 1024 and sum(raw.count(c) for c in (b"{", b"[", b",")) <= 100_000, _LIMIT)
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_int=_number_error,
                          parse_float=_number_error, parse_constant=_number_error)
    except (ValueError, RecursionError):
        raise ValueError(_MANIFEST) from None
    _check(type(data) is dict, _MANIFEST)
    pending = [(data, 0)]
    while pending:
        obj, depth = pending.pop()
        _check(depth <= 32, _LIMIT)
        if isinstance(obj, dict):
            pending.extend((child, depth + 1) for child in obj.values())
        elif isinstance(obj, list):
            pending.extend((child, depth + 1) for child in obj)
        elif isinstance(obj, str):
            # PHP json_decode also rejects unmatched UTF-16 surrogate escapes.
            _check(not _SURROGATE.search(obj), _MANIFEST)
    return data


def _content_hash(data):
    # Composer\Package\Locker::getContentHash sorts only the outer keys.
    # JsonFile::encode(..., 0) escapes slashes. Empty associative arrays
    # parsed by PHP become [], including an empty require object.
    relevant = {k: [] if data[k] == {} else data[k] for k in sorted(_HASH_KEYS & data.keys())}
    encoded = json.dumps(relevant or [], separators=(",", ":"), ensure_ascii=True).replace("/", r"\/")
    return hashlib.md5(encoded.encode("ascii"), usedforsecurity=False).hexdigest()


def _name(raw):
    _check(type(raw) is str and 0 < len(raw) <= 255 and raw.isascii() and _NAME.fullmatch(raw.lower()))
    return raw.lower()


def _version(raw):
    _check(type(raw) is str and _VERSION.fullmatch(raw))
    return tuple(map(int, raw.removeprefix("v").split(".")))


def _satisfies(installed, raw):
    """Compare only stable releases, so an upper -dev boundary excludes its whole release."""
    if raw == "*":
        return True
    if _VERSION.fullmatch(raw):
        return installed == _version(raw)
    wildcard = _WILDCARD.fullmatch(raw)
    if wildcard:
        prefix = tuple(map(int, wildcard[1].split(".")))
        return installed[:len(prefix)] == prefix
    match = _NEXT.fullmatch(raw)
    _check(match, _RANGE)
    parts = tuple(map(int, match[2].split(".")))
    lower = parts + (0,) * (3 - len(parts))
    if match[1] == "~":
        width = max(1, len(parts) - 1)
    else:
        width = next((i for i, n in enumerate(parts, 1) if n), len(parts))
    return installed >= lower and installed[:width] == lower[:width]


def _links(links):
    _check(type(links) is dict)
    _check(len(links) <= _MAX_PACKAGES + 256, _LIMIT)
    packages, platform = {}, {}
    for key, constraint in links.items():
        _check(type(key) is str and key.isascii() and len(key) <= 255)
        _check(type(constraint) is str and 0 < len(constraint) <= 256, _RANGE)
        name = key.lower()
        if _PLATFORM.fullmatch(name):
            # A platform declaration is evidence of an unmodeled requirement.
            # Never turn it into a library, or evaluate a local PHP runtime.
            _check(all(_PLATFORM_TERM.fullmatch(part) for part in constraint.split(" || ")), _RANGE)
            _check(name not in platform, _GRAPH)
            platform[name] = constraint
        else:
            _check(_name(name) not in packages, _GRAPH)
            packages[name] = constraint
    return packages, platform


def _origin(row, name):
    if "source" not in row and "dist" not in row:
        return
    source, dist = row.get("source"), row.get("dist")
    _check(type(source) is dict and source.keys() == {"type", "url", "reference"} and type(dist) is dict
           and dist.keys() <= {"type", "url", "reference", "shasum"}, _SOURCE)
    ref = source["reference"]
    _check(type(ref) is str and re.fullmatch(r"[0-9a-f]{40}", ref) and ref != "0" * 40
           and source["type"] == "git" and source["url"] == f"https://github.com/{name}.git"
           and dist.get("type") == "zip" and dist.get("reference") == ref
           and dist.get("url") == f"https://api.github.com/repos/{name}/zipball/{ref}"
           and dist.get("shasum", "") == "", _SOURCE)


def _metadata(data, lock):
    _check(type(lock) is dict and "packages" in lock)
    _check(not ({"repositories", "dist", "source"} & data.keys()) and "repositories" not in lock, _SOURCE)
    _check(data.keys() <= _ROOT_KEYS and data.get("type", "library") in ("project", "library"))
    config = data.get("config", {})
    _check(type(config) is dict and config.keys() <= {"sort-packages", "optimize-autoloader"}
           and all(type(value) is bool for value in config.values()))
    _check(lock.keys() <= _LOCK_KEYS and lock.get("aliases", []) == [] and lock.get("stability-flags", {}) in ({}, [])
           and lock.get("prefer-lowest", False) is False)
    _check(data.get("minimum-stability", "stable") == lock.get("minimum-stability", "stable") == "stable"
           and type(data.get("prefer-stable", False)) is bool
           and lock.get("prefer-stable", data.get("prefer-stable", False)) is data.get("prefer-stable", False))
    if "version" in data:
        _version(data["version"])
    return _name(data["name"]) if "name" in data else None


def _closure(roots, edges):
    reached = set(roots)
    pending = list(roots)
    while pending:
        for child in edges[pending.pop()]:
            if child not in reached:
                reached.add(child)
                pending.append(child)
    return reached


def roots(manifest: bytes, lock: dict, *, include_dev: bool) -> list[str]:
    """Check all requirements and both closures, then select the requested roots."""
    _check(type(include_dev) is bool, _SCOPE)
    data = _parse(manifest)
    owner = _metadata(data, lock)
    direct, platform = _links(data.get("require", {}))
    dev, dev_platform = _links(data.get("require-dev", {}))
    _check(lock.get("content-hash") == _content_hash(data), _STALE)
    _check(not direct.keys() & dev.keys() and not platform.keys() & dev_platform.keys(), _SCOPE)
    for field, expected in (("platform", platform), ("platform-dev", dev_platform)):
        saved = lock.get(field, {})
        _check(saved == expected or not expected and saved == [], _SCOPE)
    versions, edges, runtime = {}, {}, set()
    remaining = _MAX_EDGES - len(direct) - len(dev) - len(platform) - len(dev_platform)
    for section in ("packages", "packages-dev"):
        entries = lock.get(section, [])
        _check(type(entries) is list)
        _check(len(versions) + len(entries) <= _MAX_PACKAGES, _LIMIT)
        for row in entries:
            _check(type(row) is dict and row.keys() <= _PACKAGE_KEYS and row.get("type", "library") == "library")
            name = _name(row.get("name"))
            _check(name != owner and name not in versions, _GRAPH)
            _origin(row, name)
            versions[name] = _version(row.get("version"))
            # Dependencies' own require-dev entries are never installed here.
            edges[name], ignored = _links(row.get("require", {}))
            remaining -= len(edges[name]) + len(ignored)
            _check(remaining >= 0, _LIMIT)
            if section == "packages":
                runtime.add(name)
    _check(versions and (direct or dev), _GRAPH)
    for requirements in (direct, dev, *edges.values()):
        for name, constraint in requirements.items():
            _check(name in versions, _GRAPH)
            _check(_satisfies(versions[name], constraint), _MISMATCH)
    try:
        TopologicalSorter(edges).prepare()
    except CycleError:
        raise ValueError(_GRAPH) from None
    production = _closure(direct, edges)
    development = _closure(dev, edges)
    _check(production | development == versions.keys(), _GRAPH)
    _check(production == runtime and not runtime.intersection(dev), _SCOPE)
    return sorted(direct.keys() | dev.keys() if include_dev else direct)
