"""Read the pinned GitHub subset of SwiftPM Package.resolved without resolving URLs."""
import re

import semver
from packageurl import PackageURL


_MAX_PINS = 10_000
_GITHUB = re.compile(r"https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/"
                     r"([A-Za-z0-9_][A-Za-z0-9_.-]{0,99})")
_REVISION = re.compile(r"[0-9A-Fa-f]{40}(?:[0-9A-Fa-f]{24})?")


def _require(condition):
    if not condition:
        raise ValueError("Invalid Swift Package.resolved")


def _fields(row, required, optional=()):
    _require(isinstance(row, dict) and required <= row.keys() <= required.union(optional))


def _text(value, limit, *, empty=False):
    _require(isinstance(value, str) and len(value) <= limit and value.isprintable()
             and (value == "" and empty or value.strip()))
    return value


def _pins(data):
    _require(isinstance(data, dict) and type(data.get("version")) is int and data["version"] in (1, 2, 3))
    schema = data["version"]
    if schema == 1:
        _fields(data, {"version", "object"})
        _fields(data["object"], {"pins"})
        pins = data["object"]["pins"]
    else:
        _fields(data, {"version", "pins"}, {"originHash"} if schema == 3 else ())
        if data.get("originHash") is not None:
            _require(re.fullmatch(r"[0-9a-fA-F]{64}", _text(data["originHash"], 64)))
        pins = data["pins"]
    _require(isinstance(pins, list) and len(pins) <= _MAX_PINS)
    return schema, pins


def _source(row, schema):
    if schema == 1:
        _fields(row, {"repositoryURL", "state"}, {"package"})
        # The old package field is an optional display name. Identity comes from the repository.
        if row.get("package") is not None:
            _text(row["package"], 256)
        location = _text(row["repositoryURL"], 2048)
        # Check collisions even for sources that cannot produce a PURL.
        name = location.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        return name.removesuffix(".git"), location
    _fields(row, {"identity", "kind", "location", "state"}, {"originalLocation"})
    identity = _text(row["identity"], 256)
    kind = _text(row["kind"], 64)
    location = _text(row["location"], 2048, empty=kind == "registry")
    if row.get("originalLocation") is not None:
        _text(row["originalLocation"], 2048)
    # A registry pin may include a URL for a former source-control mapping.
    # It does not establish that the GitHub version was resolved.
    if kind != "remoteSourceControl" or row.get("originalLocation") is not None:
        return identity, None
    return identity, location


def _state(state, schema):
    _fields(state, set(), {"branch", "revision", "version"})
    version, branch, revision = (state.get(k) for k in ("version", "branch", "revision"))
    _require(version is None or branch is None)
    if branch is not None:
        _text(branch, 512)
    if revision is not None:
        _text(revision, 128)
    if schema == 1 or version is None:
        _require(revision is not None)
    if version is not None:
        _text(version, 128)
        if version.isascii() and semver.Version.is_valid(version):
            return version
    return None


def _github(location):
    if location is None:
        return None
    match = _GITHUB.fullmatch(location.removesuffix(".git"))
    if not match:
        return None
    owner, name = match.groups()
    if "--" in owner or ".." in name or name.endswith(".") or name.lower().endswith(".git"):
        return None
    return owner, name


def read_swift(inv, data: dict):
    """Project exact versions only. A flat pins list never implies dependency edges."""
    schema, pins = _pins(data)
    reasons = {"swift_dependency_graph_unavailable"}
    seen, locations, packages = set(), set(), []
    for row in pins:
        identity, location = _source(row, schema)
        version = _state(row["state"], schema)
        github = _github(location)
        if github:
            owner, name = github
            _require(identity.isascii() and identity.lower() == name.lower())
            revision = row["state"].get("revision")
            if revision is not None:
                _require(_REVISION.fullmatch(revision))
        else:
            reasons.add("swift_source_unmodeled")
        _require(identity.casefold() not in seen)
        seen.add(identity.casefold())
        if location is not None:
            _require(location not in locations)
            locations.add(location)
        if version is None:
            reasons.add("swift_version_unavailable")
        elif github:
            packages.append(PackageURL(type="swift", namespace="github.com/" + owner, name=name, version=version))
    inv.reasons.update(reasons)
    for package in packages:
        inv.add(package, source="github.com")
