"""Strict, data-only contract for one virtual uv project and ordinary PyPI wheels.

The lock is universal. A match for one interpreter, a root-only graph, or
matching the current wheel alone cannot attest the declared resolution.
"""
import re
from datetime import datetime

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import Version


_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?")
_PART = r"(?:0|[1-9][0-9]{0,15})"
_VERSION = re.compile(rf"{_PART}(?:\.{_PART}){{0,7}}")
_RANGE = re.compile(rf"(?:>=|<=|!=|==|~=|>|<) *{_PART}(?:\.{_PART}){{0,7}}(?:\.\*)?")
_HASH = re.compile(r"[0-9a-f]{64}")
_URL = re.compile(r"https://files\.pythonhosted\.org/packages/([0-9a-f]{2})/([0-9a-f]{2})/"
                  r"([0-9a-f]{60})/([A-Za-z0-9._-]{1,255})")
_STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
_ROOT = {"virtual": "."}
_PYPI = {"registry": "https://pypi.org/simple"}
_MAX_PACKAGES = 63  # one more release fits the 64-record verification budget
_MIB = 1024 * 1024


class Blocked(Exception):
    """Fixed, non-sensitive reason codes for unsupported projects or evidence."""
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def _check(condition, reason):
    if not condition:
        raise Blocked(reason)


def _toml(raw, limit, reason):
    _check(isinstance(raw, bytes) and 0 < len(raw) <= limit, reason)
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError, OverflowError):
        raise Blocked(reason) from None


def _name(value, reason="invalid_package_name"):
    _check(isinstance(value, str) and _NAME.fullmatch(value), reason)
    return canonicalize_name(value)


def _locked_name(value):
    _check(_name(value) == value, "invalid_package_name")
    return value


def _version(value):
    _check(isinstance(value, str) and len(value) <= 80 and _VERSION.fullmatch(value), "invalid_version")
    return value


def _specifiers(value, reason):
    _check(isinstance(value, str) and 0 < len(value) <= 512 and value.count(",") < 8
           and all(_RANGE.fullmatch(part.strip(" ")) for part in value.split(",")), reason)
    try:
        return SpecifierSet(value)
    except ValueError:
        raise Blocked(reason) from None


def _minor(value):
    """Accept an entire Python 3.x minor, including uv's normalized wildcard."""
    specs = _specifiers(value, "unsupported_python_range")
    if len(specs) == 1:
        spec = next(iter(specs))
        match = re.fullmatch(r"3\.(0|[1-9][0-9]?)\.\*", spec.version)
        _check(spec.operator == "==" and match, "unsupported_python_range")
        return int(match[1])
    lower = [s for s in specs if s.operator == ">="]
    upper = [s for s in specs if s.operator == "<"]
    _check(len(specs) == 2 and len(lower) == len(upper) == 1, "unsupported_python_range")
    match = re.fullmatch(r"3\.(0|[1-9][0-9]?)(?:\.0)?", lower[0].version)
    _check(match and Version(upper[0].version) == Version(f"3.{int(match[1]) + 1}"), "unsupported_python_range")
    return int(match[1])


def _covers(value, minor):
    """Prove each clause on all stable 3.minor.patch values, including holes."""
    reason = "incompatible_requires_python"
    floor, ceiling = Version(f"3.{minor}.0"), Version(f"3.{minor + 1}.0")
    for spec in _specifiers(value, reason):
        bound = Version(spec.version.removesuffix(".*"))
        _check(len(bound.release) <= 3 and spec.contains(floor, prereleases=True), reason)
        if spec.operator in ("<", "<="):
            _check(bound >= ceiling, reason)
        elif spec.operator == "!=":
            _check(not floor <= bound < ceiling, reason)
        elif spec.operator == "==":
            _check(spec.version.endswith(".*") and len(bound.release) <= 2, reason)
        # A lower bound or ~= with at most three components that admits
        # the floor cannot exclude a later patch in the same minor.


def _declarations(rows, *, structured=False):
    reason = "unsupported_dependency"
    _check(isinstance(rows, list) and len(rows) <= _MAX_PACKAGES, reason)
    result = {}
    for row in rows:
        if structured:
            _check(isinstance(row, dict) and row.keys() in ({"name"}, {"name", "specifier"}), reason)
            name = _locked_name(row["name"])
            spec = _specifiers(row["specifier"], reason) if "specifier" in row else SpecifierSet()
        else:
            _check(isinstance(row, str) and 0 < len(row) <= 768 and re.fullmatch(r"[a-zA-Z0-9_.!~=<> ,*()-]+", row),
                   reason)
            try:
                req = Requirement(row)
            except (ValueError, RecursionError, OverflowError):
                raise Blocked(reason) from None
            _check(not req.url and not req.extras and req.marker is None, reason)
            name = _name(req.name, reason)
            spec = _specifiers(str(req.specifier), reason) if req.specifier else SpecifierSet()
        _check(name not in result, "dependency_graph_mismatch")
        result[name] = spec
    return result


def _references(values):
    _check(isinstance(values, list) and len(values) <= _MAX_PACKAGES, "unsupported_dependency")
    result = set()
    for entry in values:
        _check(isinstance(entry, dict) and entry.keys() == {"name"}, "unsupported_dependency")
        name = _locked_name(entry["name"])
        _check(name not in result, "dependency_graph_mismatch")
        result.add(name)
    return sorted(result)


def _constraints(requirements, refs, versions):
    _check(sorted(requirements) == refs, "dependency_graph_mismatch")
    for name, spec in requirements.items():
        _check(name in versions, "dependency_graph_mismatch")
        _check(spec.contains(versions[name], prereleases=False), "dependency_version_conflict")


def _time(value, *, lock):
    reason = "artifact_mismatch" if lock else "invalid_release_artifacts"
    fraction = r"(?:\.[0-9]{1,3})?" if lock else r"(?:\.[0-9]{1,6})?"
    _check(isinstance(value, str) and re.fullmatch(_STAMP + fraction + "Z", value), reason)
    try:
        # Normalize the fractional width explicitly for Python 3.10, whose
        # ISO parser accepts only three or six fractional digits.
        stamp, _, subsecond = value[:-1].partition(".")
        return datetime.fromisoformat(stamp + "." + subsecond.ljust(6, "0")).isoformat(timespec="milliseconds")
    except ValueError:
        raise Blocked(reason) from None


def _artifact(row, name, version, kind):
    reason = "artifact_mismatch"
    _check(isinstance(row, dict) and row.keys() == {"url", "hash", "size", "upload-time"}, reason)
    url, digest, size = row["url"], row["hash"], row["size"]
    parts = isinstance(url, str) and _URL.fullmatch(url)
    _check(parts and isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
           and type(size) is int and 0 < size <= 50 * _MIB, reason)
    filename = parts[4]
    try:
        if kind == "sdist":
            _check(filename.endswith(f"-{version}.tar.gz"), reason)
            owner, parsed = parse_sdist_filename(filename)
        else:
            _check(filename.endswith(f"-{version}-py3-none-any.whl"), reason)
            owner, parsed, build, _ = parse_wheel_filename(filename)
            _check(not build, reason)
    except ValueError:
        raise Blocked(reason) from None
    _check(owner == name and str(parsed) == version, reason)
    return {"url": url, "filename": filename, "sha256": digest[7:], "size": size,
            "time": _time(row["upload-time"], lock=True), "key": "".join(parts.groups()[:3])}


def _lock(data):
    reason = "unsupported_uv_lock"
    _check(data.keys() == {"version", "revision", "requires-python", "package"}
           and type(data["version"]) is int and data["version"] == 1
           and type(data["revision"]) is int and data["revision"] == 5, reason)
    minor = _minor(data["requires-python"])
    rows = data["package"]
    _check(isinstance(rows, list) and 2 <= len(rows) <= _MAX_PACKAGES + 1, reason)
    root, versions, edges, files = None, {}, {}, {}
    names, hashes = set(), set()
    for row in rows:
        _check(isinstance(row, dict), reason)
        name, version = _locked_name(row.get("name")), _version(row.get("version"))
        _check(name not in names, "duplicate_package")
        names.add(name)
        if row.get("source") == _ROOT:
            _check(root is None and row.keys() == {"name", "version", "source", "dependencies", "metadata"}
                   and isinstance(row["metadata"], dict) and row["metadata"].keys() == {"requires-dist"}, reason)
            root = row
            continue
        _check(row.get("source") == _PYPI, "unsupported_package_source")
        _check(row.keys() - {"dependencies"} == {"name", "version", "source", "sdist", "wheels"}
               and isinstance(row["wheels"], list) and len(row["wheels"]) == 1, reason)
        versions[name] = version
        edges[name] = _references(row.get("dependencies", []))
        files[name] = {"sdist": _artifact(row["sdist"], name, version, "sdist"),
                       "bdist_wheel": _artifact(row["wheels"][0], name, version, "bdist_wheel")}
        for item in files[name].values():
            _check(item["sha256"] not in hashes, "artifact_mismatch")
            hashes.add(item["sha256"])
    _check(root is not None, "root_identity_mismatch")
    direct = _references(root["dependencies"])
    requirements = _declarations(root["metadata"]["requires-dist"], structured=True)
    _constraints(requirements, direct, versions)
    seen, active = set(), set()

    def visit(name):
        _check(name in versions and name not in active, "dependency_graph_mismatch")
        if name not in seen:
            active.add(name)
            for other in edges[name]:
                visit(other)
            active.remove(name)
            seen.add(name)

    for name in direct:
        visit(name)
    _check(seen == versions.keys(), "dependency_graph_mismatch")
    projection = {"versions": versions, "edges": edges, "direct": direct}
    return projection, root, minor, requirements, files


def _release(data, name, version, refs, versions, minor, files):
    _check(isinstance(data, dict) and isinstance(data.get("info"), dict), "missing_release_metadata")
    info = data["info"]
    _check(_name(info.get("name"), "release_identity_mismatch") == name
           and info.get("version") == version, "release_identity_mismatch")
    _check(info.get("yanked") is False, "yanked_release")
    _covers(info.get("requires_python"), minor)
    _check(info.get("requires_dist") is not None, "missing_requires_dist")
    _constraints(_declarations(info["requires_dist"]), refs, versions)
    rows = data.get("urls")
    _check(isinstance(rows, list) and len(rows) == 2, "invalid_release_artifacts")
    remaining = set(files)
    for row in rows:
        kind = row.get("packagetype") if isinstance(row, dict) else None
        _check(isinstance(kind, str) and kind in remaining, "invalid_release_artifacts")
        remaining.remove(kind)
        _check(row.get("yanked") is False, "yanked_release")
        _covers(row.get("requires_python"), minor)
        digests = row.get("digests")
        _check(isinstance(digests, dict) and isinstance(digests.get("sha256"), str)
               and _HASH.fullmatch(digests["sha256"]) and type(row.get("size")) is int, "invalid_release_artifacts")
        item = files[kind]
        _check(row.get("url") == item["url"] and row.get("filename") == item["filename"]
               and row["size"] == item["size"] and digests["sha256"] == item["sha256"]
               and digests.get("blake2b_256", item["key"]) == item["key"]
               and _time(row.get("upload_time_iso_8601"), lock=False) == item["time"], "artifact_mismatch")


def validate_lock(raw: bytes, manifest: bytes, *, lookup_release) -> dict:
    """Validate all declarations and artifact identities before an external lock check."""
    doc = _toml(manifest, 128 * 1024, "unsupported_manifest")
    project = doc.get("project")
    _check(doc.keys() == {"project"} and isinstance(project, dict)
           and project.keys() == {"name", "version", "dependencies", "requires-python"}, "unsupported_manifest")
    lock = _toml(raw, _MIB, "unsupported_uv_lock")
    graph, root, minor, requirements, files = _lock(lock)
    _check(_minor(project["requires-python"]) == minor, "unsupported_python_range")
    _check(_name(project["name"]) == root["name"] and project["version"] == root["version"], "root_identity_mismatch")
    declared = _declarations(project["dependencies"])
    _constraints(declared, graph["direct"], graph["versions"])
    _check(declared == requirements, "dependency_graph_mismatch")
    for name, version in sorted(graph["versions"].items()):
        record = lookup_release(name, version)
        _release(record, name, version, graph["edges"][name], graph["versions"], minor, files[name])
    return graph


def validate_delta(before: dict, after: dict, raw: bytes, updated: bytes, name: str, version: str) -> None:
    """Compare two independently validated locks. Only one version and its files may change."""
    reason = "unexpected_lock_delta"
    try:
        previous = _toml(raw, _MIB, reason)
        proposed = _toml(updated, _MIB, reason)
        prior, _, _, _, old_files = _lock(previous)
        current, _, _, _, new_files = _lock(proposed)
        _check(prior == before and current == after and _locked_name(name) in prior["versions"]
               and Version(_version(version)) > Version(prior["versions"][name]), reason)
        expected = {**prior, "versions": {**prior["versions"], name: version}}
        _check(current == expected, reason)
        old_hashes = {item["sha256"] for item in old_files[name].values()}
        _check(all(item["sha256"] not in old_hashes for item in new_files[name].values()), reason)
        for old, new in zip(previous["package"], proposed["package"]):
            _check(old["name"] == new["name"], reason)
            if old["name"] == name:
                old.update(version=version, sdist=new["sdist"], wheels=new["wheels"])
        _check(previous == proposed, reason)
    except Blocked:
        raise Blocked(reason) from None
