"""Recheck Maven and NuGet path evidence before naming a dependency to review."""
from collections import Counter
import re

from packageurl import PackageURL

from scripts import maven_tree, nuget_assets
from scripts.ci_diff import _relative
from scripts.polyglot import _ROOT


_PATH = {"component_ref", "status", "reasons", "steps"}
_STEP = {"from", "to", "purl", "alternate_parents", "omitted_parent_count"}
_NUGET_REF = re.compile(r"depreach:nuget-assets:[a-f0-9]{64}")
_EXPORTS = {"maven-deps.json": "scope", "project.assets.json": "target"}


def _require(condition):
    if not condition:
        raise ValueError("Inconsistent build dependency path")


def _maven(package, step, context):
    scope, optional = step["scope"], step["optional"]
    _require(package.type == "maven" and package.namespace and scope in maven_tree._SCOPES
             and optional in ("true", "false") and not step["alternate_parents"] and not step["omitted_parent_count"])
    fields = package.qualifiers
    coordinate = (package.namespace, package.name, fields.get("type", "jar"), fields.get("classifier", ""),
                  package.version)
    _require(all(len(field) <= 255 for field in coordinate)
             and maven_tree._package(coordinate, scope, set()) == package)
    # A path has no sibling ordering evidence for repeated copies. Validate
    # only the first occurrence and abstain for any other ordinal.
    digest = maven_tree._digest(context, (step["purl"], scope, optional), 1)
    _require(step["to"] == maven_tree._PREFIX + digest.hex())
    return coordinate[:-1], digest


def _nuget(package, step, target):
    _require(package.type == "nuget" and not package.namespace and not package.qualifiers
             and len(package.version) <= 256)
    version = nuget_assets._VERSION.fullmatch(package.version)
    _require(version and nuget_assets._numeric(version[1]) and not re.search(r"\.[xX](?:\.|-|$)", package.version))
    name = nuget_assets._name(package.name)
    _require(step["to"] == nuget_assets.component_ref(target, name, package.version))
    return name


def _context(path, purl, field):
    """Verify every hop, including the original projection's component identities."""
    steps = path.get("steps")
    _require(path.keys() == _PATH | {field} and path["status"] == "resolved" and path["reasons"] == []
             and isinstance(steps, list) and 1 <= len(steps) <= 64)
    maven = field == "scope"
    value = path[field]
    if not maven:
        _require(isinstance(value, str) and len(value) <= 257)
        framework, slash, rid = value.partition("/")
        _require(nuget_assets.valid_target(framework, rid if slash else None))
    fields = _STEP | {"scope", "optional"} if maven else _STEP
    previous, context = _ROOT, b""
    seen, refs, alternatives = set(), set(), set()
    for step in steps:
        _require(isinstance(step, dict) and step.keys() == fields and step["from"] == previous)
        raw = step["purl"]
        _require(isinstance(raw, str) and 0 < len(raw) <= 2048 and raw.isascii())
        package = PackageURL.from_string(raw)
        _require(package.version and not package.subpath and package.to_string() == raw)
        other, omitted = step["alternate_parents"], step["omitted_parent_count"]
        _require(isinstance(other, list) and len(other) <= 16
                 and all(isinstance(ref, str) and _NUGET_REF.fullmatch(ref) for ref in other)
                 and sorted(set(other)) == other and type(omitted) is int and 0 <= omitted <= 20_000
                 and (not omitted or len(other) == 16))
        if maven:
            identity, context = _maven(package, step, context)
        else:
            identity = _nuget(package, step, value)
        previous = step["to"]
        _require(previous not in refs and identity not in seen)
        seen.add(identity)
        refs.add(previous)
        alternatives.update(other)
    # A parent on this same chain would imply a cycle or a shorter route.
    _require(not refs.intersection(alternatives) and previous == path["component_ref"]
             and steps[-1]["purl"] == purl and (not maven or value == steps[-1]["scope"]))
    return {"relationship": "direct" if len(steps) == 1 else "transitive", "root_dependency": steps[0]["purl"],
            field: value, "review_other_parents": bool(alternatives)}


def _routes(row, refs, manifest, purl):
    paths = row.get("dependency_paths")
    if (not isinstance(purl, str) or len(purl) > 2048 or row.get("purl") != purl
            or "installation_paths" in row or not manifest or ":" in manifest
            or _relative(manifest) != manifest or len(refs) != len(row["component_refs"])
            or not isinstance(paths, list) or len(paths) > 20_000):
        return {}
    repository = manifest == "pom.xml"
    field = "scope" if repository else _EXPORTS.get(manifest.rsplit("/", 1)[-1])
    if not field:
        return {}
    if "installed_version" in row and row["installed_version"] != PackageURL.from_string(purl).version:
        return {}
    routes = {}
    for path in paths:
        if not isinstance(path, dict) or not isinstance(path.get("component_ref"), str):
            return {}
        ref = path["component_ref"]
        if ref not in refs:
            return {}
        if ref in routes:
            routes[ref] = None
            continue
        try:
            if repository:
                _require(path.get("projection") == "local_repository"
                         and all(s["scope"] == "compile" and s["optional"] == "false" for s in path["steps"]))
                path = {k: v for k, v in path.items() if k != "projection"}
            routes[ref] = path, _context(path, purl, field)
        except (ValueError, TypeError, KeyError, AttributeError, IndexError):
            routes[ref] = None
    return routes


def instances(rows, purl):
    """Require one consistent route per reference in each advisory from its manifest."""
    manifests, mentions = Counter(), Counter()
    observations = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        manifest = row.get("manifest")
        if not isinstance(manifest, str) or len(manifest) > 4096:
            manifest = ""
        manifests[manifest] += 1
        if not isinstance(row.get("component_refs"), list):
            continue
        refs = {ref for ref in row["component_refs"] if isinstance(ref, str) and ref}
        try:
            routes = _routes(row, refs, manifest, purl)
        except ValueError:
            routes = {}
        for ref in refs:
            mentions[ref] += 1
            entry = (manifest, *routes[ref]) if routes.get(ref) else None
            if observations.setdefault(ref, entry) != entry:
                observations[ref] = None
    for ref, observation in sorted(observations.items()):
        item = {"component_ref": ref, "relationship": "unknown"}
        if observation and mentions[ref] == manifests[observation[0]]:
            item.update(observation[2])
        yield item
