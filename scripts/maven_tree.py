"""Project one non-verbose Maven dependency:tree JSON export, without running Maven."""
import hashlib
import re
from collections import Counter

from packageurl import PackageURL

from scripts.polyglot import _ID, _ROOT, _VERSION


_MAX_NODES = 20_000
_MAX_DEPTH = 64
_COORDINATE = ("groupId", "artifactId", "type", "classifier", "version")
_STRINGS = (*_COORDINATE, "scope")
_FIELDS = {*_STRINGS, "optional"}
_SCOPES = {"compile", "provided", "runtime", "test"}
_PREFIX = "depreach:maven-tree:"


def _valid_ids(group, name, kind, classifier):
    values = (group, name, kind, classifier) if classifier else (group, name, kind)
    return all(_ID.fullmatch(value) and ".." not in value and not value.endswith(".") for value in values)


def _validate(data):
    """Budget and validate every child, including branches excluded by scope."""
    count = 0

    def visit(row, depth):
        nonlocal count
        if not isinstance(row, dict):
            raise ValueError("Invalid Maven tree node")
        # JsonDependencyNodeVisitor can serialize a previously visited node as {}.
        if not row and depth:
            return
        if (row.keys() - {"children"} != _FIELDS
                or any(not isinstance(row[k], str) or len(row[k]) > 255 or not row[k].isprintable()
                       for k in _STRINGS)
                or (type(row["optional"]) is not bool and row["optional"] not in ("true", "false"))):
            raise ValueError("Invalid Maven tree fields")
        children = row.get("children", [])
        if not isinstance(children, list):
            raise ValueError("Invalid Maven tree children")
        count += len(children)
        if count > _MAX_NODES or (children and depth >= _MAX_DEPTH):
            raise ValueError("Maven tree limit exceeded")
        for child in children:
            visit(child, depth + 1)

    visit(data, 0)
    if (data["scope"] or data["optional"] not in (False, "false") or not data["version"]
            or not _valid_ids(*(data[k] for k in _COORDINATE[:-1]))):
        raise ValueError("Invalid Maven tree project")


def _package(coordinate, scope, reasons):
    group, name, kind, classifier, version = coordinate
    if scope not in _SCOPES:
        reasons.add("maven_scope_unmodeled")
        return None
    if not _valid_ids(group, name, kind, classifier):
        reasons.add("maven_coordinate_unresolved")
        return None
    if not _VERSION.fullmatch(version) or re.search(r"(?:^|[.+_-])snapshot(?:[.+_-]|$)", version, re.I):
        reasons.add("maven_version_unresolved")
        return None
    qualifiers = {}
    if kind != "jar":
        qualifiers["type"] = kind
    if classifier:
        qualifiers["classifier"] = classifier
    if qualifiers:
        # OSV identifies the group and artifact, not the contents of a variant.
        reasons.add("maven_variant_advisory_unverified")
    return PackageURL(type="maven", namespace=group, name=name, version=version, qualifiers=qualifiers)


def _digest(context, identity, occurrence):
    """Bind the install context, independently of unrelated sibling positions."""
    label = "\0".join((*identity, str(occurrence))).encode()
    return hashlib.sha256(context + label).digest()


def project(inv, data, root):
    """Keep distinct occurrences, even for one PURL reached through several parents."""
    _validate(data)
    reasons = inv.reasons
    # The export does not attest whether scopes, includes or excludes filtered the tree.
    reasons.add("maven_tree_coverage_not_verified")
    metrics = dict(nodes=0, direct=0, transitive=0, disconnected=0, omitted_test=0)
    versions = {}
    active = {tuple(data[k] for k in _COORDINATE)}

    def descend(row, parent, context, *, connected, omitted=False):
        occurrences = Counter()
        for child in row.get("children", []):
            if omitted or (not inv.include_dev and child.get("scope") == "test"):
                metrics["omitted_test"] += 1
                descend(child, None, context, connected=False, omitted=True)
                continue
            if not child:
                reasons.add("maven_tree_incomplete")
                continue
            coordinate = tuple(child[k] for k in _COORDINATE)
            scope = child["scope"]
            optional = "true" if child["optional"] in (True, "true") else "false"
            package = _package(coordinate, scope, reasons)
            if coordinate in active:
                reasons.add("maven_tree_cycle")
                package = None
            identity = (package.to_string(), scope, optional) if package else ("unknown",)
            occurrences[identity] += 1
            if package and occurrences[identity] > 1:
                reasons.add("maven_tree_duplicate")
            digest = _digest(context, identity, occurrences[identity])
            ref = None
            if package:
                if versions.setdefault(coordinate[:-1], package.version) != package.version:
                    reasons.add("maven_tree_version_conflict")
                ref = inv.add(package, ref=_PREFIX + digest.hex(), scope=scope, optional=optional)
                if parent is not None:
                    inv.link(parent, [ref])
                metrics["nodes"] += 1
                if not connected:
                    metrics["disconnected"] += 1
                    reasons.add("maven_tree_incomplete")
                elif parent == root:
                    metrics["direct"] += 1
                else:
                    metrics["transitive"] += 1
                active.add(coordinate)
            # A missing parent breaks the path. Do not splice grandchildren
            # into its parent's tree or discard independently usable identities.
            descend(child, ref, digest, connected=connected and ref is not None)
            if package:
                active.remove(coordinate)

    descend(data, root, b"", connected=True)
    return metrics


def _require(condition):
    if not condition:
        raise ValueError("Invalid Maven tree context")


def _fields(row):
    fields = {}
    properties = row.get("properties", [])
    _require(isinstance(properties, list))
    for prop in properties:
        _require(isinstance(prop, dict) and isinstance(prop.get("name"), str))
        key = prop["name"]
        if key in ("depreach:scope", "depreach:optional"):
            _require(key not in fields and isinstance(prop.get("value"), str))
            fields[key] = prop["value"]
    if fields:
        _require(fields.get("depreach:scope") in _SCOPES and fields.get("depreach:optional") in ("true", "false"))
    return fields


def retain_context(original, clean) -> int:
    """Restore path-bound properties and count nodes outside the verified tree."""
    rows = clean["components"]
    _require(len(rows) == len(original["components"]) <= _MAX_NODES)
    _require(clean["metadata"].get("component", {}).get("bom-ref") == _ROOT)
    refs = set()
    for row in rows:
        ref = row.get("bom-ref")
        _require(isinstance(ref, str) and re.fullmatch(_PREFIX + "[a-f0-9]{64}", ref) and ref not in refs)
        refs.add(ref)
    parents = {}
    for edge in clean["dependencies"]:
        parent = edge["ref"]
        _require(parent == _ROOT or parent in refs)
        for child in edge["dependsOn"]:
            _require(child in refs and child not in parents)
            parents[child] = parent

    # The generator emits parents before descendants. The SBOM edge lists
    # are sorted by hash, so only component order preserves sibling ordinals.
    depths, contexts = {_ROOT: 0}, {_ROOT: b""}
    occurrences = Counter()
    retained = {}
    for source, row in zip(original["components"], rows):
        ref, purl = row["bom-ref"], row.get("purl")
        _require(source.get("bom-ref") == ref and source.get("purl") == purl
                 and isinstance(purl, str) and purl.startswith("pkg:maven/"))
        fields = _fields(source)
        parent = parents.get(ref)
        _require(parent is None or parent in depths)
        depths[ref] = depths[parent] + 1 if parent else 2
        _require(depths[ref] <= _MAX_DEPTH)
        if parent not in contexts:
            # A skipped ancestor's digest cannot be reconstructed, even if a
            # descendant still carries properties from the initial export.
            continue
        _require(fields)
        identity = (purl, fields["depreach:scope"], fields["depreach:optional"])
        occurrences[parent, identity] += 1
        digest = _digest(contexts[parent], identity, occurrences[parent, identity])
        _require(ref == _PREFIX + digest.hex())
        contexts[ref] = digest
        retained[ref] = fields

    for row in rows:
        fields = retained.get(row["bom-ref"])
        if fields:
            row["properties"] = [{"name": key, "value": value} for key, value in fields.items()]
    return len(rows) - len(retained)
