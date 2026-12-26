"""Reconcile a trusted Gradle runtimeClasspath export with a full lockfile SBOM."""
from collections import defaultdict, deque
import re

from packageurl import PackageURL

from scripts import polyglot
from scripts.build_calls import require
from scripts.review_catalog import _SHA, _exact, _text


_ROOT = polyglot._ROOT
_CONFIGURATION = "runtimeClasspath"
_MAX_COMPONENTS = 20_000
_MAX_CONFIGURATIONS = 100_000
_MAX_EDGES = 50_000
_MAX_DEPTH = 64
_GRAPH_GAPS = {"unresolved_dependency", "unsupported_component", "ambiguous_variant"}
_GAPS = _GRAPH_GAPS | {"unsupported_artifact", "ambiguous_artifact", "unsupported_selector"}
_FIELDS = {"format", "schema", "gradle", "configuration", "components", "edges", "artifacts", "gaps"}
_SELECTOR = re.compile(r"[A-Za-z0-9._+,\[\]() -]{0,255}")


def _module(group, name):
    require(all(_text(part, 255, polyglot._ID) and ".." not in part and not part.endswith(".")
                for part in (group, name)))


def _runtime(bom):
    """Match exact versions and configurations. A test-only copy may share its PURL."""
    rows = bom["components"]
    require(type(rows) is list and len(rows) <= _MAX_COMPONENTS)
    inventory = polyglot._Inventory("gradle", include_dev=True)
    runtime, seen = {}, set()
    for row in rows:
        group, name, version = row["group"], row["name"], row["version"]
        _module(group, name)
        require(_text(version, 255, polyglot._VERSION))
        prop, = row["properties"]
        values = prop["value"]
        require(_text(values, 4096))
        configurations = values.split(",")
        require(len(configurations) <= 256 and len(seen) + len(configurations) <= _MAX_CONFIGURATIONS)
        for config in configurations:
            key = group, name, config
            require(_text(config, 255, polyglot._ID) and key not in seen)
            seen.add(key)
        ref = inventory.add(PackageURL(type="maven", namespace=group, name=name, version=version),
                            configurations=values)
        if _CONFIGURATION in configurations:
            runtime[f"{group}:{name}:{version}"] = {"ref": ref, "purl": row["purl"]}
    projection = inventory.export(b"")
    require(all(bom[key] == projection[key] for key in ("metadata", "components", "dependencies")))
    return runtime


def _packages(graph, runtime, reasons):
    selected, artifacts = graph["components"], graph["artifacts"]
    require(type(selected) is list and len(selected) <= len(runtime)
            and all(_text(key, 767) and key in runtime for key in selected))
    ids = set(selected)
    require(len(ids) == len(selected) and (ids or reasons & _GRAPH_GAPS))
    if ids != runtime.keys():
        require(reasons & _GRAPH_GAPS)
        reasons.add("missing_runtime_component")
    require(type(artifacts) is list and len(artifacts) <= len(ids))
    ordered = {}
    for item in artifacts:
        require(_exact(item, {"id", "sha256"}) and item["id"] in ids and item["id"] not in ordered
                and _text(item["sha256"], 64, _SHA))
        ordered[item["id"]] = item["sha256"]
    require("ambiguous_artifact" not in reasons or len(ordered) < len(ids))
    # Preserve the exported classpath order. A module without a unique JAR
    # still participates in resolution but cannot establish a bytecode path.
    for key in sorted(ids - ordered.keys()):
        ordered[key] = None
        reasons.add("missing_artifact")
    return {key: dict(runtime[key], jar_sha256=digest) for key, digest in ordered.items()}


def _selection(requested, target, reasons):
    if requested is None:
        require("unsupported_selector" in reasons)
        return "unspecified"
    require(_text(requested, 767))
    group, name, version = requested.split(":")
    _module(group, name)
    require(version.strip() == version and _SELECTOR.fullmatch(version))
    if target is None:
        return "unspecified"
    if requested == target:
        return "exact"
    if target.rsplit(":", 1)[0] != f"{group}:{name}":
        return "substituted"
    # A range, a dynamic selector or an absent version is not a request
    # for a different exact release.
    return "version_changed" if polyglot._VERSION.fullmatch(version) else "unspecified"


def _edges(rows, packages, reasons):
    require(type(rows) is list and len(rows) <= _MAX_EDGES)
    edges, seen, constraints = set(), set(), 0
    for row in rows:
        require(_exact(row, {"from", "to", "requested", "constraint"}) and type(row["constraint"]) is bool)
        source, target = row["from"], row["to"]
        parent = _ROOT if source == "root" else packages[source]["ref"]
        if target is None:
            require(reasons & _GRAPH_GAPS)
        else:
            require(target in packages)
        selection = _selection(row["requested"], target, reasons)
        key = source, target, row["requested"], row["constraint"]
        require(key not in seen)
        seen.add(key)
        if row["constraint"]:
            constraints += 1
        elif target is not None:
            edges.add((parent, packages[target]["ref"], selection))
    return [{"from": parent, "to": ref, "selection": selection}
            for parent, ref, selection in sorted(edges, key=lambda e: (e[0] != _ROOT, *e))], constraints


def paths(summary):
    """Keep the first shortest parent, independent of resolution traversal order."""
    children, previous = defaultdict(set), {}
    for edge in summary["edges"]:
        children[edge["from"]].add(edge["to"])
    pending = deque([(_ROOT, 0)])
    while pending:
        parent, depth = pending.popleft()
        for ref in sorted(children[parent]):
            if ref not in previous:
                require(depth < _MAX_DEPTH)
                previous[ref] = parent
                pending.append((ref, depth + 1))
    return previous


def select(graph: dict, bom: dict) -> dict:
    """Expose selected runtime edges separately. Leave inventory, policy and other scopes intact."""
    try:
        require(_exact(graph, _FIELDS) and graph["format"] == "depreach.gradle.runtime"
                and type(graph["schema"]) is int and graph["schema"] == 1
                and graph["gradle"] == "9.3.1" and graph["configuration"] == _CONFIGURATION)
        gaps = graph["gaps"]
        require(type(gaps) is list and len(gaps) <= len(_GAPS)
                and all(gap in _GAPS for gap in gaps) and gaps == sorted(set(gaps)))
        reasons = set(gaps)
        packages = _packages(graph, _runtime(bom), reasons)
        edges, constraints = _edges(graph["edges"], packages, reasons)
        result = {"status": "incomplete" if reasons else "analyzed", "configuration": _CONFIGURATION,
                  "gradle": graph["gradle"], "packages": list(packages.values()), "edges": edges,
                  "constraints": constraints, "reasons": sorted(reasons)}
        require(len(paths(result)) == len(packages))
        return result
    except (ValueError, KeyError, TypeError):
        raise ValueError("Invalid Gradle runtime selection") from None
