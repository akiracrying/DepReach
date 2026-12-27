"""Bind public Hex entries to a Rebar lock without projecting private aliases."""
from collections import Counter, deque
import hashlib
import json

from packageurl import PackageURL

from scripts import polyglot, rebar_lock
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.osv import hex_coordinate
from scripts.review_catalog import _SHA, _exact, _text


_ROOT = polyglot._ROOT
_MAX_EDGES = 50_000
_RECEIPT = {"schema", "lock_sha256", "public_packages"}
_DIGESTS = {"lock_sha256", "build_sha256", "selection_sha256"}


def _digest(bom, build):
    evidence = {k: v for k, v in build.items() if k != "selection_sha256"}
    raw = json.dumps([bom, evidence], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def _counts(data):
    require(_exact(data, {"pins", "packages", "other", "direct"})
            and all(type(n) is int and 0 <= n <= 10_000 for n in data.values())
            and data["pins"] == data["packages"] + data["other"] and data["direct"] <= data["pins"])


def _check_graph(edges, levels):
    """Topological traversal detects cycles and checks the shortest route to every alias."""
    incoming = Counter(child for children in edges.values() for child in children)
    pending = deque([_ROOT])
    depths = {_ROOT: -1}
    visited = 0
    while pending:
        parent = pending.popleft()
        for child in edges.get(parent, ()):
            depth = depths[parent] + 1
            depths[child] = min(depths.get(child, depth), depth)
            incoming[child] -= 1
            if not incoming[child]:
                require(levels[child] == depths[child])
                pending.append(child)
                visited += 1
    require(visited == len(levels))


def _project(pins, counts, edges):
    """Use the same canonical projection for a new scan and a saved inventory."""
    inv = polyglot._Inventory("rebar", include_dev=True)
    inv.reasons.add("rebar_coverage_unverified")
    require(0 < len(pins) <= counts["packages"])
    if len(pins) < counts["pins"]:
        inv.reasons.add("rebar_unapproved_pins")
    refs, levels, seen = {}, {}, {}
    for alias, name, version, level, outer in pins:
        require(_text(name, 100) and _text(version, 256) and _text(outer, 64, _SHA)
                and 0 <= level <= 63 and alias not in refs)
        pkg = PackageURL(type="hex", name=name, version=version)
        require(hex_coordinate(pkg) and pkg.name == name and pkg.version == version
                and seen.setdefault((name, version), outer) == outer)
        ref = inv.add(pkg, rebar_level=str(level), outer_sha256=outer)
        refs[alias] = ref
        levels[ref] = level
        if level == 0:
            inv.link(_ROOT, [ref])
    direct = len(inv.edges.get(_ROOT, ()))
    require(direct <= counts["direct"] and len(pins) - direct <= counts["pins"] - counts["direct"])
    if edges is None:
        if direct < len(pins):
            inv.reasons.add("rebar_parents_unknown")
    else:
        require(type(edges) is list and len(edges) + direct <= _MAX_EDGES)
        for edge in edges:
            require(_exact(edge, {"from", "to"}) and all(_text(v, 255) and v in refs for v in edge.values()))
            parent, child = refs[edge["from"]], refs[edge["to"]]
            require(parent != child and child not in inv.edges[parent])
            inv.link(parent, [child])
        _check_graph(inv.edges, levels)
    bom = inv.export(b"")
    inventory = bom.pop("depreach")
    return bom, inventory


def _approved(records, entries):
    require(type(entries) is list and 0 < len(entries) <= len(records))
    approved, inner = {}, {}
    for item in entries:
        require(_exact(item, {"app", "name", "version", "outer_sha256"})
                and _text(item["app"], 255) and item["app"] not in approved)
        approved[item["app"]] = item
    pins = []
    for row in records:
        alias = row["app"]
        if alias not in approved:
            continue
        item = approved.pop(alias)
        name, version, outer = row["package"], row["version"], row["outer_sha256"]
        require(name == item["name"] and version == item["version"] and outer == item["outer_sha256"])
        if row["inner_sha256"] is not None:
            require(inner.setdefault((name, version), row["inner_sha256"]) == row["inner_sha256"])
        pins.append((alias, name, version, row["level"], outer))
    require(not approved)
    return pins


class Selection:
    def __init__(self, path, approval, output):
        self.inputs = Inputs(path.parent, output)
        raw, digest = self.inputs.capture(path, inventory=True)
        doc, receipt = self.inputs.document(approval)
        graph = "edges" in doc
        require(_exact(doc, _RECEIPT | ({"edges"} if graph else set()))
                and type(doc["schema"]) is int and doc["schema"] == 1
                and doc["lock_sha256"] == digest and (not graph or type(doc["edges"]) is list))
        records = rebar_lock.parse(raw.decode("utf-8-sig"))
        counts = rebar_lock.counts(records)
        pins = _approved(records, doc["public_packages"])
        self.bom, self.inventory = _project(pins, counts, doc.get("edges"))
        # Keep aliases local to the current review. _project emits one
        # component per approved pin in lock order, including repeated PURLs.
        self.aliases = {pin[0]: component["bom-ref"]
                        for pin, component in zip(pins, self.bom["components"], strict=True)}
        self.inventory.update(input_sha256=digest, rebar_counts=counts)
        self.build = {"schema": 1, "lock_sha256": digest, "build_sha256": receipt,
                      "graph": graph, "selected": len(pins), "counts": counts}
        self.build["selection_sha256"] = _digest(self.bom, self.build)
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="rebar"), None


def validate_saved(project, bom):
    """Reject inconsistent saved graphs before rechecking any approved package."""
    counts = project["rebar_counts"]
    _counts(counts)
    require(project["provider"] == "rebar" and project["manifest"].rsplit("/", 1)[-1] == "rebar.lock"
            and type(project["instances"]) is int and type(bom["version"]) is int
            and _text(project["input_sha256"], 64, _SHA) and project["manifest_sha256"] is None)
    if "rebar_build" not in project:
        expected = polyglot._Inventory("rebar", include_dev=True).export(b"")
        expected.pop("depreach")
        reasons = {"rebar_registry_unknown", "no_versioned_components"}
        if counts["other"]:
            reasons.add("rebar_non_package_source")
        require(bom == expected and project["instances"] == 0 and project["completeness"] == "unknown"
                and project["packages"] == [] and project["versions_checked"] == 0
                and project["inventory_reasons"] in (
                    sorted(reasons), sorted(reasons | {"dev_scope_not_distinguishable"})))
        return
    build = project["rebar_build"]
    require(project["manifest"] == "rebar.lock" and project["update"] == "not_requested"
            and _exact(build, _DIGESTS | {"schema", "graph", "selected", "counts"})
            and type(build["schema"]) is int and build["schema"] == 1 and type(build["graph"]) is bool
            and type(build["selected"]) is int and build["selected"] == project["instances"]
            and all(_text(build[k], 64, _SHA) for k in _DIGESTS)
            and build["lock_sha256"] == project["input_sha256"] and build["counts"] == counts)
    _counts(build["counts"])
    components, dependencies = bom["components"], bom["dependencies"]
    require(type(components) is list and len(components) == build["selected"] <= counts["packages"]
            and type(dependencies) is list and len(dependencies) <= len(components) + 1)
    pins, edges = [], []
    for item in components:
        require(_exact(item, {"type", "bom-ref", "name", "version", "purl", "properties"})
                and type(item["properties"]) is list and len(item["properties"]) == 2)
        level, outer = item["properties"]
        require(_exact(level, {"name", "value"}) and _exact(outer, {"name", "value"})
                and _text(level["value"], 2) and _text(item["bom-ref"], 64))
        pins.append((item["bom-ref"], item["name"], item["version"], int(level["value"]), outer["value"]))
    for edge in dependencies:
        require(_exact(edge, {"ref", "dependsOn"}))
        children = edge["dependsOn"]
        require(type(children) is list and len(edges) + len(children) <= _MAX_EDGES)
        if edge["ref"] != _ROOT:
            edges.extend({"from": edge["ref"], "to": ref} for ref in children)
    expected, inventory = _project(pins, counts, edges if build["graph"] else None)
    require(bom == expected and project["packages"] == sorted({c["purl"] for c in components})
            and project["inventory_reasons"] == inventory["reasons"]
            and project["completeness"] == "partial" and _digest(bom, build) == build["selection_sha256"])
