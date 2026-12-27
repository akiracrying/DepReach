"""Bind a production Mix selection to public Hex pins without evaluating mix.exs."""
from collections import Counter, deque
import hashlib
import json

from packageurl import PackageURL

from scripts import hex_lock, polyglot
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.osv import hex_coordinate
from scripts.review_catalog import _SHA, _exact, _text


_ROOT = polyglot._ROOT
_RECEIPT = {"schema", "environment", "lock_sha256", "manifest_sha256", "public_packages", "roots", "edges"}
_DIGESTS = {"lock_sha256", "manifest_sha256", "build_sha256", "selection_sha256"}
_COUNTS = {"pins", "selected", "roots", "edges"}


def _digest(bom, build):
    evidence = {k: v for k, v in build.items() if k != "selection_sha256"}
    raw = json.dumps([bom, evidence], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def _approved(text, entries):
    require(type(entries) is list and 0 < len(entries) <= hex_lock._MAX_PACKAGES)
    approved = {}
    for item in entries:
        require(_exact(item, {"app", "name", "version", "outer_sha256"})
                and _text(item["app"], 255) and item["app"] not in approved)
        approved[item["app"]] = item

    # Keep parser diagnostics separate from the selected graph. Only the
    # latter can be reconstructed from a report without the private lock.
    parser = polyglot._Inventory("hex", include_dev=True)
    selected, inner, outer = {}, {}, {}
    dependencies = []
    count, remaining = 0, hex_lock._MAX_EDGES
    for app, pin in hex_lock._Reader(text).pins():
        count += 1
        if pin[0] == "hex" and len(pin) >= 6:
            require(type(pin[5]) is list)
            remaining -= len(pin[5])
            require(remaining >= 0)
        package = hex_lock._coordinate(parser, pin)
        if package is None:
            continue
        key = package.name, package.version
        require(inner.setdefault(key, pin[3].lower()) == pin[3].lower())
        if len(pin) == 8:
            require(outer.setdefault(key, pin[7].lower()) == pin[7].lower())
        required = list(hex_lock._required(parser, pin[5]))
        if app in approved:
            item = approved[app]
            require(len(pin) == 8 and item["name"] == package.name and item["version"] == package.version
                    and item["outer_sha256"] == outer[key])
            selected[app] = (package, outer[key])
            dependencies.extend((app, child, name) for child, name in required)
    require(selected.keys() == approved.keys())
    # A same-named package under another alias cannot fill a missing edge.
    expected = {(parent, child) for parent, child, name in dependencies
                if child in selected and selected[child][0].name == name}
    return selected, count, expected


def _rooted(edges, size):
    """Only explicit roots can start traversal. Cycles and disconnected pins remain unvisited."""
    incoming = Counter(child for children in edges.values() for child in children)
    pending = deque([_ROOT])
    visited = 0
    while pending:
        for child in edges.get(pending.popleft(), ()):
            incoming[child] -= 1
            if not incoming[child]:
                visited += 1
                pending.append(child)
    require(visited == size)


def _project(selected, count, roots, edges):
    """Project both current and saved builds in lock order, preserving repeated coordinates."""
    require(0 < len(selected) <= count <= hex_lock._MAX_PACKAGES and 0 < len(roots) <= len(selected)
            and len(roots) + len(edges) <= hex_lock._MAX_EDGES)
    inv = polyglot._Inventory("hex", include_dev=True)
    inv.reasons.update(("mix_coverage_unverified", "hex_requirements_unverified"))
    if len(selected) < count:
        inv.reasons.add("mix_unapproved_pins")
    aliases, seen = {}, {}
    for alias, (package, outer) in selected.items():
        require(hex_coordinate(package) and _text(outer, 64, _SHA)
                and seen.setdefault((package.name, package.version), outer) == outer)
        aliases[alias] = inv.add(package, outer_sha256=outer)
    for root in roots:
        require(_text(root, 255) and root in aliases and aliases[root] not in inv.edges[_ROOT])
        inv.link(_ROOT, [aliases[root]])
    for parent, child in edges:
        require(parent != child and parent in aliases and child in aliases
                and aliases[child] not in inv.edges[aliases[parent]])
        inv.link(aliases[parent], [aliases[child]])
    _rooted(inv.edges, len(selected))
    bom = inv.export(b"")
    inventory = bom.pop("depreach")
    return bom, inventory, aliases


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == "mix.lock")
        self.inputs = Inputs(path.parent, output)
        raw, lock = self.inputs.capture(path, inventory=True)
        _, manifest = self.inputs.capture(path.with_name("mix.exs"), inventory=True)
        doc, receipt = self.inputs.document(approval)
        require(_exact(doc, _RECEIPT) and type(doc["schema"]) is int and doc["schema"] == 1
                and doc["environment"] == "prod" and doc["lock_sha256"] == lock
                and doc["manifest_sha256"] == manifest and type(doc["roots"]) is list
                and type(doc["edges"]) is list and len(doc["edges"]) + len(doc["roots"]) <= hex_lock._MAX_EDGES)
        selected, count, expected = _approved(raw.decode("utf-8-sig"), doc["public_packages"])
        edges = []
        for edge in doc["edges"]:
            require(_exact(edge, {"from", "to"}) and all(_text(v, 255) for v in edge.values()))
            edges.append((edge["from"], edge["to"]))
        require(set(edges) == expected)
        self.bom, self.inventory, self.aliases = _project(selected, count, doc["roots"], edges)
        self.inventory.update(input_sha256=lock, manifest_sha256=manifest)
        self.build = {"schema": 1, "environment": "prod", "lock_sha256": lock, "manifest_sha256": manifest,
                      "build_sha256": receipt, "pins": count, "selected": len(selected),
                      "roots": len(doc["roots"]), "edges": len(edges)}
        self.build["selection_sha256"] = _digest(self.bom, self.build)
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="hex"), None


def validate_saved(project, bom):
    """Check canonical public identities, graph and receipt binding before advisory lookup."""
    build = project["mix_build"]
    require(project["provider"] == "hex" and project["manifest"] == "mix.lock"
            and project["update"] == "not_requested" and type(project["instances"]) is int
            and type(bom["version"]) is int and _exact(build, _DIGESTS | _COUNTS | {"schema", "environment"})
            and type(build["schema"]) is int and build["schema"] == 1 and build["environment"] == "prod"
            and all(_text(build[k], 64, _SHA) for k in _DIGESTS)
            and build["lock_sha256"] == project["input_sha256"]
            and build["manifest_sha256"] == project["manifest_sha256"]
            and all(type(build[k]) is int for k in _COUNTS) and build["selected"] == project["instances"])
    components, dependencies = bom["components"], bom["dependencies"]
    require(type(components) is list and len(components) == build["selected"] <= hex_lock._MAX_PACKAGES
            and type(dependencies) is list and len(dependencies) <= len(components) + 1)
    selected = {}
    for item in components:
        require(_exact(item, {"type", "bom-ref", "name", "version", "purl", "properties"})
                and _text(item["name"], 100) and _text(item["version"], 256)
                and _text(item["bom-ref"], 64) and item["bom-ref"] not in selected
                and type(item["properties"]) is list and len(item["properties"]) == 1)
        prop, = item["properties"]
        require(_exact(prop, {"name", "value"}))
        package = PackageURL(type="hex", name=item["name"], version=item["version"])
        selected[item["bom-ref"]] = (package, prop["value"])
    roots, edges = [], []
    for row in dependencies:
        require(_exact(row, {"ref", "dependsOn"}) and _text(row["ref"], 64))
        children = row["dependsOn"]
        require(type(children) is list and len(edges) + len(roots) + len(children) <= hex_lock._MAX_EDGES
                and all(_text(child, 64) for child in children))
        if row["ref"] == _ROOT:
            roots.extend(children)
        else:
            edges.extend((row["ref"], child) for child in children)
    require(build["roots"] == len(roots) and build["edges"] == len(edges))
    expected, inventory, _ = _project(selected, build["pins"], roots, edges)
    require(bom == expected and project["packages"] == sorted({c["purl"] for c in components})
            and project["inventory_reasons"] == inventory["reasons"] and project["completeness"] == "partial"
            and _digest(bom, build) == build["selection_sha256"])
