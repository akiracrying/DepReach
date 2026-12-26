"""Bind approved public ports to a specific vcpkg installation snapshot."""
import hashlib
import json

from packageurl import PackageURL

from scripts import polyglot, vcpkg_status
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.go_graph import _cyclic
from scripts.review_catalog import _SHA, _exact, _text


_ROOT = polyglot._ROOT
_MAX_EDGES = 50_000
_FIELDS = ("triplet", "port_version", "features", "abi", "direct", "missing_edges")
_HASHES = {"manifest_sha256", "status_sha256", "build_sha256", "selection_sha256"}
_COUNTS = {"installed", "selected", "direct", "missing_edges"}


def _digest(bom, build):
    evidence = {k: v for k, v in build.items() if k != "selection_sha256"}
    raw = json.dumps([bom, evidence], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def _key(node):
    return node["name"], node["triplet"]


def _package(node):
    name, triplet = _key(node)
    require(vcpkg_status.valid_name(name) and vcpkg_status.valid_triplet(triplet)
            and vcpkg_status.valid_version(node["version"])
            and type(node["port_version"]) is int and 0 <= node["port_version"] < 2**31)
    qualifiers = {"triplet": triplet, "port_version": str(node["port_version"])}
    return PackageURL(type="vcpkg", name=name, version=node["version"], qualifiers=qualifiers)


def _properties(component):
    props = component["properties"]
    require(type(props) is list and len(props) == len(_FIELDS))
    values = {}
    for prop, field in zip(props, _FIELDS):
        require(_exact(prop, {"name", "value"}) and prop["name"] == "depreach:" + field
                and type(prop["value"]) is str)
        values[field] = prop["value"]
    for field in ("port_version", "missing_edges"):
        raw = values[field]
        require(0 < len(raw) <= 10 and raw.isascii() and raw.isdigit() and str(int(raw)) == raw)
        values[field] = int(raw)
    require(values["direct"] in ("true", "false") and values["missing_edges"] <= _MAX_EDGES)
    values["direct"] = values["direct"] == "true"
    require(len(values["features"]) <= 128 * 101)
    features = values["features"].split(",") if values["features"] else []
    require(len(features) <= 128 and features == sorted(set(features))
            and all(vcpkg_status.valid_feature(f) for f in features))
    values["features"] = features
    require(not values["abi"] or _text(values["abi"], 64, _SHA))
    values["abi"] = values["abi"] or None
    return values


def details(component):
    """Keep installed features and ABI separate from the upstream version."""
    props = _properties(component)
    return {k: props[k] for k in ("triplet", "port_version", "features", "abi")}


def package(component):
    """Never collapse a saved triplet, port revision or registry qualification."""
    pkg = _package(dict(details(component), name=component["name"], version=component["version"]))
    require(pkg.to_string() == component["purl"])
    return pkg


def _approved(manifest, records, entries):
    declarations = manifest.get("dependencies")
    require(type(declarations) is list and len(declarations) <= 10_000)
    declared = set()
    for item in declarations:
        name = item.get("name") if type(item) is dict else item
        require(vcpkg_status.valid_name(name))
        declared.add(name)
    require(type(entries) is list and 0 < len(entries) <= len(records))
    installed = {_key(row): row for row in records}
    approved = {}
    for entry in entries:
        require(_exact(entry, {"name", "version", "triplet", "port_version", "features", "abi", "direct"})
                and type(entry["direct"]) is bool and type(entry["port_version"]) is int
                and vcpkg_status.valid_name(entry["name"]) and vcpkg_status.valid_triplet(entry["triplet"]))
        key = _key(entry)
        require(key in installed and key not in approved and (not entry["direct"] or entry["name"] in declared))
        row = installed[key]
        require(all(entry[k] == row[k] for k in entry if k != "direct"))
        approved[key] = entry
    nodes = []
    for key in sorted(approved):
        deps = installed[key]["dependencies"]
        public = [child for child in deps if child in approved]
        nodes.append(dict(approved[key], dependencies=public, missing_edges=len(deps) - len(public)))
    return nodes


def _project(nodes, installed):
    """Project both current and saved installations using the same canonical ordering."""
    inv = polyglot._Inventory("vcpkg", include_dev=True)
    inv.reasons.add("vcpkg_coverage_unverified")
    require(0 < len(nodes) <= installed <= 10_000
            and installed + sum(len(node["features"]) for node in nodes) <= 50_000)
    if installed > len(nodes):
        inv.reasons.add("vcpkg_unapproved_ports")
    refs = {}
    for node in nodes:
        pkg = _package(node)
        key = _key(node)
        require(key not in refs)
        refs[key] = inv.add(pkg, triplet=node["triplet"], port_version=str(node["port_version"]),
                            features=",".join(node["features"]), abi=node["abi"] or "",
                            direct="true" if node["direct"] else "false", missing_edges=str(node["missing_edges"]))
        if node["direct"]:
            inv.link(_ROOT, [refs[key]])
    require(list(refs) == sorted(refs))
    missing = sum(node["missing_edges"] for node in nodes)
    require(missing + sum(len(node["dependencies"]) for node in nodes) <= _MAX_EDGES)
    if missing:
        inv.reasons.add("vcpkg_missing_dependencies")
    for node in nodes:
        parent = refs[_key(node)]
        for child in node["dependencies"]:
            require(child in refs and refs[child] != parent)
            inv.link(parent, [refs[child]])
    # Check disconnected components too, including ports without known parents.
    require(not _cyclic({ref: inv.edges.get(ref, ()) for ref in refs.values()}))
    bom = inv.export(b"")
    inventory = bom.pop("depreach")
    paths = DependencyPaths(bom, provider="vcpkg")
    if len(paths.previous) != len(nodes) + 1:
        inventory["reasons"] = sorted([*inventory["reasons"], "vcpkg_paths_unknown"])
    counts = {"installed": installed, "selected": len(nodes), "direct": len(inv.edges.get(_ROOT, ())),
              "missing_edges": missing}
    return bom, inventory, paths, counts


class Selection:
    def __init__(self, path, status, approval, output):
        self.inputs = Inputs(path.parent, output)
        manifest, digest = self.inputs.document(path, inventory=True)
        raw, status_digest = self.inputs.capture(status)
        doc, receipt = self.inputs.document(approval)
        require(_exact(doc, {"schema", "manifest_sha256", "status_sha256", "public_ports"})
                and type(doc["schema"]) is int and doc["schema"] == 1
                and doc["manifest_sha256"] == digest and doc["status_sha256"] == status_digest)
        records = vcpkg_status.parse(raw.decode("utf-8-sig"))
        nodes = _approved(manifest, records, doc["public_ports"])
        self.bom, self.inventory, self.paths, counts = _project(nodes, len(records))
        self.inventory.update(input_sha256=digest, evidence="installed_status")
        self.build = dict(counts, schema=1, manifest_sha256=digest, status_sha256=status_digest, build_sha256=receipt)
        self.build["selection_sha256"] = _digest(self.bom, self.build)
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, self.paths, None


def validate_saved(project, bom):
    """Check the original graph and its selection binding before any public recheck."""
    build = project["vcpkg_build"]
    require(project["provider"] == "vcpkg" and project["manifest"] == "vcpkg.json"
            and project["manifest_sha256"] is None and project["update"] == "not_requested"
            and project["completeness"] == "partial" and type(project["instances"]) is int
            and _exact(build, _HASHES | _COUNTS | {"schema"})
            and type(build["schema"]) is int and build["schema"] == 1
            and all(_text(build[k], 64, _SHA) for k in _HASHES)
            and all(type(build[k]) is int for k in _COUNTS)
            and build["manifest_sha256"] == project["input_sha256"])
    components, edges = bom["components"], bom["dependencies"]
    require(type(bom["version"]) is int and type(components) is list
            and 0 < len(components) == project["instances"] <= 10_000
            and type(edges) is list and len(edges) <= len(components) + 1)
    nodes = {}
    for i, item in enumerate(components, 1):
        ref = f"depreach:vcpkg:{i}"
        require(item["bom-ref"] == ref)
        node = dict(_properties(item), name=item["name"], version=item["version"], dependencies=[])
        require(_package(node).to_string() == item["purl"])
        nodes[ref] = node
    size = 0
    for edge in edges:
        ref, children = edge["ref"], edge["dependsOn"]
        require(type(children) is list and 0 < len(children) <= len(nodes) and _text(ref, 64))
        size += len(children)
        require(size <= _MAX_EDGES + len(nodes) and all(_text(c, 64) and c in nodes for c in children))
        if ref != _ROOT:
            require(ref in nodes)
            nodes[ref]["dependencies"].extend(_key(nodes[c]) for c in children)
    # Rebuild root edges only from the saved direct flags. All remaining edges
    # must exactly reproduce the canonical graph, including order and counts.
    expected, inventory, _, counts = _project(list(nodes.values()), build["installed"])
    require(bom == expected and all(build[k] == v for k, v in counts.items())
            and project["packages"] == sorted(c["purl"] for c in components)
            and project["inventory_reasons"] == inventory["reasons"]
            and _digest(bom, build) == build["selection_sha256"])
