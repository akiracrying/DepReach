"""Project only independently approved public releases and their declared CycloneDX links."""
import hashlib
import json

from scripts import polyglot, purl_catalog, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.go_graph import _cyclic
from scripts.review_catalog import _SHA, _exact, _text


_COUNTS = {"components", "approved", "roots", "edges", "missing", "undeclared"}
_PROPERTIES = ("ref_sha256", "registry", "root")
_FILE = "purl-inventory.json"
_FIELDS = {"bomFormat", "specVersion", "version", "metadata", "components", "dependencies"}


def _read(text, raw):
    require(len(raw) <= polyglot._LIMIT and text == raw.decode("utf-8-sig")
            and text.count("[") + text.count("{") <= 300_000 and text.count(",") <= 1_000_000)
    try:
        data = json.loads(text, object_pairs_hook=polyglot._unique, parse_float=polyglot._invalid_constant,
                          parse_constant=polyglot._invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid PURL inventory document") from None
    require(type(data) is dict and data.keys() <= _FIELDS
            and data.get("bomFormat") == "CycloneDX" and data.get("specVersion") in ("1.5", "1.6")
            and type(data.get("version", 1)) is int and data.get("version", 1) > 0
            and _exact(data.get("metadata"), {"component"})
            and type(data.get("components")) is list and len(data["components"]) <= 10_000)
    app = data["metadata"]["component"]
    require(_exact(app, {"type", "name", "bom-ref"}) and app["type"] == "application"
            and _text(app["name"], 512) and _text(app["bom-ref"], 512))
    root = app["bom-ref"]
    components = {}
    for row in data["components"]:
        require(type(row) is dict and row.keys() <= {"type", "bom-ref", "name", "version", "purl", "group"}
                and {"type", "bom-ref", "name"} <= row.keys()
                and all(_text(value, 2048 if key == "purl" else 512) for key, value in row.items())
                and row["bom-ref"] != root and row["bom-ref"] not in components)
        components[row["bom-ref"]] = row
    rows = data.get("dependencies", [])
    require(type(rows) is list and len(rows) <= len(components) + 1)
    graph, budget = {}, 50_000
    for row in rows:
        require(_exact(row, {"ref", "dependsOn"}))
        parent, children = row["ref"], row["dependsOn"]
        require(_text(parent, 512) and (parent == root or parent in components) and parent not in graph
                and type(children) is list and len(children) <= budget
                and all(_text(child, 512) and child not in (root, parent) for child in children)
                and len(set(children)) == len(children))
        budget -= len(children)
        graph[parent] = children
    # Check cycles before excluding unapproved components. Dangling targets have no outgoing links.
    require(not _cyclic({ref: [child for child in graph.get(ref, ()) if child in components]
                         for ref in components}))
    return root, components, graph


def package(item):
    require(type(item) is dict and item.get("type") == "library")
    pkg = purl_catalog.coordinate(item.get("purl"))
    require(item.get("name") == pkg.name and item.get("version") == pkg.version
            and ("group" in item) == bool(pkg.namespace) and item.get("group") == pkg.namespace)
    return pkg


def _approved(approval, components, raw):
    if approval is None:
        return {}, None
    receipt, digest = approval
    require(_exact(receipt, {"schema", "inventory_sha256", "packages"})
            and type(receipt["schema"]) is int and receipt["schema"] == 1
            and _text(digest, 64, _SHA) and receipt["inventory_sha256"] == hashlib.sha256(raw).hexdigest()
            and type(receipt["packages"]) is list and 0 < len(receipt["packages"]) <= len(components))
    selected = {}
    for row in receipt["packages"]:
        require(_exact(row, {"ref", "purl", "registry"}) and _text(row["ref"], 512)
                and row["ref"] in components and row["ref"] not in selected)
        ref = row["ref"]
        pkg = package(components[ref])
        require(row["purl"] == components[ref]["purl"] and row["registry"] == purl_catalog.REGISTRIES[pkg.type])
        selected[ref] = pkg
    return selected, {"schema": 1, "inventory_sha256": receipt["inventory_sha256"], "build_sha256": digest}


def _reasons(counts):
    reasons = {"purl_installation_unverified"}
    if not counts["approved"]:
        reasons.add("purl_registry_unapproved")
    elif not counts["roots"]:
        reasons.add("purl_roots_unknown")
    if counts["components"] > counts["approved"]:
        reasons.add("purl_unapproved_component")
    if counts["missing"]:
        reasons.add("purl_dependency_unresolved")
    if counts["undeclared"]:
        reasons.add("purl_dependencies_undeclared")
    return reasons


def project(inv, text, raw, *, approval=None):
    require(inv.provider == "purl" and (approval is None or inv.include_dev))
    root, components, graph = _read(text, raw)
    selected, build = _approved(approval, components, raw)
    counts = dict(components=len(components), approved=len(selected), roots=0, edges=0, missing=0, undeclared=0)
    if selected:
        roots = set(graph.get(root, ()))
        ids = {ref: hashlib.sha256(ref.encode()).hexdigest() for ref in selected}
        refs = {root: polyglot._ROOT}
        for ref in sorted(selected, key=lambda key: (components[key]["purl"], ids[key])):
            pkg = selected[ref]
            refs[ref] = inv.add(pkg, ref_sha256=ids[ref], registry=purl_catalog.REGISTRIES[pkg.type],
                                root=str(ref in roots).lower())
        # A missing row is different from an explicitly empty dependency list.
        for ref, parent in refs.items():
            if ref not in graph:
                counts["undeclared"] += 1
            for child in graph.get(ref, ()):
                if child not in selected:
                    counts["missing"] += 1
                    continue
                inv.link(parent, [refs[child]])
                counts["roots" if ref == root else "edges"] += 1
    inv.reasons.update(_reasons(counts))
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["evidence"] = "sbom"
    inventory["purl_counts"] = counts
    inventory["purl_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == _FILE)
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("purl", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="purl"), None


def details(item):
    properties = item.get("properties")
    require(type(properties) is list and len(properties) == len(_PROPERTIES)
            and all(_exact(p, {"name", "value"}) and p["name"] == "depreach:" + key
                    for p, key in zip(properties, _PROPERTIES)))
    identity, registry, root = (p["value"] for p in properties)
    require(_text(identity, 64, _SHA) and registry in purl_catalog.REGISTRIES.values()
            and root in ("true", "false"))
    return {"ref_sha256": identity, "registry": registry, "root": root == "true"}


def validate_saved(saved, bom, include_dev):
    """Reconstruct the projected graph and its coverage before allowing offline reuse."""
    counts = saved["purl_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and n >= 0 for n in counts.values())
            and counts["approved"] <= counts["components"] <= 10_000
            and counts["roots"] + counts["edges"] + counts["missing"] <= 50_000
            and saved["provider"] == "purl" and saved["update"] == "not_requested"
            and _text(saved["manifest"], 4096) and saved["manifest"].rsplit("/", 1)[-1] == _FILE
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and saved["instances"] == counts["approved"]
            and type(bom["components"]) is list and len(bom["components"]) == counts["approved"]
            and type(bom["version"]) is int and type(bom["dependencies"]) is list
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    declared = counts["approved"] + 1 - counts["undeclared"]
    require(declared >= len(bom["dependencies"]) and (declared or not counts["missing"]))
    build = saved.get("purl_build")
    if "purl_build" in saved:
        require(include_dev and counts["approved"] and saved["manifest"] == _FILE
                and _exact(build, {"schema", "inventory_sha256", "build_sha256"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["inventory_sha256"] == saved["input_sha256"] and _text(build["build_sha256"], 64, _SHA))
    else:
        require(not counts["approved"] and not counts["missing"] and not counts["undeclared"])
    inv = polyglot._Inventory("purl", include_dev=include_dev)
    order, identities, refs, roots = [], set(), set(), []
    for item in bom["components"]:
        pkg, props = package(item), details(item)
        identity = props["ref_sha256"]
        require(identity not in identities and props["registry"] == purl_catalog.REGISTRIES[pkg.type])
        identities.add(identity)
        order.append((item["purl"], identity))
        ref = inv.add(pkg, ref_sha256=identity, registry=props["registry"], root=str(props["root"]).lower())
        refs.add(ref)
        if props["root"]:
            roots.append(ref)
    require(order == sorted(order) and len(roots) == counts["roots"])
    snapshot_graph.validate_links(inv, bom, refs, counts["edges"], sorted(roots))
    expected = sorted(inv.reasons | _reasons(counts))
    require(saved["inventory_reasons"] == expected and saved["purl_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, expected, build))
