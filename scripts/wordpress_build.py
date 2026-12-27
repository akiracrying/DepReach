"""Bind the WordPress extension graph to a site export and an independent approval."""
import hashlib
import json
import re

from scripts import polyglot, snapshot_graph, wordpress_inventory as inventory, wordpress_version
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.polyglot import _ROOT
from scripts.review_catalog import _SHA, _exact, _text


_RECEIPT = {"schema", "inventory_sha256"}
_PROPERTIES = ("kind", "status", "root", "missing")


def _receipt(data, fields, digest):
    require(_exact(data, _RECEIPT | fields) and type(data["schema"]) is int and data["schema"] == 1
            and _text(digest, 64, _SHA) and data["inventory_sha256"] == digest)


def _selection_sha256(records, selected, build):
    # Bind the public projection independently from the serialized BOM and its graph checksum.
    data = json.dumps([build["inventory_sha256"], build["build_sha256"], records, sorted(selected.items())],
                      separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def project(inv, text, raw, *, approval=None):
    require(len(raw) <= 16 << 20 and text == raw.decode("utf-8-sig"))
    build = packages = None
    if approval is not None:
        receipt, digest = approval
        _receipt(receipt, {"packages"}, hashlib.sha256(raw).hexdigest())
        packages = receipt["packages"]
        require(inv.include_dev and _text(digest, 64, _SHA) and type(packages) is list)
    records, selected = inventory.read(text, packages)
    if approval is not None:
        build = {"schema": 1, "inventory_sha256": receipt["inventory_sha256"], "build_sha256": digest}
        build["selection_sha256"] = _selection_sha256(records, selected, build)
    counts = inventory.project(inv, records, selected)
    bom = inv.export(raw)
    metadata = bom.pop("depreach")
    metadata["evidence"] = "resolution_export"
    metadata["wordpress_counts"] = counts
    metadata["wordpress_graph_sha256"] = snapshot_graph.digest(
        bom, metadata["input_sha256"], counts, metadata["reasons"], build)
    return bom, metadata, build


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == "wordpress-inventory.json")
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("wordpress", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="wordpress"), None


def _properties(item):
    properties = item.get("properties")
    require(type(properties) is list and len(properties) == len(_PROPERTIES)
            and all(_exact(prop, {"name", "value"}) and prop["name"] == "depreach:" + name
                    for prop, name in zip(properties, _PROPERTIES)))
    kind, status, root, missing = (prop["value"] for prop in properties)
    require(inventory.valid_status(kind, status) and root in ("true", "false")
            and type(missing) is str and re.fullmatch(r"0|[1-9][0-9]{0,3}", missing))
    return {"kind": kind, "status": status, "root": root == "true"}, int(missing)


def details(item):
    return _properties(item)[0]


def package(item):
    require(type(item) is dict)
    pkg = wordpress_version.package(details(item)["kind"], item.get("name"), item.get("version"))
    require(item.get("purl") == pkg.to_string())
    return pkg


def _restore(bom):
    selected, refs = {}, {}
    for index, item in enumerate(bom["components"], 1):
        pkg = package(item)
        props, missing = _properties(item)
        key = props["kind"], pkg.name
        ref = f"depreach:wordpress:{index}"
        require(item.get("bom-ref") == ref and key not in selected)
        refs[ref] = key
        selected[key] = inventory.Extension(pkg.version, props["status"], (), props["root"], missing)
    links = bom["dependencies"]
    require(type(links) is list and len(links) <= len(refs) + 1)
    remaining = inventory.MAX_REQUIREMENTS
    for edge in links:
        require(_exact(edge, {"ref", "dependsOn"}) and _text(edge["ref"], 64) and type(edge["dependsOn"]) is list)
        parent, children = edge["ref"], edge["dependsOn"]
        if parent == _ROOT:
            require(len(children) <= len(refs))
            continue
        require(parent in refs and 0 < len(children) <= remaining)
        remaining -= len(children)
        key = refs[parent]
        require(not selected[key].requires and all(_text(ref, 64) and ref in refs and ref != parent
                                                  and refs[ref][0] == key[0] for ref in children)
                and len(set(children)) == len(children))
        selected[key] = selected[key]._replace(requires=tuple(sorted(refs[ref][1] for ref in children)))
    return selected


def validate_saved(saved, bom, include_dev):
    """Reconstruct counts, public identities, parent links and roots before accepting saved evidence."""
    counts = saved["wordpress_counts"]
    require(type(counts) is dict and "records" in counts and all(type(value) is int for value in counts.values())
            and 0 <= counts["records"] <= inventory.MAX_EXTENSIONS
            and saved["provider"] == "wordpress" and saved["update"] == "not_requested"
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and type(bom["components"]) is list
            and saved["instances"] == len(bom["components"]) <= counts["records"] and type(bom["version"]) is int
            and saved["completeness"] == ("partial" if saved["instances"] else "unknown"))
    selected = _restore(bom)
    build = saved.get("wordpress_build")
    if "wordpress_build" in saved:
        _receipt(build, {"build_sha256", "selection_sha256"}, saved["input_sha256"])
        require(include_dev and selected and saved["manifest"] == "wordpress-inventory.json"
                and _text(build["build_sha256"], 64, _SHA)
                and build["selection_sha256"] == _selection_sha256(counts["records"], selected, build))
    else:
        require(not selected)
    inv = polyglot._Inventory("wordpress", include_dev)
    require(counts == inventory.project(inv, counts["records"], selected))
    expected = inv.export(b"")
    expected.pop("depreach")
    reasons = sorted(inv.reasons)
    require(expected == bom and saved["inventory_reasons"] == reasons
            and saved["wordpress_graph_sha256"] == snapshot_graph.digest(
                bom, saved["input_sha256"], counts, reasons, build))
