"""Bind a public CocoaPods selection to exact locked specs and declared links."""
import hashlib
import re

from scripts import cocoapods_lock, polyglot, purl_catalog, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.review_catalog import _SHA, _exact, _text


_FILE = "Podfile.lock"
_REGISTRY = purl_catalog.REGISTRIES["cocoapods"]
_SPEC_SHA1 = re.compile(r"[a-f0-9]{40}")
_COUNTS = {"specs", "approved", "subspecs", "external", "roots", "edges", "missing", "unverified"}
_PROPERTIES = ("spec_sha1", "root")


def _approved(approval, lock, raw):
    if approval is None:
        return {}, None
    receipt, digest = approval
    require(_exact(receipt, {"schema", "lock_sha256", "registry", "packages"})
            and type(receipt["schema"]) is int and receipt["schema"] == 1
            and receipt["registry"] == _REGISTRY and _text(digest, 64, _SHA)
            and receipt["lock_sha256"] == hashlib.sha256(raw).hexdigest()
            and type(receipt["packages"]) is list and 0 < len(receipt["packages"]) <= len(lock["versions"]))
    selected = {}
    for row in receipt["packages"]:
        require(_exact(row, {"purl", "spec_sha1"}) and _text(row["spec_sha1"], 40, _SPEC_SHA1))
        pkg = purl_catalog.coordinate(row["purl"])
        name = purl_catalog.name(pkg)
        # SPEC CHECKSUMS covers the podspec shared by all subspecs. It cannot
        # approve siblings, establish origin or identify installed source bytes.
        require(pkg.type == "cocoapods" and name not in selected and lock["versions"].get(name) == pkg.version
                and pkg.name in lock["public"] and pkg.name not in lock["external"]
                and lock["checksums"].get(pkg.name) == row["spec_sha1"])
        selected[name] = pkg
    build = {"schema": 1, "lock_sha256": receipt["lock_sha256"], "registry": _REGISTRY, "build_sha256": digest}
    return selected, build


def _reasons(counts):
    reasons = {"cocoapods_installation_unverified"}
    if not counts["approved"]:
        reasons.add("cocoapods_registry_unapproved")
    elif not counts["roots"]:
        reasons.add("cocoapods_roots_unknown")
    if counts["specs"] > counts["approved"]:
        reasons.add("cocoapods_unapproved_spec")
    if counts["missing"]:
        reasons.add("cocoapods_dependency_unresolved")
    return reasons


def project(inv, text, raw, *, approval=None):
    require(inv.provider == "cocoapods" and (approval is None or inv.include_dev)
            and len(raw) <= polyglot._LIMIT and text == raw.decode("utf-8-sig"))
    lock = cocoapods_lock.read_lock(text)
    selected, build = _approved(approval, lock, raw)
    names = lock["versions"]
    counts = dict(specs=len(names), approved=len(selected), subspecs=sum("/" in name for name in names),
                  external=sum(name.partition("/")[0] in lock["external"] for name in names),
                  roots=0, edges=0, missing=0, unverified=lock["unverified"])
    if selected:
        refs = {}
        for name in sorted(selected):
            pkg = selected[name]
            refs[name] = inv.add(pkg, spec_sha1=lock["checksums"][pkg.name], root=str(name in lock["roots"]).lower())
        # A reference to Kit is distinct from a reference to Kit/Core.
        # Only the lock's explicit declarations connect the two.
        for child in lock["roots"]:
            if child in refs:
                inv.link(polyglot._ROOT, [refs[child]])
                counts["roots"] += 1
            else:
                counts["missing"] += 1
        for name, parent in refs.items():
            for child in lock["edges"][name]:
                if child in refs:
                    inv.link(parent, [refs[child]])
                    counts["edges"] += 1
                else:
                    counts["missing"] += 1
    inv.reasons.update(_reasons(counts))
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["cocoapods_counts"] = counts
    inventory["cocoapods_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == _FILE)
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("cocoapods", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="cocoapods"), None


def package(item):
    require(type(item) is dict and item.get("type") == "library" and "group" not in item)
    pkg = purl_catalog.coordinate(item.get("purl"))
    require(pkg.type == "cocoapods" and cocoapods_lock.valid_version(pkg.version)
            and item.get("name") == pkg.name and item.get("version") == pkg.version)
    return pkg


def details(item):
    properties = item.get("properties")
    require(type(properties) is list and len(properties) == len(_PROPERTIES)
            and all(_exact(p, {"name", "value"}) and p["name"] == "depreach:" + key
                    for p, key in zip(properties, _PROPERTIES)))
    checksum, root = (p["value"] for p in properties)
    require(_text(checksum, 40, _SPEC_SHA1) and root in ("true", "false"))
    return {"spec_sha1": checksum, "root": root == "true"}


def validate_saved(saved, bom, include_dev):
    """Reconstruct the projected graph and shared spec identities before reuse."""
    counts = saved["cocoapods_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and n >= 0 for n in counts.values())
            and counts["approved"] + counts["external"] <= counts["specs"] <= 10_000
            and counts["subspecs"] <= counts["specs"] and counts["unverified"] == 0
            and counts["roots"] + counts["edges"] + counts["missing"] <= 50_000
            and saved["provider"] == "cocoapods" and saved["update"] == "not_requested"
            and _text(saved["manifest"], 4096) and saved["manifest"].rsplit("/", 1)[-1] == _FILE
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and saved["instances"] == counts["approved"]
            and type(bom["components"]) is list and len(bom["components"]) == counts["approved"]
            and type(bom["version"]) is int and type(bom["dependencies"]) is list
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    build = saved.get("cocoapods_build")
    if "cocoapods_build" in saved:
        require(include_dev and counts["approved"] and saved["manifest"] == _FILE
                and _exact(build, {"schema", "lock_sha256", "registry", "build_sha256"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["registry"] == _REGISTRY and build["lock_sha256"] == saved["input_sha256"]
                and _text(build["build_sha256"], 64, _SHA))
    else:
        require(not counts["approved"] and not counts["missing"])
    inv = polyglot._Inventory("cocoapods", include_dev=include_dev)
    names, identities, refs, roots = [], {}, set(), []
    subspecs = 0
    for item in bom["components"]:
        pkg, props = package(item), details(item)
        identity = pkg.version, props["spec_sha1"]
        require(identities.setdefault(pkg.name, identity) == identity)
        names.append(purl_catalog.name(pkg))
        subspecs += bool(pkg.subpath)
        ref = inv.add(pkg, spec_sha1=props["spec_sha1"], root=str(props["root"]).lower())
        refs.add(ref)
        if props["root"]:
            roots.append(ref)
    require(names == sorted(set(names)) and len(roots) == counts["roots"]
            and 0 <= counts["subspecs"] - subspecs <= counts["specs"] - counts["approved"])
    snapshot_graph.validate_links(inv, bom, refs, counts["edges"], sorted(roots))
    expected = sorted(inv.reasons | _reasons(counts))
    require(saved["inventory_reasons"] == expected and saved["cocoapods_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, expected, build))
