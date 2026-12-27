"""Bind a plain opam switch selection to independently checked public metadata."""
import hashlib

from packageurl import PackageURL

from scripts import opam_switch, polyglot, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.osv import public_opam_purl
from scripts.review_catalog import _SHA, _exact, _text


_REPOSITORY = "https://opam.ocaml.org"
_COUNTS = {"installed", "approved", "other", "roots", "approved_roots", "pinned",
           "compiler", "approved_compiler", "edges"}


def project(inv, text, raw, *, approval=None):
    packages = edges = build = None
    if approval is not None:
        receipt, approval_digest = approval
        fields = {"schema", "selection_sha256", "repository", "packages"}
        require((_exact(receipt, fields) or _exact(receipt, fields | {"edges"}))
                and type(receipt["schema"]) is int and receipt["schema"] == 1
                and receipt["repository"] == _REPOSITORY
                and receipt["selection_sha256"] == hashlib.sha256(raw).hexdigest())
        packages, edges = receipt["packages"], receipt.get("edges", [])
        require(type(packages) is list and packages and type(edges) is list)
        build = {"schema": 1, "selection_sha256": receipt["selection_sha256"],
                 "repository": _REPOSITORY, "build_sha256": approval_digest}
    counts = opam_switch.read_opam(inv, text, packages=packages, edges=edges)
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["evidence"] = "resolution_export"
    inventory["opam_counts"] = counts
    inventory["opam_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("opam", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="opam"), None


def package(item):
    pkg = PackageURL.from_string(item["purl"])
    require(pkg.type == "opam" and public_opam_purl(pkg, item["purl"]))
    return pkg


def details(item):
    metadata, root, compiler = item["properties"]
    require(_text(metadata["value"], 64, _SHA) and root["value"] in ("true", "false")
            and compiler["value"] in ("true", "false"))
    return {"opam_sha256": metadata["value"], "switch_root": root["value"] == "true",
            "compiler": compiler["value"] == "true"}


def validate_saved(saved, bom, include_dev):
    """Validate identities and reconstruct switch roots without inferring application entry points."""
    counts = saved["opam_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and 0 <= n <= (50_000 if k == "edges" else 10_000)
                                           for k, n in counts.items())
            and counts["installed"] == counts["approved"] + counts["other"]
            and counts["approved_roots"] <= counts["roots"] and counts["approved_compiler"] <= counts["compiler"]
            and saved["provider"] == "opam" and saved["update"] == "not_requested"
            and saved["manifest_sha256"] is None and type(saved["instances"]) is int
            and saved["instances"] == counts["approved"] and type(bom["components"]) is list
            and len(bom["components"]) == counts["approved"] and type(bom["version"]) is int
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    inv = polyglot._Inventory("opam", include_dev=include_dev)
    names, refs, roots = [], set(), []
    compilers = 0
    for item in bom["components"]:
        pkg = package(item)
        props = details(item)
        ref = inv.add(pkg, opam_sha256=props["opam_sha256"],
                      switch_root=str(props["switch_root"]).lower(), compiler=str(props["compiler"]).lower())
        refs.add(ref)
        names.append(pkg.name)
        if props["switch_root"]:
            roots.append(ref)
        compilers += props["compiler"]
    require(names == sorted(names) and len({name.lower() for name in names}) == len(names)
            and len(roots) == counts["approved_roots"] and compilers == counts["approved_compiler"])
    build = saved.get("opam_build")
    if "opam_build" in saved:
        require(include_dev and refs and saved["manifest"] == "opam-switch.export"
                and _exact(build, {"schema", "selection_sha256", "repository", "build_sha256"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["repository"] == _REPOSITORY and build["selection_sha256"] == saved["input_sha256"]
                and _text(build["build_sha256"], 64, _SHA))
    else:
        require(not refs)
    snapshot_graph.validate_links(inv, bom, refs, counts["edges"], sorted(roots))
    expected = {"opam_installation_unverified", "opam_parentage_incomplete"}
    if not refs:
        expected.update(("opam_registry_unapproved", "no_versioned_components"))
    if not include_dev:
        expected.add("dev_scope_not_distinguishable")
    if counts["other"]:
        expected.add("opam_unverified_package")
    if counts["pinned"]:
        expected.add("opam_pinned_package")
    if counts["roots"] > counts["approved_roots"]:
        expected.add("opam_missing_root")
    if counts["compiler"] > counts["approved_compiler"]:
        expected.add("opam_unverified_compiler")
    require(saved["inventory_reasons"] == sorted(expected) and saved["opam_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, sorted(expected), build))
