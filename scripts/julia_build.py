"""Join a Julia v2 manifest and project with independently approved General identities."""
import hashlib
import os
import re

from packageurl import PackageURL

from scripts import julia_manifest, polyglot, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths, MAX_FILES, julia_alternate
from scripts.osv import public_julia_purl
from scripts.review_catalog import _SHA, _exact, _text


_COUNTS = {"entries", "approved", "other", "edges", "missing_edges", "weak", "extensions", "roots", "missing_roots"}
_INPUTS = {"schema", "manifest_sha256", "project_sha256", "registry_uuid"}
_TREE = re.compile("[0-9a-f]{40}")


def project(inv, doc, raw, *, declaration=None, approval=None):
    build = spec = packages = None
    if approval is not None:
        receipt, approval_digest = approval
        spec, project_digest = declaration
        require(_exact(receipt, _INPUTS | {"packages"}) and type(receipt["schema"]) is int
                and receipt["schema"] == 1 and receipt["registry_uuid"] == julia_manifest.GENERAL_UUID
                and receipt["manifest_sha256"] == hashlib.sha256(raw).hexdigest()
                and receipt["project_sha256"] == project_digest and type(receipt["packages"]) is list
                and 0 < len(receipt["packages"]) <= 10_000)
        packages = receipt["packages"]
        build = {key: receipt[key] for key in sorted(_INPUTS)}
        build["build_sha256"] = approval_digest
    counts = julia_manifest.read_julia(inv, doc, project=spec, packages=packages)
    if build is not None:
        build["roots"] = sorted(inv.edges.get(polyglot._ROOT, ()))
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    if build is not None:
        inventory["manifest_sha256"] = build["project_sha256"]
    inventory["julia_counts"] = counts
    inventory["julia_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class _Environment(Inputs):
    """Julia checks exact spelling even on Windows and prefers alternate declarations."""
    def confirm(self):
        required = {"Project.toml", "Manifest.toml"}
        with os.scandir(self.excluded[0]) as entries:
            for index, entry in enumerate(entries, 1):
                require(index <= MAX_FILES and not julia_alternate(entry.name))
                if entry.name.casefold() in ("project.toml", "manifest.toml"):
                    require(entry.name in required)
                required.discard(entry.name)
        require(not required)
        super().confirm()


class Selection:
    def __init__(self, path, approval, output):
        self.inputs = _Environment(path.parent, output)
        self.inputs.confirm()
        raw, _ = self.inputs.capture(path, inventory=True)
        spec, project_digest = self.inputs.capture(path.with_name("Project.toml"), inventory=True)
        manifest = polyglot.tomllib.loads(raw.decode("utf-8-sig"))
        self.julia_version = manifest.get("julia_version")
        declaration = polyglot.tomllib.loads(spec.decode("utf-8-sig")), project_digest
        inv = polyglot._Inventory("julia", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, manifest, raw, declaration=declaration, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="julia"), None


def package(component):
    pkg = PackageURL.from_string(component["purl"])
    require(pkg.type == "julia" and public_julia_purl(pkg, component["purl"]))
    return pkg


def validate_saved(saved, bom, include_dev):
    """Check all saved UUIDs, tree identities and edges before a watch lookup."""
    counts = saved["julia_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and 0 <= n <= 50_000 for n in counts.values())
            and counts["approved"] + counts["other"] == counts["entries"] <= 10_000
            and counts["edges"] + counts["missing_edges"] + counts["weak"] <= 50_000
            and counts["extensions"] <= 10_000 and counts["roots"] + counts["missing_roots"] <= 10_000
            and saved["provider"] == "julia" and saved["update"] == "not_requested"
            and type(saved["instances"]) is int and saved["instances"] == counts["approved"]
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown")
            and type(bom["version"]) is int and type(bom["components"]) is list
            and len(bom["components"]) == counts["approved"])
    inv = polyglot._Inventory("julia", include_dev=include_dev)
    names, ids, refs = [], set(), set()
    for item in bom["components"]:
        pkg = package(item)
        tree, = item["properties"]
        require(_text(tree["value"], 40, _TREE))
        names.append(pkg.name)
        ids.add(pkg.qualifiers["uuid"])
        refs.add(inv.add(pkg, git_tree_sha1=tree["value"]))
    require(names == sorted(set(names)) and len(ids) == len(names))
    build = saved.get("julia_build")
    roots = []
    if "julia_build" in saved:
        require(include_dev and refs and saved["manifest"] == "Manifest.toml"
                and _exact(build, _INPUTS | {"roots", "build_sha256"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["registry_uuid"] == julia_manifest.GENERAL_UUID
                and build["manifest_sha256"] == saved["input_sha256"]
                and _text(build["project_sha256"], 64, _SHA) and build["project_sha256"] == saved["manifest_sha256"]
                and _text(build["build_sha256"], 64, _SHA))
        roots = build["roots"]
    else:
        require(not refs and saved["manifest_sha256"] is None and not counts["missing_roots"]
                and not counts["missing_edges"])
    snapshot_graph.validate_links(inv, bom, refs, counts["edges"], roots)
    require(len(roots) == counts["roots"])
    expected = {"julia_installation_unverified"}
    if not refs:
        expected.update(("julia_registry_unapproved", "no_versioned_components"))
    if not include_dev:
        expected.add("dev_scope_not_distinguishable")
    expected.update(reason for field, reason in julia_manifest.GAPS.items() if counts[field])
    require(saved["inventory_reasons"] == sorted(expected) and saved["julia_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, sorted(expected), build))
