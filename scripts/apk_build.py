"""Bind installed Alpine subpackages to reviewed origin packages and one release."""
import hashlib

from packageurl import PackageURL

from scripts import apk_installed, polyglot, snapshot_graph
from scripts.alpine_version import key, valid_name, valid_release
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.osv import public_apk_purl
from scripts.review_catalog import _SHA, _exact, _text


_RECEIPT = {"schema", "distribution", "release", "installed_sha256"}
_COUNTS = {"records", "approved", "other", "roots", "unrooted"}
_GROUPS = {"requirements", "edges", "missing", "ambiguous"}


def _check_receipt(data, extra, digest):
    require(_exact(data, _RECEIPT | {extra}) and type(data["schema"]) is int and data["schema"] == 1
            and data["distribution"] == "alpine" and valid_release(data["release"])
            and _text(digest, 64, _SHA) and data["installed_sha256"] == digest)


def project(inv, text, raw, *, approval=None):
    require(len(raw) <= 16 * 1024 * 1024 and text == raw.decode("utf-8-sig"))
    build = packages = release = None
    if approval is not None:
        receipt, digest = approval
        _check_receipt(receipt, "packages", hashlib.sha256(raw).hexdigest())
        require(inv.include_dev and _text(digest, 64, _SHA))
        release, packages = receipt["release"], receipt["packages"]
        build = {**{k: receipt[k] for k in sorted(_RECEIPT)}, "build_sha256": digest}
    counts = apk_installed.read_apk(inv, text, packages=packages, release=release)
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["evidence"] = "resolution_export"
    inventory["apk_counts"] = counts
    inventory["apk_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == "apk-installed")
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("apk", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="apk"), None


def package(item):
    require(type(item) is dict and _text(item.get("purl"), 1024))
    pkg = PackageURL.from_string(item["purl"])
    require(public_apk_purl(pkg, item["purl"]))
    return pkg


def details(item):
    properties = item["properties"]
    require(type(properties) is list and len(properties) == 3)
    names = ("binary", "architecture", "root")
    require(all(_exact(prop, {"name", "value"}) and prop["name"] == "depreach:" + name
                for prop, name in zip(properties, names)))
    binary, architecture, root = (prop["value"] for prop in properties)
    require(valid_name(binary) and apk_installed.valid_arch(architecture) and root in ("true", "false"))
    key(item["version"])
    return {"binary": binary, "architecture": architecture, "version": item["version"], "root": root == "true"}


def validate_saved(saved, bom, include_dev):
    """Check the canonical graph, scope, coverage and identities even after a digest rewrite."""
    counts = saved["apk_counts"]
    require(_exact(counts, _COUNTS | _GROUPS)
            and all(type(n) is int and 0 <= n <= (50_000 if k in _GROUPS else 10_000) for k, n in counts.items())
            and counts["records"] == counts["approved"] + counts["other"]
            and saved["provider"] == "apk" and saved["update"] == "not_requested"
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and type(bom["components"]) is list
            and saved["instances"] == counts["approved"] == len(bom["components"]) and type(bom["version"]) is int
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    resolved = counts["requirements"] - counts["missing"] - counts["ambiguous"]
    require(resolved >= counts["edges"] and bool(resolved) == bool(counts["edges"]))
    build = saved.get("apk_build")
    if "apk_build" in saved:
        _check_receipt(build, "build_sha256", saved["input_sha256"])
        require(include_dev and counts["approved"] and saved["manifest"] == "apk-installed"
                and _text(build["build_sha256"], 64, _SHA))
    else:
        require(not counts["approved"] and not counts["requirements"])
    inv = polyglot._Inventory("apk", include_dev=include_dev)
    names, architectures, refs, roots = [], set(), set(), []
    for item in bom["components"]:
        pkg = package(item)
        require(pkg.qualifiers["distro"] == "alpine-" + build["release"])
        props = details(item)
        names.append(props["binary"])
        architectures.add(props["architecture"])
        ref = inv.add(pkg, binary=props["binary"], architecture=props["architecture"], root=str(props["root"]).lower())
        refs.add(ref)
        if props["root"]:
            roots.append(ref)
    require(names == sorted(set(names)) and counts["roots"] == len(roots) and len(architectures - {"noarch"}) <= 1)
    snapshot_graph.validate_links(inv, bom, refs, counts["edges"], sorted(roots), allow_cycles=True)
    require(counts["unrooted"] == apk_installed.unrooted(inv))
    expected = sorted(inv.reasons | apk_installed.reasons(counts))
    require(saved["inventory_reasons"] == expected and saved["apk_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, expected, build))
