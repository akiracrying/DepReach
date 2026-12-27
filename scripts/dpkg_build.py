"""Bind approved Debian source coordinates to exact installed binary instances."""
import hashlib

from packageurl import PackageURL

from scripts import dpkg_status, polyglot, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.debian_version import key, valid_name, valid_release
from scripts.discovery import DependencyPaths
from scripts.osv import public_deb_purl
from scripts.review_catalog import _SHA, _exact, _text


_RECEIPT = {"schema", "distribution", "release", "status_sha256"}
_COUNTS = {"records", "installed", "approved", "other", "roots", "unrooted"}
_GROUPS = {"requirements", "edges", "missing", "ambiguous"}


def _check_receipt(data, extra, digest):
    require(_exact(data, _RECEIPT | {extra}) and type(data["schema"]) is int and data["schema"] == 1
            and data["distribution"] == "debian" and valid_release(data["release"])
            and _text(digest, 64, _SHA) and data["status_sha256"] == digest)


def project(inv, text, raw, *, approval=None):
    require(len(raw) <= 16 * 1024 * 1024 and text == raw.decode("utf-8-sig"))
    build = packages = release = None
    if approval is not None:
        receipt, digest = approval
        _check_receipt(receipt, "packages", hashlib.sha256(raw).hexdigest())
        require(inv.include_dev and _text(digest, 64, _SHA))
        release, packages = receipt["release"], receipt["packages"]
        build = {**{k: receipt[k] for k in sorted(_RECEIPT)}, "build_sha256": digest}
    counts = dpkg_status.read_dpkg(inv, text, packages=packages, release=release)
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["evidence"] = "resolution_export"
    inventory["dpkg_counts"] = counts
    inventory["dpkg_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == "dpkg-status")
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("dpkg", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="dpkg"), None


def package(item):
    require(type(item) is dict and _text(item.get("purl"), dpkg_status.PURL_LIMIT))
    pkg = PackageURL.from_string(item["purl"])
    require(public_deb_purl(pkg, item["purl"]))
    return pkg


def details(item):
    properties = item["properties"]
    require(type(properties) is list and len(properties) == 4)
    names = ("binary", "architecture", "binary_version", "root")
    require(all(_exact(prop, {"name", "value"}) and prop["name"] == "depreach:" + name
                for prop, name in zip(properties, names)))
    binary, architecture, version, root = (prop["value"] for prop in properties)
    require(valid_name(binary) and dpkg_status.valid_arch(architecture) and root in ("true", "false"))
    key(version)
    return {"binary": binary, "architecture": architecture, "version": version, "root": root == "true"}


def validate_saved(saved, bom, include_dev):
    """Rebuild the canonical projection and validate counts even if hashes were recomputed."""
    counts = saved["dpkg_counts"]
    require(_exact(counts, _COUNTS | _GROUPS)
            and all(type(n) is int and 0 <= n <= (50_000 if k in _GROUPS else 10_000) for k, n in counts.items())
            and counts["records"] >= counts["installed"] == counts["approved"] + counts["other"]
            and saved["provider"] == "dpkg" and saved["update"] == "not_requested"
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and type(bom["components"]) is list
            and saved["instances"] == counts["approved"] == len(bom["components"]) and type(bom["version"]) is int
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    # Several groups can supply the same edge, e.g. repeated constraints.
    resolved = counts["requirements"] - counts["missing"] - counts["ambiguous"]
    require(resolved >= counts["edges"] and bool(resolved) == bool(counts["edges"]))
    build = saved.get("dpkg_build")
    if "dpkg_build" in saved:
        _check_receipt(build, "build_sha256", saved["input_sha256"])
        require(include_dev and counts["approved"] and saved["manifest"] == "dpkg-status"
                and _text(build["build_sha256"], 64, _SHA))
    else:
        require(not counts["approved"] and not counts["requirements"])
    inv = polyglot._Inventory("dpkg", include_dev=include_dev)
    identities, refs, roots = [], set(), []
    for item in bom["components"]:
        pkg = package(item)
        require(pkg.qualifiers["distro"] == build["release"])
        props = details(item)
        identities.append((props["binary"], props["architecture"]))
        ref = inv.add(pkg, binary=props["binary"], architecture=props["architecture"],
                      binary_version=props["version"], root=str(props["root"]).lower())
        refs.add(ref)
        if props["root"]:
            roots.append(ref)
    require(identities == sorted(set(identities)) and counts["roots"] == len(roots))
    snapshot_graph.validate_links(inv, bom, refs, counts["edges"], sorted(roots), allow_cycles=True)
    require(counts["unrooted"] == dpkg_status.unrooted(inv))
    expected = sorted(inv.reasons | dpkg_status.reasons(counts))
    require(saved["inventory_reasons"] == expected and saved["dpkg_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, expected, build))
