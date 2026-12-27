"""Bind a Gleam manifest to its project and approved public Hex releases."""
import hashlib
import os

from packageurl import PackageURL

from scripts import gleam_manifest, polyglot, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths, MAX_FILES, check_path, declaration_bytes
from scripts.osv import public_hex_purl
from scripts.review_catalog import _SHA, _exact, _text


_INPUTS = {"schema", "registry", "manifest_sha256", "project_sha256"}
_COUNTS = {"entries", "approved", "other", "edges", "missing_edges", "main_roots", "dev_roots",
           "missing_roots", "unrooted"}
_PROPERTIES = ("outer_sha256", "scope")


def _validate_binding(data, lock_digest, project_digest):
    require(type(data["schema"]) is int and data["schema"] == 1 and data["registry"] == "https://hex.pm"
            and _text(lock_digest, 64, _SHA) and data["manifest_sha256"] == lock_digest
            and _text(project_digest, 64, _SHA) and data["project_sha256"] == project_digest)


def project(inv, doc, raw, *, declaration=None, approval=None):
    build = spec = packages = None
    require((declaration is None) == (approval is None))
    if approval is not None:
        receipt, digest = approval
        spec, project_digest = declaration
        require(inv.include_dev and _exact(receipt, _INPUTS | {"packages"}) and _text(digest, 64, _SHA)
                and type(spec) is dict and type(receipt["packages"]) is list
                and 0 < len(receipt["packages"]) <= gleam_manifest.MAX_PACKAGES)
        _validate_binding(receipt, hashlib.sha256(raw).hexdigest(), project_digest)
        packages = receipt["packages"]
        build = {key: receipt[key] for key in sorted(_INPUTS)}
        build["build_sha256"] = digest
    counts = gleam_manifest.read_gleam(inv, doc, project=spec, packages=packages)
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    if build is not None:
        build["roots"] = inv.gleam_roots
        inventory["manifest_sha256"] = build["project_sha256"]
    inventory["gleam_counts"] = counts
    inventory["gleam_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class _Environment(Inputs):
    """Distinguish Julia's Manifest.toml even on a case-insensitive filesystem."""

    def __init__(self, root, output):
        super().__init__(root, output)
        self.digests = {}

    def capture(self, path, *args, **kwargs):
        raw, digest = super().capture(path, *args, **kwargs)
        self.digests[path.absolute()] = digest
        return raw, digest

    def confirm(self):
        root = self.excluded[0]
        check_path(root)
        required = {"manifest.toml", "gleam.toml"}
        with os.scandir(root) as entries:
            for index, entry in enumerate(entries, 1):
                require(index <= MAX_FILES)
                if entry.name.casefold() in ("manifest.toml", "gleam.toml"):
                    require(entry.name in required)
                    required.remove(entry.name)
        require(not required)
        super().confirm()
        # Windows ctime can retain the creation time after a same-size in-place edit.
        for path, digest in self.digests.items():
            require(hashlib.sha256(declaration_bytes(path)).hexdigest() == digest)
        super().confirm()


def _toml(raw):
    try:
        return polyglot.tomllib.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid Gleam input") from None


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == "manifest.toml")
        check_path(path.parent)
        self.inputs = _Environment(path.parent, output)
        self.inputs.confirm()
        raw, _ = self.inputs.capture(path, inventory=True)
        spec, project_digest = self.inputs.capture(path.with_name("gleam.toml"), inventory=True)
        inv = polyglot._Inventory("gleam", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, _toml(raw), raw, declaration=(_toml(spec), project_digest), approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="gleam"), None


def package(component):
    name, version = component["name"], component["version"]
    require(gleam_manifest.valid_name(name) and gleam_manifest.valid_version(version))
    pkg = PackageURL(type="hex", name=name, version=version)
    require(pkg.to_string() == component["purl"] and public_hex_purl(pkg, component["purl"]))
    return pkg


def details(component):
    props = component["properties"]
    require(type(props) is list and len(props) == len(_PROPERTIES)
            and all(_exact(p, {"name", "value"}) and p["name"] == "depreach:" + key
                    for p, key in zip(props, _PROPERTIES)))
    digest, scope = (p["value"] for p in props)
    require(_text(digest, 64, _SHA) and scope in ("main", "dev", "both", "unknown"))
    return {"outer_sha256": digest, "scope": scope}


def _roots(saved, counts, refs, include_dev):
    if "gleam_build" not in saved:
        require(not refs and saved["manifest_sha256"] is None and not counts["missing_edges"]
                and not counts["missing_roots"] and not counts["main_roots"] and not counts["dev_roots"])
        return set(), set()
    build = saved["gleam_build"]
    require(include_dev and refs and saved["manifest"] == "manifest.toml"
            and _exact(build, _INPUTS | {"build_sha256", "roots"}) and _text(build["build_sha256"], 64, _SHA)
            and _exact(build["roots"], {"main", "dev"}))
    _validate_binding(build, saved["input_sha256"], saved["manifest_sha256"])
    for role, roots in build["roots"].items():
        require(type(roots) is list and len(roots) == counts[role + "_roots"] <= len(refs)
                and all(_text(r, 64) and r in refs for r in roots) and roots == sorted(set(roots)))
    main, dev = set(build["roots"]["main"]), set(build["roots"]["dev"])
    require(main.isdisjoint(dev))
    return main, dev


def validate_saved(saved, bom, include_dev):
    """Rebuild the approved Hex projection and propagate both scopes again before replay."""
    counts = saved["gleam_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and n >= 0 for n in counts.values())
            and counts["approved"] + counts["other"] == counts["entries"] <= gleam_manifest.MAX_PACKAGES
            and counts["unrooted"] <= counts["approved"])
    roots = counts["main_roots"] + counts["dev_roots"] + counts["missing_roots"]
    require(roots <= gleam_manifest.MAX_PACKAGES
            and roots + counts["edges"] + counts["missing_edges"] <= gleam_manifest.MAX_EDGES
            and saved["provider"] == "gleam" and saved["update"] == "not_requested"
            and saved["manifest"].rsplit("/", 1)[-1] == "manifest.toml" and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and saved["instances"] == counts["approved"]
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown")
            and type(bom["version"]) is int and type(bom["components"]) is list
            and len(bom["components"]) == counts["approved"])
    inv = polyglot._Inventory("gleam", include_dev=include_dev)
    names, digests, scopes = [], set(), {}
    for component in bom["components"]:
        pkg, props = package(component), details(component)
        names.append(pkg.name)
        digests.add(props["outer_sha256"])
        scopes[inv.add(pkg, **props)] = props["scope"]
    require(names == sorted(set(names)) and len(digests) == len(names))
    refs = set(scopes)
    main, dev = _roots(saved, counts, refs, include_dev)
    snapshot_graph.validate_links(inv, bom, refs, counts["edges"], sorted(main | dev))
    edges = {ref: inv.edges.get(ref, set()) for ref in refs}
    require(scopes == gleam_manifest.scopes(edges, main, dev)
            and sum(scope == "unknown" for scope in scopes.values()) == counts["unrooted"])
    expected = sorted(inv.reasons | gleam_manifest.reasons(counts))
    require(saved["inventory_reasons"] == expected and saved["gleam_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, expected, saved.get("gleam_build")))
