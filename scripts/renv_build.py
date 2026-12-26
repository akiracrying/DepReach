"""Bind recorded renv dependencies to separately approved application roots."""
import hashlib
import json

from packageurl import PackageURL

from scripts import polyglot, renv_lock, renv_version
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.go_graph import _cyclic
from scripts.osv import public_cran_purl
from scripts.review_catalog import _SHA, _exact, _text


_ROOT = polyglot._ROOT
_COUNTS = {"packages", "public", "other", "edges", "missing_edges", "optional"}


def _digest(bom, digest, counts, reasons, build):
    data = json.dumps([bom, digest, counts, reasons, build], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def project(inv, doc, raw, *, approval=None):
    counts = renv_lock.read_renv(inv, doc)
    build = None
    if approval is not None:
        receipt, build_digest = approval
        require(_exact(receipt, {"schema", "lock_sha256", "roots"})
                and type(receipt["schema"]) is int and receipt["schema"] == 1
                and receipt["lock_sha256"] == hashlib.sha256(raw).hexdigest())
        refs = {item["name"]: item["bom-ref"] for item in inv.components}
        names = receipt["roots"]
        require(type(names) is list and 0 < len(names) <= len(refs)
                and all(renv_version.valid_name(name) and name in refs for name in names)
                and len(set(names)) == len(names))
        for name in names:
            inv.link(_ROOT, [refs[name]])
        inv.reasons.remove("renv_roots_unknown")
        build = {"schema": 1, "lock_sha256": receipt["lock_sha256"], "build_sha256": build_digest,
                 "roots": sorted(inv.edges[_ROOT])}
    result = inv.export(raw)
    inventory = result.pop("depreach")
    inventory["renv_counts"] = counts
    inventory["renv_graph_sha256"] = _digest(result, inventory["input_sha256"], counts, inventory["reasons"], build)
    return result, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=polyglot._unique,
                         parse_constant=polyglot._invalid_constant)
        inv = polyglot._Inventory("renv", include_dev=True)
        self.bom, self.inventory, self.build = project(inv, doc, raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="renv"), None


def validate_saved(saved, bom, include_dev):
    """Check all public identities and parent edges before allowing a recheck."""
    counts = saved["renv_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and 0 <= n <= 50_000 for n in counts.values())
            and counts["public"] + counts["other"] == counts["packages"] <= 10_000
            and counts["edges"] + counts["missing_edges"] + counts["optional"] <= 50_000
            and saved["provider"] == "renv" and saved["manifest"].rsplit("/", 1)[-1] == "renv.lock"
            and saved["manifest_sha256"] is None and saved["update"] == "not_requested"
            and type(saved["instances"]) is int and saved["instances"] == counts["public"]
            and saved["completeness"] == ("partial" if counts["public"] else "unknown")
            and type(bom["version"]) is int and type(bom["components"]) is list
            and len(bom["components"]) == counts["public"])
    inv = polyglot._Inventory("renv", include_dev=include_dev)
    names, refs = [], set()
    for item in bom["components"]:
        pkg = PackageURL(type="cran", name=item["name"], version=item["version"])
        require(public_cran_purl(pkg, item["purl"]))
        names.append(pkg.name)
        refs.add(inv.add(pkg))
    require(names == sorted(names) and len({name.lower() for name in names}) == len(names))
    reasons = saved["inventory_reasons"]
    extra = {"dev_scope_not_distinguishable", "no_versioned_components"}
    require(reasons == sorted(set(reasons)) and set(reasons) <= set(renv_lock.REASONS) | extra
            and "renv_installation_unverified" in reasons
            and ("dev_scope_not_distinguishable" in reasons) == (not include_dev)
            and ("no_versioned_components" in reasons) == (not refs)
            and ("renv_roots_unknown" in reasons) == ("renv_build" not in saved))
    build = saved.get("renv_build")
    if "renv_build" in saved:
        require(include_dev and saved["manifest"] == "renv.lock"
                and _exact(build, {"schema", "lock_sha256", "build_sha256", "roots"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["lock_sha256"] == saved["input_sha256"] and _text(build["build_sha256"], 64, _SHA))
        roots = build["roots"]
        require(type(roots) is list and 0 < len(roots) <= len(refs)
                and all(_text(r, 64) and r in refs for r in roots) and roots == sorted(set(roots)))
        inv.edges[_ROOT].update(roots)
    remaining = counts["edges"]
    require(type(bom["dependencies"]) is list and len(bom["dependencies"]) <= len(refs) + 1)
    for edge in bom["dependencies"]:
        parent, children = edge["ref"], edge["dependsOn"]
        if parent == _ROOT:
            continue
        require(_text(parent, 64) and parent in refs and type(children) is list and 0 < len(children) <= remaining)
        remaining -= len(children)
        for child in children:
            require(_text(child, 64) and child in refs and child != parent)
            inv.link(parent, [child])
    require(not _cyclic({ref: inv.edges.get(ref, ()) for ref in refs | {_ROOT}}))
    require(("renv_unverified_package" in reasons) == bool(counts["other"])
            and ("renv_optional_dependencies" in reasons) == bool(counts["optional"])
            and (not refs or "renv_registry_unknown" not in reasons)
            and (not counts["missing_edges"] or set(reasons) & {
                "renv_missing_dependency", "renv_dependency_unmodeled", "renv_dependency_conflict",
                "renv_version_mismatch"}))
    expected = inv.export(b"")
    expected.pop("depreach")
    require(remaining == 0 and expected == bom and saved["renv_graph_sha256"] == _digest(
        expected, saved["input_sha256"], counts, reasons, build))
