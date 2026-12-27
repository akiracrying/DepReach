"""Bind recorded renv dependencies to separately approved application roots."""
import hashlib
import json

from packageurl import PackageURL

from scripts import bioconductor, polyglot, renv_lock, renv_version
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.osv import public_cran_purl
from scripts.review_catalog import _SHA, _exact, _text
from scripts.snapshot_graph import digest as _digest, validate_links


_ROOT = polyglot._ROOT
_COUNTS = {"packages", "public", "other", "edges", "missing_edges", "optional"}


def _schema(receipt, keys):
    require(type(receipt) is dict and type(receipt.get("schema")) is int and receipt["schema"] in (1, 2))
    require(_exact(receipt, keys | {"bioconductor"} if receipt["schema"] == 2 else keys))
    return receipt["schema"]


def project(inv, doc, raw, *, approval=None):
    build = approved = None
    if approval is not None:
        receipt, build_digest = approval
        schema = _schema(receipt, {"schema", "lock_sha256", "roots"})
        require(receipt["lock_sha256"] == hashlib.sha256(raw).hexdigest())
        build = {"schema": schema, "lock_sha256": receipt["lock_sha256"], "build_sha256": build_digest}
        if schema == 2:
            build["bioconductor"], approved = bioconductor.selection(doc, receipt["bioconductor"])
    counts = renv_lock.read_renv(inv, doc, approved=approved)
    if build is not None:
        refs = {item["name"]: item["bom-ref"] for item in inv.components}
        names = receipt["roots"]
        require(type(names) is list and 0 < len(names) <= len(refs)
                and all(renv_version.valid_name(name) and name in refs for name in names)
                and len(set(names)) == len(names))
        for name in names:
            inv.link(_ROOT, [refs[name]])
        inv.reasons.remove("renv_roots_unknown")
        build["roots"] = sorted(inv.edges[_ROOT])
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
        self.r_version = doc["R"].get("Version")
        self.packages = doc["Packages"]
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="renv"), None


def package(item):
    """Reconstruct only canonical public package identities."""
    require(type(item) is dict and _text(item.get("purl"), 512))
    pkg = PackageURL.from_string(item["purl"])
    require(pkg.name == item.get("name") and pkg.version == item.get("version")
            and (public_cran_purl(pkg, item["purl"]) or bioconductor.public_purl(pkg, item["purl"])))
    return pkg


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
    names, refs, approved = [], set(), {}
    for item in bom["components"]:
        pkg = package(item)
        names.append(pkg.name)
        if pkg.type == "generic":
            properties = item.get("properties")
            require(type(properties) is list and len(properties) == 1
                    and _exact(properties[0], {"name", "value"}))
            digest = properties[0]["value"]
            approved[pkg.name] = pkg, digest
            refs.add(inv.add(pkg, index_sha256=digest))
        else:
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
    roots = []
    schema = None
    if "renv_build" in saved:
        schema = _schema(build, {"schema", "lock_sha256", "build_sha256", "roots"})
        require(include_dev and saved["manifest"] == "renv.lock"
                and build["lock_sha256"] == saved["input_sha256"] and _text(build["build_sha256"], 64, _SHA))
        roots = build["roots"]
        require(roots)
    if schema == 2:
        bioconductor.validate(build["bioconductor"], approved)
    else:
        require(not approved)
    validate_links(inv, bom, refs, counts["edges"], roots)
    require(("renv_unverified_package" in reasons) == bool(counts["other"])
            and ("renv_optional_dependencies" in reasons) == bool(counts["optional"])
            and (not refs or "renv_registry_unknown" not in reasons)
            and (not counts["missing_edges"] or set(reasons) & {
                "renv_missing_dependency", "renv_dependency_unmodeled", "renv_dependency_conflict",
                "renv_version_mismatch"}))
    require(saved["renv_graph_sha256"] == _digest(bom, saved["input_sha256"], counts, reasons, build))
