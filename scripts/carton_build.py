"""Bind Carton distributions to independently approved CPAN paths and module owners."""
from collections import defaultdict
import hashlib
import json

from scripts import carton_lock, polyglot, purl_catalog, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.go_graph import _cyclic
from scripts.review_catalog import _SHA, _exact, _text


_FILE = "cpanfile.snapshot"
_REGISTRY = purl_catalog.REGISTRIES["cpan"]
_COUNTS = {"distributions", "approved", "provided", "requirements", "roots", "edges", "missing"}
_PROPERTIES = ("pathname_sha256", "modules")
_MAX_METADATA = 32 * 1024 * 1024


def _digest(pathname):
    return hashlib.sha256(pathname.encode("ascii")).hexdigest()


def _dist(pkg):
    return f"{pkg.name}-{pkg.version}"


def _owners(lock):
    # Include excluded distributions. Selecting just one provider must never
    # resolve an ambiguous module to whichever distribution was approved.
    owners = {}
    for dist, entry in lock.items():
        for module in entry["provides"]:
            owners[module] = dist if module not in owners else None
    return owners


def _owner(owners, module):
    owner = owners.get(module, "")
    require(owner is not None)
    return owner


def _approved(approval, lock, raw):
    if approval is None:
        return {}, {}, None
    receipt, digest = approval
    require(_exact(receipt, {"schema", "snapshot_sha256", "registry", "packages", "roots"})
            and type(receipt["schema"]) is int and receipt["schema"] == 1
            and receipt["registry"] == _REGISTRY and _text(digest, 64, _SHA)
            and receipt["snapshot_sha256"] == hashlib.sha256(raw).hexdigest()
            and type(receipt["packages"]) is list and 0 < len(receipt["packages"]) <= len(lock)
            and type(receipt["roots"]) is list and len(receipt["roots"]) <= 50_000)
    selected, roots = {}, {}
    for row in receipt["packages"]:
        require(_exact(row, {"purl", "pathname"}))
        pkg = purl_catalog.coordinate(row["purl"])
        dist = _dist(pkg)
        require(pkg.type == "cpan" and dist not in selected and dist in lock
                and row["purl"] == lock[dist]["purl"] and row["pathname"] == lock[dist]["pathname"])
        selected[dist] = pkg
    for row in receipt["roots"]:
        require(_exact(row, {"module", "requirement"}) and carton_lock.valid_module(row["module"])
                and row["module"] not in roots and _text(row["requirement"], carton_lock.MAX_REQUIREMENT))
        roots[row["module"]] = row["requirement"]
    build = {"schema": 1, "snapshot_sha256": receipt["snapshot_sha256"],
             "registry": _REGISTRY, "build_sha256": digest}
    return selected, roots, build


def _reasons(counts):
    reasons = {"carton_installation_unverified"}
    if not counts["approved"]:
        reasons.add("carton_registry_unapproved")
    elif not counts["roots"]:
        reasons.add("carton_roots_unknown")
    if counts["distributions"] > counts["approved"]:
        reasons.add("carton_unapproved_distribution")
    if counts["missing"]:
        reasons.add("carton_dependency_unresolved")
    return reasons


def _encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _project(inv, lock, selected, roots, counts):
    owners = _owners(lock)
    direct = defaultdict(dict)
    for module, requirement in roots.items():
        dist = _owner(owners, module)
        require(dist in selected and carton_lock.satisfies(lock[dist]["provides"][module], requirement))
        direct[dist][module] = requirement
    refs = {dist: f"depreach:carton:{i}" for i, dist in enumerate(sorted(selected), 1)}
    remaining = _MAX_METADATA
    edges = {ref: set() for ref in refs.values()}
    for dist, ref in refs.items():
        entry = lock[dist]
        missing = entry.get("missing", 0)
        resolved = {}
        for module, requirement in entry["requirements"].items():
            owner = _owner(owners, module)
            if owner not in selected:
                # The snapshot has no authoritative record of installed core modules.
                missing += 1
                continue
            require(carton_lock.satisfies(lock[owner]["provides"][module], requirement))
            target = refs[owner]
            resolved[module] = [target, requirement]
            if target != ref:
                edges[ref].add(target)
        data = _encode({"provides": entry["provides"], "roots": direct.get(dist, {}),
                        "requires": resolved, "missing": missing})
        remaining -= len(data)
        require(remaining >= 0)
        inv.add(selected[dist], ref=ref, pathname_sha256=_digest(entry["pathname"]), modules=data)
        if dist in direct:
            inv.link(polyglot._ROOT, [ref])
        for child in edges[ref]:
            inv.link(ref, [child])
        counts["missing"] += missing
    require(not _cyclic(edges))
    counts.update(roots=len(direct), edges=sum(map(len, edges.values())))


def project(inv, text, raw, *, approval=None):
    require(inv.provider == "carton" and (approval is None or inv.include_dev)
            and len(raw) <= polyglot._LIMIT and text == raw.decode("utf-8-sig"))
    lock = carton_lock.read_lock(text)
    selected, roots, build = _approved(approval, lock, raw)
    counts = dict(distributions=len(lock), approved=len(selected), roots=0, edges=0, missing=0,
                  provided=sum(len(row["provides"]) for row in lock.values()),
                  requirements=sum(len(row["requirements"]) for row in lock.values()))
    if selected:
        _project(inv, lock, selected, roots, counts)
    inv.reasons.update(_reasons(counts))
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["carton_counts"] = counts
    inventory["carton_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == _FILE)
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("carton", include_dev=True)
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="carton"), None


def package(item):
    require(type(item) is dict and item.get("type") == "library" and "group" not in item)
    pkg = purl_catalog.coordinate(item.get("purl"))
    require(pkg.type == "cpan" and item.get("name") == pkg.name and item.get("version") == pkg.version)
    return pkg


def _decode(item):
    props = item.get("properties")
    require(type(props) is list and len(props) == len(_PROPERTIES)
            and all(_exact(p, {"name", "value"}) and p["name"] == "depreach:" + key
                    for p, key in zip(props, _PROPERTIES)))
    digest, data = (p["value"] for p in props)
    require(_text(digest, 64, _SHA) and type(data) is str and len(data) <= _MAX_METADATA
            and data.count("{") == 4 and data.count("[") <= 50_000 and data.count(",") <= 3_300_000)
    try:
        modules = json.loads(data, object_pairs_hook=polyglot._unique, parse_constant=polyglot._invalid_constant)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid Carton module evidence") from None
    require(_exact(modules, {"provides", "requires", "roots", "missing"})
            and type(modules["missing"]) is int and 0 <= modules["missing"] <= 50_000)
    for field in ("provides", "requires", "roots"):
        entries = modules[field]
        require(type(entries) is dict and len(entries) <= 50_000
                and all(module != "perl" and carton_lock.valid_module(module) for module in entries))
    require(all(v == "undef" or carton_lock.valid_version(v) for v in modules["provides"].values())
            and all(_text(v, carton_lock.MAX_REQUIREMENT) for v in modules["roots"].values())
            and all(type(pair) is list and len(pair) == 2 and _text(pair[0], 64)
                    and _text(pair[1], carton_lock.MAX_REQUIREMENT) for pair in modules["requires"].values())
            and data == _encode(modules))
    return digest, modules


def details(item):
    digest, modules = _decode(item)
    return {"pathname_sha256": digest, "root": bool(modules["roots"]),
            "root_modules": sorted(modules["roots"]), "provided": len(modules["provides"])}


def links(item):
    _, modules = _decode(item)
    result = defaultdict(list)
    for module, (target, _) in modules["requires"].items():
        if target != item["bom-ref"]:
            result[target].append(module)
    return dict(result)


def _pathname(pkg, digest):
    author = pkg.qualifiers["author"]
    prefix = f"{author[:1]}/{author[:2]}/{author}/{_dist(pkg)}"
    for suffix in carton_lock.ARCHIVE_SUFFIXES:
        path = prefix + suffix
        if _digest(path) == digest:
            require(carton_lock.pathname(path) == pkg.to_string())
            return path
    raise ValueError("Inconsistent CPAN distribution path")


def _restore(bom, counts):
    lock, selected, roots = {}, {}, {}
    provided = required = 0
    remaining = _MAX_METADATA
    for item in bom["components"]:
        pkg = package(item)
        dist = _dist(pkg)
        digest, modules = _decode(item)
        remaining -= len(item["properties"][1]["value"])
        provided += len(modules["provides"])
        required += len(modules["requires"]) + modules["missing"]
        require(remaining >= 0 and dist not in lock and provided <= counts["provided"]
                and required <= counts["requirements"] and roots.keys().isdisjoint(modules["roots"]))
        selected[dist] = pkg
        roots.update(modules["roots"])
        lock[dist] = {"pathname": _pathname(pkg, digest), "provides": modules["provides"],
                      "requirements": {k: v[1] for k, v in modules["requires"].items()},
                      "missing": modules["missing"]}
    if counts["distributions"] == counts["approved"]:
        require(provided == counts["provided"] and required == counts["requirements"])
    return lock, selected, roots


def validate_saved(saved, bom, include_dev):
    """Rebuild the approved module ownership and re-evaluate every recorded requirement."""
    counts = saved["carton_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and n >= 0 for n in counts.values())
            and counts["approved"] <= counts["distributions"] <= 10_000
            and counts["roots"] <= counts["approved"] and counts["provided"] <= 50_000
            and counts["edges"] + counts["missing"] <= counts["requirements"] <= 50_000
            and saved["provider"] == "carton" and saved["update"] == "not_requested"
            and _text(saved["manifest"], 4096) and saved["manifest"].rsplit("/", 1)[-1] == _FILE
            and saved["manifest_sha256"] is None and _text(saved["input_sha256"], 64, _SHA)
            and type(saved["instances"]) is int and saved["instances"] == counts["approved"]
            and type(bom["components"]) is list and len(bom["components"]) == counts["approved"]
            and type(bom["version"]) is int and type(bom["dependencies"]) is list
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    build = saved.get("carton_build")
    if "carton_build" in saved:
        require(include_dev and counts["approved"] and saved["manifest"] == _FILE
                and _exact(build, {"schema", "snapshot_sha256", "registry", "build_sha256"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["registry"] == _REGISTRY and build["snapshot_sha256"] == saved["input_sha256"]
                and _text(build["build_sha256"], 64, _SHA))
    else:
        require(not counts["approved"] and not counts["missing"])
    inv = polyglot._Inventory("carton", include_dev=include_dev)
    lock, selected, roots = _restore(bom, counts)
    rebuilt = dict(counts, missing=0)
    _project(inv, lock, selected, roots, rebuilt)
    inv.reasons.update(_reasons(rebuilt))
    expected = inv.export(b"")
    reasons = expected.pop("depreach")["reasons"]
    require(rebuilt == counts and expected == bom and saved["inventory_reasons"] == reasons
            and saved["carton_graph_sha256"] == snapshot_graph.digest(
                bom, saved["input_sha256"], counts, reasons, build))
