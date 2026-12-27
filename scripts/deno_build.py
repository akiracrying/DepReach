"""Bind approved public npm instances to a Deno lock and recheck the projection."""
import hashlib
import json

from scripts import deno_lock, polyglot, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.review_catalog import _SHA, _exact, _text


_REGISTRY = "https://registry.npmjs.org"
_COUNTS = {"npm", "approved", "roots", "edges", "aliases", "peers", "jsr", "remote", "redirects",
           "optional", "missing", "workspace", "links", "overrides", "platform"}
_LARGE = {"optional", "missing", "aliases", "edges"}
_PROPERTIES = ("deno_id", "integrity", "root", "peer", "aliases")


def project(inv, text, raw, *, approval=None, bindings=None):
    packages = roots = build = None
    if approval is not None:
        receipt, digest = approval
        require(_exact(receipt, {"schema", "lock_sha256", "registry", "packages", "roots"})
                and type(receipt["schema"]) is int and receipt["schema"] == 1
                and receipt["registry"] == _REGISTRY and _text(digest, 64, _SHA)
                and receipt["lock_sha256"] == hashlib.sha256(raw).hexdigest())
        packages, roots = receipt["packages"], receipt["roots"]
        require(type(packages) is list and packages and type(roots) is list)
        build = {"schema": 1, "lock_sha256": receipt["lock_sha256"], "registry": _REGISTRY, "build_sha256": digest}
    counts = deno_lock.read_deno(inv, text, packages=packages, roots=roots, bindings=bindings)
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["deno_counts"] = counts
    inventory["deno_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        require(path.name == "deno.lock")
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        inv = polyglot._Inventory("deno", include_dev=True)
        self.bindings = {}
        self.bom, self.inventory, self.build = project(
            inv, raw.decode("utf-8-sig"), raw, approval=self.inputs.document(approval), bindings=self.bindings)
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="deno"), None


def _name(item):
    return f'{item["group"]}/{item["name"]}' if "group" in item else item["name"]


def package(item):
    pkg = deno_lock.package(_name(item), item["version"])
    require(pkg.to_string() == item["purl"])
    return pkg


def details(item):
    properties = item["properties"]
    require(type(properties) is list and len(properties) == len(_PROPERTIES)
            and all(_exact(p, {"name", "value"}) and p["name"] == "depreach:" + key
                    for p, key in zip(properties, _PROPERTIES)))
    identity, digest, root, peer, data = (p["value"] for p in properties)
    require(_text(identity, 64, _SHA) and deno_lock.valid_integrity(digest)
            and root in ("true", "false") and peer in ("true", "false")
            and type(data) is str and len(data) <= 16 * 1024 * 1024
            and data.count("[") <= 50_001 and data.count(",") < 100_000 and "{" not in data)
    try:
        aliases = json.loads(data)
    except (ValueError, RecursionError, OverflowError):
        raise ValueError("Invalid Deno alias list") from None
    require(type(aliases) is list
            and all(type(pair) is list and len(pair) == 2 and deno_lock.valid_name(pair[0]) and _text(pair[1], 64)
                    for pair in aliases))
    require([a for a, _ in aliases] == sorted({a for a, _ in aliases})
            and data == json.dumps(aliases, separators=(",", ":")))
    return {"deno_id": identity, "integrity": digest, "root": root == "true", "peer": peer == "true",
            "aliases": aliases}


def _components(inv, components, counts):
    order, roots, aliases, names, ids, digests = [], [], {}, {}, set(), {}
    peers = 0
    for item in components:
        pkg, props = package(item), details(item)
        name, identity = _name(item), props["deno_id"]
        plain = hashlib.sha256(f"{name}@{pkg.version}".encode()).hexdigest()
        require(identity not in ids and (identity != plain) == props["peer"]
                and digests.setdefault(item["purl"], props["integrity"]) == props["integrity"])
        ids.add(identity)
        order.append((name, pkg.version, identity))
        ref = inv.add(pkg, **{k: p["value"] for k, p in zip(_PROPERTIES, item["properties"])})
        if props["root"]:
            roots.append(ref)
        aliases[ref] = props["aliases"]
        names[ref] = name
        peers += props["peer"]
    require(order == sorted(order) and len(roots) == counts["roots"] and peers == counts["peers"]
            and sum(map(len, aliases.values())) == counts["aliases"])
    return names, sorted(roots), aliases


def validate_saved(saved, bom, include_dev):
    """Rebuild instance identities and reject an alias that points outside its parent's edges."""
    counts = saved["deno_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and 0 <= n <= (50_000 if k in _LARGE else 10_000)
                                            for k, n in counts.items())
            and counts["platform"] <= counts["npm"] and counts["approved"] <= counts["npm"]
            and (counts["npm"] or not counts["optional"])
            and saved["provider"] == "deno" and saved["update"] == "not_requested"
            and saved["manifest"].rsplit("/", 1)[-1] == "deno.lock" and saved["manifest_sha256"] is None
            and _text(saved["input_sha256"], 64, _SHA) and type(saved["instances"]) is int
            and saved["instances"] == counts["approved"] and type(bom["components"]) is list
            and len(bom["components"]) == counts["approved"] and type(bom["version"]) is int
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    build = saved.get("deno_build")
    if "deno_build" in saved:
        require(include_dev and counts["approved"] and not counts["links"] and not counts["overrides"]
                and saved["manifest"] == "deno.lock"
                and _exact(build, {"schema", "lock_sha256", "registry", "build_sha256"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["registry"] == _REGISTRY and build["lock_sha256"] == saved["input_sha256"]
                and _text(build["build_sha256"], 64, _SHA))
    else:
        require(not counts["approved"] and not counts["missing"])
    inv = polyglot._Inventory("deno", include_dev=include_dev)
    names, roots, aliases = _components(inv, bom["components"], counts)
    snapshot_graph.validate_links(inv, bom, set(names), counts["edges"], roots)
    required = counts["missing"] + counts["aliases"]
    for ref, outgoing in aliases.items():
        children = inv.edges.get(ref, set())
        targets = {target for _, target in outgoing}
        require(targets <= children)
        # A required dependency name can select at most one instance. More
        # than one copy of a package therefore needs an alias for each extra copy.
        used = {alias for alias, _ in outgoing}
        for child in children - targets:
            require(names[child] not in used)
            used.add(names[child])
            required += 1
    require(required + counts["optional"] <= 50_000)
    expected = sorted(inv.reasons | deno_lock.reasons(counts))
    require(saved["inventory_reasons"] == expected and saved["deno_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, expected, build))
