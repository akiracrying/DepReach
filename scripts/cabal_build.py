"""Verify Cabal's selected install units without running a compiler or consulting a depot."""
from collections import defaultdict, deque
import hashlib
import json
import re

from packageurl import PackageURL

from scripts import cabal_plan, cabal_version, polyglot, snapshot_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.osv import public_hackage_purl
from scripts.review_catalog import _SHA, _exact, _text


_ROOT = polyglot._ROOT
_COUNTS = {"units", "pre_existing", "local", "approved", "other", "roots", "edges",
           "direct", "missing_edges", "setup", "tools"}
_TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_PROPERTIES = ("unit_id", "component", "source_sha256", "incoming")


def _platform(compiler, os, arch, version):
    require(type(compiler) is str and compiler.startswith("ghc-") and len(compiler) <= 64
            and _text(os, 64, _TARGET) and _text(arch, 64, _TARGET))
    cabal_version.key(compiler[4:])
    cabal_version.key(version)
    return {"compiler_id": compiler, "os": os, "arch": arch, "cabal_version": version}


def project(inv, doc, raw, *, approval=None):
    roots = packages = build = None
    if approval is not None:
        receipt, approval_digest = approval
        require(_exact(receipt, {"schema", "plan_sha256", "roots", "packages"})
                and type(receipt["schema"]) is int and receipt["schema"] == 1
                and receipt["plan_sha256"] == hashlib.sha256(raw).hexdigest())
        roots, packages = receipt["roots"], receipt["packages"]
        require(type(roots) is list and type(packages) is list and roots and packages)
        build = _platform(doc["compiler-id"], doc["os"], doc["arch"], doc["cabal-version"])
        build.update(schema=1, plan_sha256=receipt["plan_sha256"], build_sha256=approval_digest)
    counts = cabal_plan.read_cabal(inv, doc, roots=roots, packages=packages)
    if build is not None:
        build["roots"] = sorted(roots)
    bom = inv.export(raw)
    inventory = bom.pop("depreach")
    inventory["evidence"] = "resolution_export"
    inventory["cabal_counts"] = counts
    inventory["cabal_graph_sha256"] = snapshot_graph.digest(
        bom, inventory["input_sha256"], counts, inventory["reasons"], build)
    return bom, inventory, build


class Selection:
    def __init__(self, path, approval, output):
        self.inputs = Inputs(path.parent, output)
        raw, _ = self.inputs.capture(path, inventory=True)
        doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=polyglot._unique,
                         parse_constant=polyglot._invalid_constant)
        inv = polyglot._Inventory("cabal", include_dev=True)
        self.bom, self.inventory, self.build = project(inv, doc, raw, approval=self.inputs.document(approval))
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="cabal"), None


def _properties(item):
    return {p["name"].removeprefix("depreach:"): p["value"] for p in item["properties"]}


def package(item):
    pkg = PackageURL.from_string(item["purl"])
    require(pkg.type == "hackage" and public_hackage_purl(pkg, item["purl"]))
    return pkg


class Usage:
    """Track the first non-library dependency on each recorded route independently."""
    def __init__(self, components):
        self.details = {}
        self.incoming = defaultdict(list)
        self.roles = defaultdict(set)
        children = defaultdict(set)
        for ref, item in components.items():
            properties = _properties(item)
            records = json.loads(properties.pop("incoming"))
            self.details[ref] = properties
            for parent, kind, component, root in records:
                children[parent].add((ref, kind))
                self.incoming[parent, ref].append({"kind": kind, "component": component, "root_unit_id": root or None})
        queue = deque([(_ROOT, "library")])
        while queue:
            parent, role = queue.popleft()
            for child, kind in children[parent]:
                context = kind if role == "library" else role
                if context not in self.roles[child]:
                    self.roles[child].add(context)
                    queue.append((child, context))

    def details_for(self, ref):
        return {**self.details[ref], "roles": sorted(self.roles[ref])}

    def annotate(self, step):
        records = self.incoming[step["from"], step["to"]]
        step.update(cabal_edges=records[:8], omitted_cabal_edges=max(0, len(records) - 8),
                    unit_id=self.details[step["to"]]["unit_id"])


def _validate_records(inv, units, roots, counts):
    remaining, setup, tools = 50_000, 0, 0
    for ref, properties in units.items():
        incoming = properties["incoming"]
        rows = json.loads(incoming)
        require(type(rows) is list and len(rows) <= remaining and incoming == json.dumps(rows, separators=(",", ":")))
        remaining -= len(rows)
        last = None
        for row in rows:
            require(type(row) is list and len(row) == 4 and all(type(value) is str for value in row)
                    and (last is None or last < row))
            last = row
            parent, kind, component, root = row
            require(cabal_plan.valid_component(component))
            if parent == _ROOT:
                require(root in roots)
            else:
                require(not root and parent in units and parent != ref)
                owner = units[parent]["component"]
                require(component in (("lib", "setup") if owner == "lib+setup" else (owner,)))
            expected = {"setup": "setup", "test": "test", "bench": "bench"}.get(component.partition(":")[0], "library")
            executable = properties["component"].startswith("exe:")
            require(kind == ("tool" if executable and component != "setup" else expected))
            require(executable or properties["component"] in ("lib", "lib+setup")
                    or properties["component"].startswith("lib:"))
            setup += kind == "setup"
            tools += kind == "tool"
            inv.link(parent, [ref])
    require(setup == counts["setup"] and tools == counts["tools"]
            and len(inv.edges.get(_ROOT, ())) == counts["direct"]
            and sum(map(len, inv.edges.values())) == counts["direct"] + counts["edges"])
    return sorted(inv.edges.get(_ROOT, ()))


def validate_saved(saved, bom, include_dev):
    """Reconstruct public unit identities, component edges and root scopes before lookup."""
    counts = saved["cabal_counts"]
    require(_exact(counts, _COUNTS) and all(type(n) is int and 0 <= n <= 50_000 for n in counts.values())
            and counts["units"] == sum(counts[k] for k in ("local", "pre_existing", "approved", "other")) <= 10_000
            and counts["roots"] <= counts["local"] and counts["direct"] <= counts["approved"]
            and counts["edges"] + counts["direct"] + counts["missing_edges"] <= 50_000
            and saved["provider"] == "cabal" and saved["update"] == "not_requested"
            and saved["manifest_sha256"] is None and type(saved["instances"]) is int
            and saved["instances"] == counts["approved"] and type(bom["components"]) is list
            and len(bom["components"]) == counts["approved"] and type(bom["version"]) is int
            and saved["completeness"] == ("partial" if counts["approved"] else "unknown"))
    inv = polyglot._Inventory("cabal", include_dev=include_dev)
    units, sources, ids = {}, {}, []
    for item in bom["components"]:
        pkg = package(item)
        props = _properties(item)
        require(_exact(props, set(_PROPERTIES)) and cabal_plan.valid_unit(props["unit_id"])
                and (props["component"] == "lib+setup" or cabal_plan.valid_component(props["component"]))
                and _text(props["source_sha256"], 64, _SHA) and type(props["incoming"]) is str
                and sources.setdefault(item["purl"], props["source_sha256"]) == props["source_sha256"])
        ids.append(props["unit_id"])
        ref = inv.add(pkg, **{k: props[k] for k in _PROPERTIES})
        units[ref] = props
    require(ids == sorted(set(ids)))
    build, roots = saved.get("cabal_build"), set()
    if "cabal_build" in saved:
        require(include_dev and units and saved["manifest"] == "cabal-plan.json"
                and _exact(build, {"schema", "compiler_id", "os", "arch", "cabal_version",
                                   "roots", "plan_sha256", "build_sha256"})
                and type(build["schema"]) is int and build["schema"] == 1
                and build["plan_sha256"] == saved["input_sha256"] and _text(build["build_sha256"], 64, _SHA)
                and type(build["roots"]) is list and 0 < len(build["roots"]) == counts["roots"]
                and all(map(cabal_plan.valid_unit, build["roots"])))
        _platform(build["compiler_id"], build["os"], build["arch"], build["cabal_version"])
        roots = set(build["roots"])
        require(sorted(roots) == build["roots"] and roots.isdisjoint(ids))
    else:
        require(not units and not counts["roots"] and not counts["missing_edges"])
    direct = _validate_records(inv, units, roots, counts)
    snapshot_graph.validate_links(inv, bom, set(units), counts["edges"], direct)
    expected = {"cabal_installation_unverified"}
    if not units:
        expected.update(("cabal_registry_unapproved", "no_versioned_components"))
    if not include_dev:
        expected.add("dev_scope_not_distinguishable")
    if counts["pre_existing"]:
        expected.add("cabal_pre_existing")
    if counts["other"] or counts["local"] > counts["roots"]:
        expected.add("cabal_unverified_unit")
    if counts["missing_edges"]:
        expected.add("cabal_missing_dependency")
    require(saved["inventory_reasons"] == sorted(expected) and saved["cabal_graph_sha256"] == snapshot_graph.digest(
        bom, saved["input_sha256"], counts, sorted(expected), build))
