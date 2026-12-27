"""Bind a Conan 2 graph to an operator-approved set of public recipe revisions."""
from collections import Counter, defaultdict, deque
import hashlib
import json
import re

from packageurl import PackageURL

from scripts import conan_graph, polyglot
from scripts.build_calls import Inputs, require
from scripts.discovery import DependencyPaths
from scripts.osv import public_conan_purl


_REASON = "conan_binary_contents_unverified"
_FIELDS = ("context", "recipe_revision", "package_id", "package_revision", "configuration_sha256")
_DIGESTS = {"lock_sha256", "graph_sha256", "build_sha256", "selection_sha256"}


def _hex(value, size):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]+", value) and len(value) == size and value.strip("0")


def _digest(bom, build):
    evidence = {k: v for k, v in build.items() if k != "selection_sha256"}
    data = json.dumps([bom, evidence], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def package(component):
    """Validate a saved public instance before projecting it into a recheck."""
    pkg = PackageURL.from_string(component["purl"])
    require(public_conan_purl(pkg, component["purl"]) and pkg.name == component["name"]
            and pkg.version == component["version"] and re.fullmatch(r"conan:[1-9][0-9]{0,8}", component["bom-ref"])
            and component.keys() == {"type", "bom-ref", "name", "version", "purl", "properties"})
    props = component["properties"]
    require(type(props) is list and len(props) == len(_FIELDS))
    for prop, name in zip(props, _FIELDS):
        require(prop.keys() == {"name", "value"} and prop["name"] == "depreach:" + name)
        value = prop["value"]
        if name == "context":
            require(value in ("host", "build"))
        else:
            require(_hex(value, {"package_id": 40, "configuration_sha256": 64}.get(name, 32)))
    return pkg


def validate_saved(bom, project):
    """Check graph structure and its approval binding. Report storage must still be trusted."""
    build = project["conan_build"]
    require(project["manifest"] == "conan.lock" and project["completeness"] == "partial"
            and project["inventory_reasons"] == [_REASON] and project["update"] == "not_requested"
            and build.keys() == _DIGESTS | {"schema", "host", "build"}
            and type(build["schema"]) is int and build["schema"] == 1
            and all(_hex(build[key], 64) for key in _DIGESTS)
            and project.get("manifest_sha256") is None and build["lock_sha256"] == project["input_sha256"]
            and _digest(bom, build) == build["selection_sha256"])
    root = polyglot._ROOT
    require(bom["metadata"] == {"component": {"type": "application", "bom-ref": root, "name": "project"}})
    contexts = {c["bom-ref"]: c["properties"][0]["value"] for c in bom["components"]}
    counts = Counter(contexts.values())
    require(0 < len(contexts) <= 10_000 and all(type(build[k]) is int and build[k] == counts[k]
                                                for k in ("host", "build")))
    edges = {e["ref"]: e["dependsOn"] for e in bom["dependencies"]}
    require(sum(map(len, edges.values())) <= 50_000)
    pending, depth, indegree = deque([root]), defaultdict(int), Counter()
    for parent, children in edges.items():
        require(children and children == sorted(children))
        for child in children:
            require(child != root and (contexts.get(parent) != "build" or contexts[child] == "build"))
            indegree[child] += 1
    visited = 0
    while pending:
        parent = pending.popleft()
        for child in edges.get(parent, ()):
            depth[child] = max(depth[child], depth[parent] + 1)
            require(depth[child] <= 64)
            indegree[child] -= 1
            if indegree[child] == 0:
                pending.append(child)
                visited += 1
    require(visited == len(contexts))


class Selection:
    def __init__(self, path, graph, approval, output):
        self.inputs = Inputs(path.parent, output)
        lock, lock_digest = self.inputs.document(path, inventory=True)
        export, graph_digest = self.inputs.document(graph, allow_floats=True)
        build, receipt_digest = self.inputs.document(approval, 4 << 20)
        recipes = build.pop("public_recipes", None)
        require(type(recipes) is list and type(build.get("schema")) is int and build == {
            "schema": 1, "lock_sha256": lock_digest, "graph_sha256": graph_digest,
        })
        selected = conan_graph.select(lock, export, recipes)
        # Retain only the compatible refs in memory. The approved graph digest
        # binds the original settings without copying private options into reports.
        nodes = export["graph"]["nodes"]
        consumer = nodes["0"]["settings"]
        self.linux_x64 = set()
        if consumer.get("os", "Linux") == "Linux" and consumer.get("arch", "x86_64") == "x86_64":
            self.linux_x64 = {"conan:" + key for key, node in nodes.items()
                              if node["context"] == "host" and node["settings"].get("os") == "Linux"
                              and node["settings"].get("arch") == "x86_64"}
        inv = polyglot._Inventory("conan", include_dev=True)
        inv.reasons.add(_REASON)
        counts = Counter()
        for node in selected["packages"]:
            pkg = PackageURL(type="conan", name=node["name"], version=node["version"])
            inv.add(pkg, ref=node["ref"], **{k: node[k] for k in _FIELDS})
            require(package(inv.components[-1]) == pkg)
            counts[node["context"]] += 1
        for edge in selected["edges"]:
            inv.link(edge["from"], [edge["to"]])
        self.bom = inv.export(b"")
        self.inventory = self.bom.pop("depreach")
        self.inventory.update(input_sha256=lock_digest, evidence="resolution_export")
        self.build = dict(build, build_sha256=receipt_digest, host=counts["host"], build=counts["build"])
        self.build["selection_sha256"] = _digest(self.bom, self.build)
        self.inputs.confirm()

    def scan(self):
        self.inputs.confirm()
        return self.bom, self.inventory, DependencyPaths(self.bom, provider="conan"), None
