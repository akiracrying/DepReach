"""Join a protected Gradle runtime export to the full root lock inventory."""
from collections import defaultdict
from hashlib import sha256
import json

from scripts import gradle_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import check_path
from scripts.polyglot import _ROOT
from scripts.review_catalog import _SHA, _text


_BUILD = {"build.gradle", "build.gradle.kts"}
_SETTINGS = {"settings.gradle", "settings.gradle.kts"}
_PROJECT = _BUILD | _SETTINGS | {"gradle.properties", "gradle/libs.versions.toml"}


def _declarations(root):
    names = set()
    for name in sorted(_PROJECT):
        path = root / name
        check_path(path, allow_missing=True)
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        names.add(name)
    require(len(names & _BUILD) == 1 and len(names & _SETTINGS) <= 1)
    return names


class Selection:
    """The build owns resolution. The scanner only reads approved bytes."""

    def __init__(self, path, graph, approval, output):
        self.root = path.parent
        self.inputs = Inputs(self.root, output)
        _, self.digest = self.inputs.capture(path, inventory=True)
        project = {name: self.inputs.capture(self.root / name, 2 << 20, inventory=True)[1]
                   for name in sorted(_declarations(self.root))}
        self.graph, graph_digest = self.inputs.document(graph)
        build, receipt_digest = self.inputs.document(approval, 4096)
        require(type(build.get("schema")) is int and build == {
            "schema": 1, "lock_sha256": self.digest, "inputs": project, "graph_sha256": graph_digest,
        })
        self.build = dict(build, build_sha256=receipt_digest)
        self.confirm()

    def confirm(self):
        require(_declarations(self.root) == self.build["inputs"].keys())
        self.inputs.confirm()

    def bind(self, bom, inventory):
        require(inventory["provider"] == "gradle" and inventory["input_sha256"] == self.digest
                and inventory["include_dev"] is True
                and inventory["reasons"] == ["gradle_dependency_graph_unknown"])
        self.build.update(gradle_graph.select(self.graph, bom))
        self.runtime = {c["bom-ref"] for c in bom["components"] for p in c.get("properties", [])
                        if p["name"] == "depreach:configurations" and "runtimeClasspath" in p["value"].split(",")}
        self.confirm()

    def attach(self, rows):
        for row, evidence in zip(rows, _evidence(self.build, self.runtime, rows), strict=True):
            row["gradle_build_evidence"] = evidence
        self.confirm()
        return self.build


def _evidence(build, runtime, rows):
    packages = {p["ref"]: p for p in build["packages"]}
    previous = gradle_graph.paths(build)
    selected = defaultdict(set)
    for edge in build["edges"]:
        selected[edge["from"], edge["to"]].add(edge["selection"])
    remaining = 100_000
    for row in rows:
        results = []
        for ref in row["component_refs"]:
            details = {"component_ref": ref, "status": "other_configuration", "steps": []}
            if ref in runtime:
                details["status"] = "unknown"
            if ref in packages:
                require(ref in runtime and packages[ref]["purl"] == row["purl"])
                details["status"] = "selected"
                details["jar_sha256"] = packages[ref]["jar_sha256"]
                current = ref
                while current != _ROOT:
                    require(current in previous and remaining > 0 and len(details["steps"]) < 64)
                    remaining -= 1
                    parent = previous[current]
                    details["steps"].append({
                        "ref": current, "purl": packages[current]["purl"],
                        "selection": sorted(selected[parent, current]),
                    })
                    current = parent
                details["steps"].reverse()
            results.append(details)
        require(results)
        yield {
            "configuration": "runtimeClasspath", "instances": results,
            "reasons": build["reasons"], "runtime_proven": False,
        }


def validate_saved(project, bom, rows):
    """Reconstruct runtime copies and finding routes without opening a JAR or a build."""
    build = project["gradle_build"]
    calls = project["jvm_calls"]
    require(build.keys() == {"schema", "lock_sha256", "inputs", "graph_sha256", "build_sha256", "status",
                             "configuration", "gradle", "packages", "edges", "constraints", "reasons"})
    require(type(build["schema"]) is int and build["schema"] == 1
            and build["lock_sha256"] == project["input_sha256"]
            and build["build_sha256"] == calls["gradle_build_sha256"]
            and build["status"] == "analyzed" and build["reasons"] == []
            and build["configuration"] == "runtimeClasspath" and build["gradle"] == "9.3.1")
    files = build["inputs"]
    require(type(files) is dict and files.keys() <= _PROJECT
            and len(files.keys() & _BUILD) == 1 and len(files.keys() & _SETTINGS) <= 1)
    for digest in (*files.values(), build["build_sha256"], build["graph_sha256"], build["lock_sha256"]):
        require(_text(digest, 64, _SHA))

    inventory = {item["ref"]: item["purl"] for item in gradle_graph.runtime(bom).values()}
    require(type(build["packages"]) is list and 1 <= len(inventory) == len(build["packages"]) <= 128
            and calls["dependencies"] == len(inventory))
    packages, digests = {}, {calls["entry_sha256"]}
    for item in build["packages"]:
        require(item.keys() == {"ref", "purl", "jar_sha256"} and item["purl"] == inventory[item["ref"]]
                and item["purl"] not in packages and _text(item["jar_sha256"], 64, _SHA)
                and item["jar_sha256"] not in digests)
        packages[item["purl"]] = item
        digests.add(item["jar_sha256"])
    ordered = [[purl, item["jar_sha256"]] for purl, item in packages.items()]
    require(calls["classpath_sha256"] == sha256(json.dumps(ordered, separators=(",", ":")).encode()).hexdigest())

    edges = build["edges"]
    require(type(edges) is list and type(build["constraints"]) is int
            and 0 <= build["constraints"] <= 50_000 - len(edges))
    last = None
    for edge in edges:
        require(edge.keys() == {"from", "to", "selection"} and (edge["from"] == _ROOT or edge["from"] in inventory)
                and edge["to"] in inventory and edge["selection"] in ("exact", "version_changed", "substituted", "unspecified"))
        key = (edge["from"] != _ROOT, edge["from"], edge["to"], edge["selection"])
        require(last is None or last < key)
        last = key
    require(gradle_graph.paths(build).keys() == inventory.keys())
    for row, expected in zip(rows, _evidence(build, inventory, rows), strict=True):
        require(json.dumps(row["gradle_build_evidence"], sort_keys=True) == json.dumps(expected, sort_keys=True))
    return packages
