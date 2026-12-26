"""Join a protected Gradle runtime export to the full root lock inventory."""
from collections import defaultdict

from scripts import gradle_graph
from scripts.build_calls import Inputs, require
from scripts.discovery import check_path
from scripts.polyglot import _ROOT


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
        packages = {p["ref"]: p for p in self.build["packages"]}
        previous = gradle_graph.paths(self.build)
        selected = defaultdict(set)
        for edge in self.build["edges"]:
            selected[edge["from"], edge["to"]].add(edge["selection"])
        remaining = 100_000
        for row in rows:
            results = []
            for ref in row["component_refs"]:
                details = {"component_ref": ref, "status": "other_configuration", "steps": []}
                if ref in self.runtime:
                    details["status"] = "unknown"
                if ref in packages:
                    require(ref in self.runtime and packages[ref]["purl"] == row["purl"])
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
            row["gradle_build_evidence"] = {
                "configuration": "runtimeClasspath", "instances": results,
                "reasons": self.build["reasons"], "runtime_proven": False,
            }
        self.confirm()
        return self.build
