"""Join a SwiftPM package tree to a reviewed lock and observed checkout revisions."""
from collections import defaultdict, deque

from scripts import swift_graph
from scripts.build_calls import Inputs, require
from scripts.polyglot import _ROOT


def _parents(graph):
    children = defaultdict(list)
    for edge in graph["edges"]:
        children[edge["from"]].append(edge["to"])
    # Edges are sorted by the selector. Retain the first shortest package path.
    previous = {}
    pending = deque([_ROOT])
    while pending:
        parent = pending.popleft()
        for child in children[parent]:
            if child not in previous:
                previous[child] = parent
                pending.append(child)
    return previous


def evidence(build, rows):
    """Derive the same bounded package paths for fresh scans and saved report checks."""
    packages = {p["ref"]: p for p in build["packages"]}
    previous = _parents(build)
    require(packages.keys() == previous.keys())
    remaining = 100_000
    for row in rows:
        ref, = row["component_refs"]
        require(packages[ref]["purl"] == row["purl"])
        steps, current = [], ref
        while current != _ROOT:
            require(len(steps) < 64 and remaining > 0)
            remaining -= 1
            steps.append(packages[current])
            current = previous[current]
        yield {"status": "selected", "component_ref": ref, "steps": steps[::-1]}


class Selection:
    def __init__(self, path, deps, approval, output):
        self.inputs = Inputs(path.parent, output)
        self.root = path.parent
        self.confirm()
        self.lock, self.digest = self.inputs.document(path, inventory=True)
        manifest, manifest_digest = self.inputs.capture(path.with_name("Package.swift"), 1 << 20, inventory=True)
        require(manifest.strip())
        self.deps, deps_digest = self.inputs.document(deps)
        build, receipt_digest = self.inputs.document(approval, 4 << 20)
        self.revisions = build.pop("revisions", None)
        require(type(self.revisions) is dict and type(build.get("schema")) is int and build == {
            "schema": 1, "lock_sha256": self.digest, "manifest_sha256": manifest_digest, "deps_sha256": deps_digest,
        })
        self.build = dict(build, build_sha256=receipt_digest)
        self.confirm()

    def confirm(self):
        # A tools-version-specific manifest can take precedence over Package.swift.
        self.inputs.confirm()
        for item in self.root.iterdir():
            name = item.name.casefold()
            require(not (name.startswith("package@swift-") and name.endswith(".swift")))

    def bind(self, bom, inventory):
        require(inventory["provider"] == "swift" and inventory["input_sha256"] == self.digest)
        self.build.update(swift_graph.select(self.lock, self.deps, self.revisions, bom))
        self.confirm()

    def attach(self, rows):
        for row, proof in zip(rows, evidence(self.build, rows), strict=True):
            row["swift_build_evidence"] = proof
        self.confirm()
        return self.build
