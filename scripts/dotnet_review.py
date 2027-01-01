"""Trace selected managed calls without loading assemblies or following restore paths."""
from collections import Counter, defaultdict

from scripts import build_calls, build_paths, dotnet_capture
from scripts.build_calls import require


def _key(assembly, method):
    return assembly, method["owner"], method["name"], method["signature"]


class Review:
    def __init__(self, path, capture, catalog, output):
        self.inputs = build_calls.Inputs(path.parent, output)
        assets, self.input_sha256 = self.inputs.document(path, inventory=True)
        il, self.il_sha256 = self.inputs.document(capture)
        review, self.review_sha256 = self.inputs.document(catalog, 1024 * 1024)
        self.graph = dotnet_capture.validate(assets, il, review, input_sha256=self.input_sha256,
                                             il_sha256=self.il_sha256)
        self.target = self.graph["target"]
        self.scope = dotnet_capture.ENTRY_SCOPES[il["schema_version"]]
        self.refs = self.graph["refs"]
        assemblies = {data["sha256"]: name for name, data in self.graph["assemblies"].items()}
        self.packages = {assemblies[lib["sha256"]]: lib["purl"] for lib in review["libraries"]}
        self.targets = defaultdict(list)
        self.used = set()
        for item in self.graph["targets"]:
            method = _key(assemblies[item["sha256"]], item)
            self.targets[item["purl"], item["advisory"]].append(method)
        self.traverse(self.graph["entry"])

    def traverse(self, entry):
        """Start a new bounded traversal without changing the PE entry."""
        self.previous, self.gaps = build_calls.walk(entry, self._outgoing)

    def _outgoing(self, key):
        node = self.graph["methods"][key]
        return [(_key(c["assembly"], c), (c["offset"], c["opcode"])) for c in node["calls"]], node["gaps"]

    def _step(self, key, site):
        assembly = self.graph["assemblies"][key[0]]
        return {"owner": key[1], "name": key[2], "signature": key[3],
                "token": self.graph["methods"][key]["token"], "sha256": assembly["sha256"],
                "mvid": assembly["mvid"], "offset": site[0] if site else None, "opcode": site[1] if site else None}

    def _assess(self, row):
        key = build_calls.match(row, self.targets, self.used)
        if not key:
            return build_calls.evidence([], ["no_reviewed_dotnet_target"], reviewed=False)
        witnesses, reasons = [], set(self.gaps)
        for target in self.targets[key]:
            ref = self.refs[target[0]]
            require(ref in row["component_refs"])
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(node, site) for node, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": key[1], "component_ref": ref, "target": self.target, "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def confirm(self):
        self.inputs.confirm()

    def attach(self, inventory, rows, paths):
        require(inventory["provider"] == "nuget-assets" and inventory["input_sha256"] == self.input_sha256
                and inventory["completeness"] == "complete")
        for assembly, purl in self.packages.items():
            ref = self.refs[assembly]
            require(paths.components[ref]["purl"] == purl)
            context = build_paths._context(paths.path(ref), purl, "target")
            require(context["target"] == self.target)
        counts = Counter()
        for row in rows:
            data = self._assess(row)
            row["dotnet_call_evidence"] = dict(data, target=self.target)
            counts[data["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["dotnet_call_evidence"]["reasons"] for row in rows)
        return {"status": "incomplete" if incomplete else "analyzed", "scope": self.scope,
                "target": self.target, "entry": self._step(self.graph["entry"], None),
                "il_sha256": self.il_sha256, "review_sha256": self.review_sha256,
                "assemblies": len(self.graph["assemblies"]), "methods": len(self.graph["methods"]),
                "visited": len(self.previous), "counts": dict(counts),
                "unmatched_reviews": len(self.targets) - len(self.used), "reasons": sorted(self.gaps),
                "runtime_proven": False}
