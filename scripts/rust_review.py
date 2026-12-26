"""Walk one approved Rust binary's normal dependencies from main."""
from collections import Counter
import hashlib

from scripts import build_calls, rust_calls, rust_inputs
from scripts.build_calls import require


_ENTRY = ("root", "main")


class Review:
    def __init__(self, selection, catalog, sources):
        self.inputs = selection.inputs
        build = selection.build
        self.build_sha256 = build["build_sha256"]
        self.target = build["target"]
        self.refs = {pkg["purl"]: pkg["ref"] for pkg in build["packages"]}
        crates, self.targets, self.review_sha256 = rust_inputs.load(self.inputs, build, catalog, sources)
        self.sources = {name: {"sha256": hashlib.sha256(crate["source"]).hexdigest(),
                               "features": sorted(crate["features"])} for name, crate in crates.items()}
        self.functions = rust_calls.analyze(crates)
        require(_ENTRY in self.functions)
        for (purl, _), names in self.targets.items():
            require(purl in self.refs and all((purl, name) in self.functions for name in names))
        self.used = set()
        self.previous, self.gaps = build_calls.walk(_ENTRY, self._outgoing)
        self.inputs.confirm()

    def _outgoing(self, key):
        node = self.functions[key]
        return node["calls"], node["gaps"]

    def _step(self, key, site):
        crate, function = key
        return {"crate": crate, "function": function, "line": self.functions[key]["line"],
                "call_line": site, "sha256": self.sources[crate]["sha256"]}

    def _assess(self, row):
        key = build_calls.match(row, self.targets, self.used)
        if not key:
            return build_calls.evidence([], ["no_reviewed_rust_target"], reviewed=False)
        purl, advisory = key
        ref = self.refs[purl]
        require(ref in row["component_refs"])
        witnesses, reasons = [], set(self.gaps)
        for function in self.targets[key]:
            target = purl, function
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(node, site) for node, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": advisory, "component_ref": ref, "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def attach(self, rows):
        counts = Counter()
        for row in rows:
            data = self._assess(row)
            row["rust_call_evidence"] = dict(data, target=self.target)
            counts[data["status"]] += 1
        self.inputs.confirm()
        incomplete = self.gaps or any(row["rust_call_evidence"]["reasons"] for row in rows)
        return {"status": "incomplete" if incomplete else "analyzed", "scope": "rust_entry_static_v1",
                "target": self.target, "entry": self._step(_ENTRY, None), "sources": self.sources,
                "build_sha256": self.build_sha256, "review_sha256": self.review_sha256,
                "functions": len(self.functions), "visited": len(self.previous), "counts": dict(counts),
                "unmatched_reviews": len(self.targets) - len(self.used), "reasons": sorted(self.gaps),
                "runtime_proven": False}
