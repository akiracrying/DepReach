"""Bind reviewed PHP calls to runtime Composer components and exact revisions."""
from collections import Counter

from scripts import build_calls, php_calls, php_inputs
from scripts.build_calls import require


class Review:
    def __init__(self, path, sources, catalog, output):
        self.inputs = build_calls.Inputs(path.parent, output)
        self.review = php_inputs.load(self.inputs, path, catalog, sources)
        self.files = self.review["files"]
        self.methods = php_calls.analyze(self.files)
        self.entry = self.review["entry"]
        self.targets = self.review["targets"]
        self.used = set()
        self._check_public(self.entry, "root")
        for (purl, _), symbols in self.targets.items():
            for symbol in symbols:
                self._check_public(symbol, purl)
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)
        self.inputs.confirm()

    def _check_public(self, symbol, purl):
        method = self.methods.get(symbol)
        require(method and method["public"] and self.files[method["class"]]["purl"] == purl)

    def _outgoing(self, symbol):
        method = self.methods[symbol]
        return method["calls"], method["gaps"]

    def _step(self, symbol, site):
        method = self.methods[symbol]
        file = self.files[method["class"]]
        return {"symbol": symbol, "purl": file["purl"], "sha256": file["sha256"],
                "line": method["line"], "call_line": site}

    def _assess(self, row, refs):
        key = build_calls.match(row, self.targets, self.used)
        if not key:
            return build_calls.evidence([], ["no_reviewed_php_target"], reviewed=False)
        purl, advisory = key
        require(row["component_refs"] == [refs[purl]])
        witnesses, reasons = [], set(self.gaps)
        for symbol in self.targets[key]:
            if symbol not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(node, site) for node, site in build_calls.trace(self.previous, symbol)]
            witnesses.append({"advisory": advisory, "component_ref": refs[purl],
                              "reference": self.review["references"][purl], "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def attach(self, inventory, rows, paths):
        require(inventory["provider"] == "composer" and inventory.get("composer_graph")
                and inventory["input_sha256"] == self.review["lock_sha256"]
                and inventory["manifest_sha256"] == self.review["manifest_sha256"])
        refs = {item["purl"]: ref for ref, item in paths.components.items()
                if ref in paths.previous and any(prop["name"] == "depreach:scope" and prop["value"] == "runtime"
                                                 for prop in item["properties"])}
        require(self.review["references"].keys() <= refs.keys())
        counts = Counter()
        for row in rows:
            data = self._assess(row, refs)
            row["php_call_evidence"] = data
            counts[data["status"]] += 1
        self.inputs.confirm()
        incomplete = self.gaps or any(row["php_call_evidence"]["reasons"] for row in rows)
        return {"status": "incomplete" if incomplete else "analyzed", "scope": "php_psr4_static_v1",
                "entry": self._step(self.entry, None), "review_sha256": self.review["review_sha256"],
                "references": self.review["references"], "classes": len(self.files), "methods": len(self.methods),
                "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                "unmatched_reviews": len(self.targets) - len(self.used), "runtime_proven": False}
