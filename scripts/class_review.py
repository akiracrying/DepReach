"""Join a reviewed static or singleton method path to an exact package occurrence."""
from collections import Counter

from scripts import build_calls
from scripts.build_calls import require


class MethodReview:
    def __init__(self, path, sources, catalog, output, *, language, scope, load, analyze):
        self.language = language
        self.scope = scope
        self.field = language + "_call_evidence"
        self.inputs = build_calls.Inputs(path.parent, output)
        self.review = load(self.inputs, path, catalog, sources)
        self.files = self.review["files"]
        self.methods = analyze(self.files)
        self.entry = self.review["entry"]
        self.targets = self.review["targets"]
        self.used = set()
        self._check_public(self.entry, "root")
        for (purl, _), symbols in self.targets.items():
            for symbol in symbols:
                self._check_public(symbol, purl)
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)
        self.confirm()

    def confirm(self):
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
            return build_calls.evidence([], [f"no_reviewed_{self.language}_target"], reviewed=False)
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
            witness = {"advisory": advisory, "component_ref": refs[purl], "steps": steps}
            if "references" in self.review:
                witness["reference"] = self.review["references"][purl]
            witnesses.append(witness)
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def report(self, rows, refs, **context):
        require(all(file["purl"] == "root" or file["purl"] in refs for file in self.files.values()))
        counts = Counter()
        for row in rows:
            data = self._assess(row, refs)
            row[self.field] = data
            counts[data["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row[self.field]["reasons"] for row in rows)
        return {"status": "incomplete" if incomplete else "analyzed", "scope": self.scope,
                "entry": self._step(self.entry, None), "review_sha256": self.review["review_sha256"],
                **context, "classes": len(self.files), "methods": len(self.methods),
                "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                "unmatched_reviews": len(self.targets) - len(self.used), "runtime_proven": False}
