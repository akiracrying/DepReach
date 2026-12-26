"""Bind a trusted, typed Go capture to an independent version-specific review."""
from collections import Counter, defaultdict

from scripts import build_calls, go_capture
from scripts.build_calls import require


class Review:
    def __init__(self, path, calls_path, catalog, output):
        self.inputs = build_calls.Inputs(path.parent, output)
        raw, self.input_sha256 = self.inputs.capture(path, inventory=True)
        calls, self.calls_sha256 = self.inputs.document(calls_path)
        review, self.review_sha256 = self.inputs.document(catalog, 1024 * 1024)
        self.graph = go_capture.validate(raw, calls, review, self.calls_sha256)
        self.targets = defaultdict(list)
        for t in self.graph["targets"]:
            self.targets[t["purl"], t["advisory"]].append(t)
        self.used = set()
        self.previous, self.gaps = build_calls.walk((self.graph["entry"], "main"), self._outgoing)

    def _outgoing(self, key):
        node = self.graph["functions"][key]
        return sorted(((s["package"], s["symbol"]), s["line"]) for s in node["calls"]), node["gaps"]

    def _step(self, key, site):
        node = self.graph["functions"][key]
        return {"package": key[0], "symbol": key[1], "line": node["line"], "call_line": site,
                "sha256": self.graph["sources"][key[0], node["file"]]}

    def _assess(self, row):
        keys = {(row["purl"], name) for name in {row["cve"], *row.get("aliases", [])}}
        matched = keys.intersection(self.targets)
        if not matched:
            return build_calls.evidence([], ["no_reviewed_go_target"], reviewed=False)
        require(len(matched) == 1 and not self.used.intersection(matched))
        self.used.update(matched)
        key, = matched
        connected = {p["component_ref"] for p in row["dependency_paths"]
                     if p["status"] == "resolved" and not p.get("truncated") and p["steps"]
                     and p["steps"][-1]["to"] == p["component_ref"]
                     and p["steps"][-1]["purl"] == row["purl"]}
        witnesses = []
        reasons = set(self.gaps)
        scope = row.get("go_package_evidence")
        for t in self.targets[key]:
            ref = "go-import:" + t["package"]
            require(ref in row["component_refs"] and ref in connected)
            if scope and scope["complete"]:
                require(ref in scope["imported_refs"])
            target = t["package"], t["symbol"]
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                continue
            steps = [self._step(node, site) for node, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": t["advisory"], "component_ref": ref, "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def attach(self, inventory, rows):
        require(inventory["provider"] == "go-list" and inventory["completeness"] == "complete"
                and inventory["input_sha256"] == self.input_sha256)
        counts = Counter()
        for row in rows:
            data = self._assess(row)
            row["go_call_evidence"] = data
            counts[data["status"]] += 1
        self.inputs.confirm()
        incomplete = self.gaps or counts["unsupported"] or any(
            row["go_call_evidence"]["reasons"] for row in rows)
        return {"status": "incomplete" if incomplete else "analyzed", "scope": "go_main_static_v1",
                "entry": self.graph["entry"], "build": self.graph["build"],
                "calls_sha256": self.calls_sha256, "review_sha256": self.review_sha256,
                "targets": len(self.graph["targets"]), "unmatched_reviews": len(self.targets) - len(self.used),
                "counts": dict(counts), "functions": len(self.graph["functions"]),
                "visited": len(self.previous), "reasons": sorted(self.gaps), "runtime_proven": False}
