"""Bind Dart analyzer calls to one approved Pub build and a separate target catalog."""
from collections import Counter, defaultdict

from scripts import build_calls, dart_units
from scripts.build_calls import require
from scripts.polyglot import _ROOT
from scripts.review_catalog import _ID, _SHA, _exact, _text


def _entry(capture, review, build_digest, calls_digest):
    common = {"format", "schema_version", "entry", "pub_build_sha256"}
    require(_exact(capture, common | {"sdk", "analyzer", "units"})
            and _exact(review, common | {"calls_sha256", "targets"}))
    for doc, kind in ((capture, "calls"), (review, "review")):
        require(doc["format"] == "depreach.dart." + kind and type(doc["schema_version"]) is int
                and doc["schema_version"] == 1 and doc["pub_build_sha256"] == build_digest)
    entry = dart_units.location(capture["entry"])
    require(capture["sdk"] == "3.14.5" and capture["analyzer"] == "14.8.0"
            and review["calls_sha256"] == calls_digest and dart_units.location(review["entry"]) == entry)
    return entry


def _targets(items, functions):
    require(type(items) is list and 1 <= len(items) <= 256)
    targets = defaultdict(list)
    for item in items:
        require(_exact(item, {"uri", "offset", "purl", "symbol", "advisory", "sha256"})
                and _text(item["advisory"], 192, _ID) and _text(item["purl"], 1024))
        key = dart_units.location({"uri": item["uri"], "offset": item["offset"]})
        require(key in functions and all(item[k] == functions[key]["step"][k] for k in ("symbol", "purl", "sha256")))
        group = targets[item["purl"], item["advisory"]]
        require(key not in group)
        group.append(key)
    return targets


class Review:
    def __init__(self, path, calls, catalog, sources, output, *, pub):
        self.pub = pub
        self.build_sha256 = pub.build["build_sha256"]
        self.inputs = build_calls.Inputs(path.parent, output)
        _, digest = self.inputs.capture(path, inventory=True)
        require(digest == pub.digest)
        capture, self.calls_sha256 = self.inputs.document(calls)
        review, self.review_sha256 = self.inputs.document(catalog, 1 << 20)
        self.entry = _entry(capture, review, self.build_sha256, self.calls_sha256)
        self.sdk, self.analyzer = capture["sdk"], capture["analyzer"]
        self.packages, self.functions = dart_units.read(
            self.inputs, sources, capture["units"], self.entry, pub.manifest["name"])
        self.targets = _targets(review["targets"], self.functions)
        self.used = set()
        self.confirm()

    def confirm(self):
        self.inputs.confirm()
        self.pub.confirm()
        require(self.pub.build["build_sha256"] == self.build_sha256)

    def _bind(self, inventory, paths):
        build = self.pub.build
        require(inventory["provider"] == "pub" and inventory["include_dev"] is True
                and inventory["input_sha256"] == self.pub.digest == build["lock_sha256"]
                and build["sdks"] == [{"name": "Dart", "version": self.sdk}])
        # The producer pins the default public registry even for unselected packages.
        eligible = set()
        for name, row in self.pub.lock["packages"].items():
            require(row["source"] == "hosted" and row["description"]["url"] == "https://pub.dev"
                    and _text(row["description"].get("sha256"), 64, _SHA))
            if row["dependency"] != "direct dev":
                eligible.add(name)
        refs = {None: _ROOT}
        for item in build["packages"]:
            if "main" in item["scopes"]:
                ref, purl = item["ref"], item["purl"]
                if paths.components[ref]["name"] not in eligible:
                    continue
                require(purl not in refs and paths.components[ref]["purl"] == purl)
                refs[purl] = ref
        require(set(self.packages.values()) <= refs.keys())
        edges = {(e["from"], e["to"]) for e in build["edges"] if e["kind"] in ("main", "dependency")}
        # Check even unreachable and uncertain continuations before bounding the traversal.
        for (uri, _), node in self.functions.items():
            parent = refs[self.packages[uri]]
            for (target, _), _site in node["calls"]:
                child = refs[self.packages[target]]
                require(parent == child or (parent, child) in edges)
        return refs

    def _outgoing(self, key):
        node = self.functions[key]
        return node["calls"], node["gaps"]

    def _step(self, key, site):
        line, offset = site or (None, None)
        return dict(self.functions[key]["step"], call_line=line, call_offset=offset)

    def _assess(self, row, refs):
        match = build_calls.match(row, self.targets, self.used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_dart_target"], reviewed=False)
        ref = refs[match[0]]
        require(row["component_refs"] == [ref])
        witnesses, reasons = [], set(self.gaps)
        for key in self.targets[match]:
            if key not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(node, site) for node, site in build_calls.trace(self.previous, key)]
            witnesses.append({"advisory": match[1], "component_ref": ref, "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def attach(self, inventory, rows, paths):
        refs = self._bind(inventory, paths)
        build_calls.bound_continuations(self.functions, "dart_return_unverified")
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)
        counts = Counter()
        for row in rows:
            evidence = self._assess(row, refs)
            row["dart_call_evidence"] = evidence
            counts[evidence["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["dart_call_evidence"]["reasons"] for row in rows)
        return {"scope": "dart_main_static_v1", "status": "incomplete" if incomplete else "analyzed",
                "sdk": self.sdk, "analyzer": self.analyzer, "pub_build_sha256": self.build_sha256,
                "entry_sha256": self.functions[self.entry]["step"]["sha256"], "calls_sha256": self.calls_sha256,
                "review_sha256": self.review_sha256, "units": len(self.packages), "functions": len(self.functions),
                "targets": sum(map(len, self.targets.values())), "unmatched_reviews": len(self.targets) - len(self.used),
                "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                "runtime_proven": False}
