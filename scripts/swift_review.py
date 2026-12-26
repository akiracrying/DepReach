"""Bind approved Swift SIL definitions to exact SwiftPM checkouts before following calls."""
from collections import Counter, defaultdict
from pathlib import PureWindowsPath
import re

from scripts import build_calls, swift_sil
from scripts.build_calls import require
from scripts.polyglot import _ROOT
from scripts.review_catalog import _ID, _SHA, _exact, _text


_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]*\.sil")
_REVISION = re.compile(r"[0-9a-f]{40}")


def _identity(item):
    module, symbol = item["module"], item["symbol"]
    require(_text(module, 128, _MODULE) and _text(symbol, 1024)
            and (symbol == "main" or swift_sil.owns(module, symbol)))
    return module, symbol


class Review:
    def __init__(self, path, sil, catalog, output, *, swift):
        self.swift = swift
        self.build_sha256 = swift.build["build_sha256"]
        self.inputs = build_calls.Inputs(path.parent, output)
        _, digest = self.inputs.capture(path, inventory=True)
        doc, self.review_sha256 = self.inputs.document(catalog, 1 << 20)
        require(digest == swift.digest
                and _exact(doc, {"format", "schema_version", "swift_build_sha256", "entry", "modules", "targets"})
                and doc["format"] == "depreach.swift.review"
                and type(doc["schema_version"]) is int and doc["schema_version"] == 1
                and doc["swift_build_sha256"] == self.build_sha256
                and _exact(doc["entry"], {"module", "symbol"}))
        self.root, self.entry = _identity(doc["entry"])
        self.modules, self.owners, self.functions = {}, {}, {}
        self._load(sil, doc["modules"])
        require(self.owners.get(self.entry) == self.root)
        self.targets = defaultdict(list)
        items = doc["targets"]
        require(type(items) is list and 1 <= len(items) <= 256)
        for item in items:
            require(_exact(item, {"module", "symbol", "advisory", "purl"})
                    and _text(item["advisory"], 192, _ID) and _text(item["purl"], 1024))
            module, symbol = _identity(item)
            require(self.owners.get(symbol) == module and self.modules[module]["purl"] == item["purl"])
            group = self.targets[item["purl"], item["advisory"]]
            require(symbol not in group)
            group.append(symbol)
        self.used = set()
        self.confirm()

    def _load(self, sil, modules):
        require(type(modules) is list and 2 <= len(modules) <= 128)
        filenames, names, digests, signatures = set(), set(), set(), {}
        remaining, calls = 64 << 20, 0
        for item in modules:
            require(_exact(item, {"module", "file", "sha256", "purl", "revision"}))
            name, filename = item["module"], item["file"]
            require(_text(name, 128, _MODULE) and name.lower() not in names
                    and _text(filename, 180, _FILE) and filename.lower() not in filenames
                    and not PureWindowsPath(filename).is_reserved()
                    and _text(item["sha256"], 64, _SHA) and item["sha256"] not in digests)
            if name == self.root:
                require(item["purl"] is None and item["revision"] is None)
            else:
                require(_text(item["purl"], 1024) and _text(item["revision"], 40, _REVISION))
            raw, digest = self.inputs.capture(sil / filename, min(16 << 20, remaining))
            require(digest == item["sha256"])
            remaining -= len(raw)
            names.add(name.lower())
            filenames.add(filename.lower())
            digests.add(digest)
            definitions = swift_sil.read(raw, name, signatures=signatures)
            require(definitions and len(self.functions) + len(definitions) <= 50_000)
            self.modules[name] = item
            for symbol, node in definitions.items():
                require(symbol not in self.owners and (name == self.root if symbol == "main"
                                                       else swift_sil.owns(name, symbol)))
                calls += len(node["calls"])
                require(calls <= 100_000)
                self.owners[symbol] = name
                self.functions[symbol] = node

    def confirm(self):
        self.inputs.confirm()
        self.swift.confirm()
        require(self.swift.build["build_sha256"] == self.build_sha256)

    def _bind(self, inventory, paths):
        build = self.swift.build
        require(inventory["provider"] == "swift" and inventory["include_dev"] is True
                and inventory["input_sha256"] == self.swift.digest == build["lock_sha256"])
        packages = {}
        for package in build["packages"]:
            purl = package["purl"]
            require(purl not in packages and paths.components[package["ref"]]["purl"] == purl)
            packages[purl] = package
        refs = {self.root: _ROOT}
        for name, item in self.modules.items():
            if name != self.root:
                package = packages.get(item["purl"])
                require(package and package["revision"] == item["revision"])
                refs[name] = package["ref"]
        edges = {(edge["from"], edge["to"]) for edge in build["edges"]}
        # Check every modeled hop, including disconnected code. A second parent
        # of the same version cannot authorize a call across a missing edge.
        for symbol, node in self.functions.items():
            parent = refs[self.owners[symbol]]
            cutoff = None
            for i, (target, _) in enumerate(node["calls"]):
                if target not in self.owners:
                    if cutoff is None:
                        cutoff = i
                    continue
                child = refs[self.owners[target]]
                require(parent == child or (parent, child) in edges)
            if cutoff is not None:
                node["calls"] = node["calls"][:cutoff]
                node["gaps"] = ["swift_unselected_function"]
        return packages

    def _outgoing(self, symbol):
        node = self.functions[symbol]
        return node["calls"], node["gaps"]

    def _step(self, symbol, site):
        item = self.modules[self.owners[symbol]]
        return {"module": item["module"], "symbol": symbol, "purl": item["purl"], "sha256": item["sha256"],
                "line": self.functions[symbol]["line"], "call_line": site}

    def _assess(self, row, packages):
        match = build_calls.match(row, self.targets, self.used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_swift_target"], reviewed=False)
        package = packages[match[0]]
        require(row["component_refs"] == [package["ref"]])
        witnesses, reasons = [], set(self.gaps)
        for target in self.targets[match]:
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(node, site) for node, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": match[1], "component_ref": package["ref"],
                              "revision": package["revision"], "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def attach(self, inventory, rows, paths):
        packages = self._bind(inventory, paths)
        build_calls.bound_continuations(self.functions, "swift_return_unverified")
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)
        counts = Counter()
        for row in rows:
            evidence = self._assess(row, packages)
            row["swift_call_evidence"] = evidence
            counts[evidence["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["swift_call_evidence"]["reasons"] for row in rows)
        return {"scope": "swift_sil_static_v1", "status": "incomplete" if incomplete else "analyzed",
                "swift_build_sha256": self.build_sha256, "review_sha256": self.review_sha256,
                "entry_sha256": self.modules[self.root]["sha256"], "modules": len(self.modules),
                "functions": len(self.functions), "visited": len(self.previous), "counts": dict(counts),
                "targets": sum(map(len, self.targets.values())), "unmatched_reviews": len(self.targets) - len(self.used),
                "reasons": sorted(self.gaps), "runtime_proven": False}
