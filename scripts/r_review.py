"""Follow reviewed R namespace calls without evaluating source or loading libraries."""
from collections import Counter, defaultdict
import hashlib
import json
import re

from scripts import build_calls, r_syntax, renv_lock
from scripts.build_calls import require
from scripts.discovery import DependencyPaths
from scripts.review_catalog import _ID, _exact, _text


_FILE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,62}\.R")
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\.R", re.I | re.ASCII)
_BASE = {"base", "compiler", "datasets", "graphics", "grDevices", "grid", "methods", "parallel",
         "splines", "stats", "stats4", "tcltk", "tools", "utils"}
GAPS = r_syntax.GAPS | {"unresolved_call", "unexported_call", "unverified_return", "argument_mismatch",
                        "unverified_dependency", "call_depth_limit"}


def valid_version(value):
    return type(value) is str and re.fullmatch(r"4\.5\.(?:0|[1-9][0-9]?)", value) is not None


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def witness_sha256(rows):
    digest = hashlib.sha256(b"[")
    for index, row in enumerate(rows):
        if index:
            digest.update(b",")
        digest.update(_encode([row["purl"], row["cve"], row["component_refs"], row["r_call_evidence"]]))
    digest.update(b"]")
    return digest.hexdigest()


def selection_sha256(stats):
    """Check consistency of the saved selection independently of the finding order."""
    return hashlib.sha256(_encode({k: v for k, v in stats.items() if k != "selection_sha256"})).hexdigest()


def _check_document(doc, kind, fields):
    require(_exact(doc, {"format", "schema_version"} | fields)
            and doc["format"] == "depreach.r." + kind
            and type(doc["schema_version"]) is int and doc["schema_version"] == 1)


class Review:
    def __init__(self, path, sources, calls, catalog, output, *, renv):
        self.renv = renv
        self.inputs = build_calls.Inputs(path.parent, output)
        doc, self.digest = self.inputs.document(catalog, 1 << 20)
        _check_document(doc, "review", {"entry", "targets", "renv_build_sha256", "calls_sha256"})
        capture, self.calls_digest = self.inputs.document(calls)
        _check_document(capture, "calls", {"r_version", "units"})
        require(doc["renv_build_sha256"] == renv.build["build_sha256"] and doc["calls_sha256"] == self.calls_digest
                and valid_version(renv.r_version) and capture["r_version"] == renv.r_version)
        paths = DependencyPaths(renv.bom, provider="renv")
        self.refs = {c["purl"]: ref for ref, c in paths.components.items()
                     if ref in paths.previous and c["name"] not in _BASE}
        self.refs[None] = None
        self.functions, self.sources, self.units = {}, {}, {}
        self.exports = set()
        self._load(sources, capture["units"])
        for ref in {unit["component_ref"] for unit in self.units.values()} - {None}:
            package = renv.packages[paths.components[ref]["name"]]
            require(renv_lock.supports_runtime(package, renv.r_version))
        entry = doc["entry"]
        require(_exact(entry, {"symbol", "sha256"}) and r_syntax.valid_symbol(entry["symbol"]))
        self.entry = None, entry["symbol"]
        require(self.entry in self.functions and self.sources[self.entry] == entry["sha256"])
        self.targets = defaultdict(list)
        self.used = set()
        self._targets(doc["targets"])
        self.graph = self._link(paths)
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)
        self.confirm()

    def _load(self, directory, units):
        require(type(units) is list and 2 <= len(units) <= 128)
        remaining, tokens = 8 << 20, 100_000
        names = set()
        for item in units:
            require(_exact(item, {"file", "sha256", "tokens", "purl", "exports"}))
            name, purl, exports = item["file"], item["purl"], item["exports"]
            require(_text(name, 65, _FILE) and not _DEVICE.fullmatch(name) and name.casefold() not in names
                    and (purl is None or _text(purl, 1024) and purl in self.refs)
                    and type(exports) is list and (purl or not exports)
                    and all(r_syntax.valid_symbol(symbol) for symbol in exports) and exports == sorted(set(exports))
                    and type(item["tokens"]) is list and 0 < len(item["tokens"]) <= tokens)
            tokens -= len(item["tokens"])
            names.add(name.casefold())
            raw, digest = self.inputs.capture(directory / name, min(remaining, 1 << 20))
            require(digest == item["sha256"] and digest not in self.units)
            remaining -= len(raw)
            functions = r_syntax.parse(raw, item["tokens"])
            require(functions and len(self.functions) + len(functions) <= 20_000
                    and set(exports) <= functions.keys())
            ref = self.refs[purl]
            self.units[digest] = {"sha256": digest, "component_ref": ref, "functions": len(functions),
                                  "lines": raw.count(b"\n") + 1, "exports": exports}
            self.exports.update((ref, symbol) for symbol in exports)
            for symbol, definition in functions.items():
                key = ref, symbol
                require(key not in self.functions)
                self.functions[key] = definition
                self.sources[key] = digest

    def _targets(self, targets):
        require(type(targets) is list and 1 <= len(targets) <= 256)
        for target in targets:
            require(_exact(target, {"purl", "advisory", "symbol", "sha256"})
                    and _text(target["advisory"], 192, _ID) and _text(target["purl"], 1024)
                    and target["purl"] in self.refs and r_syntax.valid_symbol(target["symbol"]))
            key = self.refs[target["purl"]], target["symbol"]
            require(key in self.exports and target["sha256"] == self.sources[key])
            selected = self.targets[target["purl"], target["advisory"]]
            require(key not in selected)
            selected.append(key)

    def _link(self, paths):
        packages = {c["name"]: ref for ref, c in paths.components.items() if c["purl"] in self.refs}
        graph = {}
        for key, definition in self.functions.items():
            ref, _ = key
            calls, gaps = [], list(definition.gaps)
            for site in definition.calls:
                owner = packages.get(site.package) if site.package else ref
                target = owner, site.symbol
                if site.package and (not owner or (ref != owner and (ref or paths.root) not in paths.parents[owner])):
                    gaps.append("unverified_dependency")
                elif target not in self.functions:
                    gaps.append("unresolved_call")
                elif site.package and target not in self.exports:
                    gaps.append("unexported_call")
                elif len(self.functions[target].formals) != site.arity:
                    gaps.append("argument_mismatch")
                else:
                    calls.append((target, site))
                    continue
                break
            graph[key] = {"calls": calls, "gaps": gaps}
        build_calls.bound_continuations(graph, "unverified_return")
        return graph

    def _outgoing(self, key):
        return self.graph[key]["calls"], self.graph[key]["gaps"]

    def _step(self, key, site):
        return {"component_ref": key[0], "symbol": key[1], "sha256": self.sources[key],
                "line": self.functions[key].line, "call_line": site.line if site else None,
                "namespace": site.package if site else None}

    def _assess(self, row):
        match = build_calls.match(row, self.targets, self.used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_r_target"], reviewed=False)
        require(row["component_refs"] == [self.refs[row["purl"]]])
        witnesses, reasons = [], set(self.gaps)
        for target in self.targets[match]:
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(key, site) for key, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": match[1], "component_ref": target[0], "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def confirm(self):
        self.renv.inputs.confirm()
        self.inputs.confirm()

    def attach(self, inventory, rows, paths):
        build = self.renv.build
        require(inventory["provider"] == "renv" and inventory["input_sha256"] == build["lock_sha256"]
                and all(ref in paths.previous and paths.components[ref]["purl"] == purl
                        for purl, ref in self.refs.items() if ref is not None))
        counts = Counter()
        for row in rows:
            proof = self._assess(row)
            row["r_call_evidence"] = proof
            counts[proof["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["r_call_evidence"]["reasons"] for row in rows)
        stats = {"status": "incomplete" if incomplete else "analyzed", "scope": "r_namespace_static_v1",
                 "runtime_proven": False, "review_sha256": self.digest, "calls_sha256": self.calls_digest,
                 "lock_sha256": build["lock_sha256"], "renv_build_sha256": build["build_sha256"],
                 "r_version": self.renv.r_version, "witness_sha256": witness_sha256(rows),
                 "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                 "unmatched_reviews": len(self.targets) - len(self.used),
                 "entry": {"symbol": self.entry[1], "sha256": self.sources[self.entry],
                           "line": self.functions[self.entry].line},
                 "units": [self.units[k] for k in sorted(self.units)]}
        stats["selection_sha256"] = selection_sha256(stats)
        return stats
