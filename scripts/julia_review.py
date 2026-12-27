"""Trace selected Julia methods without evaluating a project or expanding macros."""
from collections import Counter, defaultdict
import hashlib
import json

from scripts import build_calls, julia_syntax
from scripts.build_calls import require
from scripts.discovery import DependencyPaths
from scripts.review_catalog import _ID, _exact, _text


VERSION = "1.13.5"
GAPS = julia_syntax.GAPS | {"uncertain_dispatch", "unresolved_call", "argument_mismatch",
                            "unverified_dependency", "unexported_call", "unverified_return", "call_depth_limit"}
_IDENTITY = {"symbol", "arity", "sha256"}


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def witness_sha256(rows):
    digest = hashlib.sha256()
    for row in rows:
        digest.update(_encode([row["purl"], row["cve"], row["component_refs"], row["julia_call_evidence"]]))
        digest.update(b"\n")
    return digest.hexdigest()


def selection_sha256(stats):
    return hashlib.sha256(_encode({k: v for k, v in stats.items() if k != "selection_sha256"})).hexdigest()


def binding(step, predecessor):
    """Bind the incoming call site without publishing unrelated private method names."""
    data = [step["symbol"], step["arity"], step["line"], step["sha256"]]
    if predecessor is not None:
        data.append(predecessor)
    return hashlib.sha256(_encode(data)).hexdigest()


def _document(doc, kind, fields):
    require(_exact(doc, {"format", "schema_version"} | fields)
            and doc["format"] == "depreach.julia." + kind
            and type(doc["schema_version"]) is int and doc["schema_version"] == 1)


class Review:
    def __init__(self, path, sources, calls, catalog, output, *, julia):
        self.julia = julia
        self.inputs = build_calls.Inputs(path.parent, output)
        doc, self.digest = self.inputs.document(catalog, 1 << 20)
        _document(doc, "review", {"entry", "targets", "julia_build_sha256", "calls_sha256"})
        capture, self.calls_digest = self.inputs.document(calls)
        _document(capture, "calls", {"julia_version", "units"})
        require(doc["julia_build_sha256"] == julia.build["build_sha256"] and doc["calls_sha256"] == self.calls_digest
                and capture["julia_version"] == julia.julia_version == VERSION)
        paths = DependencyPaths(julia.bom, provider="julia")
        self.refs = {c["purl"]: ref for ref, c in paths.components.items() if ref in paths.previous}
        self.modules, self.units = {}, {}
        self.definitions = defaultdict(list)
        self._load(sources, capture["units"], paths)
        require(_exact(doc["entry"], _IDENTITY))
        self.entry = self._identity(None, doc["entry"])
        require(self._unique(self.entry))
        self.targets = defaultdict(list)
        self.used = set()
        targets = doc["targets"]
        require(type(targets) is list and 1 <= len(targets) <= 256)
        for target in targets:
            require(_exact(target, _IDENTITY | {"purl", "advisory"})
                    and _text(target["advisory"], 192, _ID) and _text(target["purl"], 1024)
                    and target["purl"] in self.refs)
            key = self._identity(self.refs[target["purl"]], target)
            require(key[1] in self.modules[key[0]].exports)
            methods = self.targets[target["purl"], target["advisory"]]
            require(key not in methods)
            methods.append(key)
        self.graph = self._link(paths)
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)
        for key, incoming in self.previous.items():
            before = self._step(*incoming) if incoming[0] is not None else None
            self.units[key[0]]["visited_bindings"].append(binding(self._step(key, None), before))
        self.confirm()

    def _identity(self, ref, item):
        key = ref, item["symbol"], item["arity"]
        require(julia_syntax.valid_symbol(key[1]) and type(key[2]) is int and 0 <= key[2] <= 32
                and key in self.definitions and self.units[ref]["sha256"] == item["sha256"])
        return key

    def _unique(self, key):
        methods = self.definitions[key]
        return len(methods) == 1 and not methods[0].typed

    def _load(self, directory, units, paths):
        require(type(units) is list and 2 <= len(units) <= 128)
        remaining, tokens, functions = 8 << 20, 100_000, 20_000
        names = set()
        packages = {c["name"] for c in paths.components.values()}
        for unit in units:
            require(_exact(unit, {"file", "sha256", "tokens", "purl"}))
            name, purl, stream = unit["file"], unit["purl"], unit["tokens"]
            require(_text(name, 66) and name.endswith(".jl") and julia_syntax.valid_module(name[:-3])
                    and name.casefold() not in names and type(stream) is list and 0 < len(stream) <= tokens
                    and (purl is None or _text(purl, 1024) and purl in self.refs))
            ref = self.refs.get(purl)
            require(ref not in self.modules)
            raw, digest = self.inputs.capture(directory / name, min(1 << 20, remaining))
            require(digest == unit["sha256"])
            module = julia_syntax.parse(raw, stream)
            require(name == module.name + ".jl" and 1 <= len(module.functions) <= functions
                    and (module.name not in packages if ref is None else paths.components[ref]["name"] == module.name))
            names.add(name.casefold())
            remaining -= len(raw)
            tokens -= len(stream)
            functions -= len(module.functions)
            self.modules[ref] = module
            self.units[ref] = {"module": module.name, "component_ref": ref, "sha256": digest,
                               "lines": raw.count(b"\n") + 1, "functions": len(module.functions),
                               "exports": sorted(module.exports), "visited_bindings": []}
            for definition in module.functions:
                self.definitions[ref, definition.symbol, len(definition.formals)].append(definition)
        require(None in self.modules and all(sum(not d.typed for d in group) <= 1
                                             for group in self.definitions.values()))

    def _link(self, paths):
        packages = {m.name: ref for ref, m in self.modules.items() if ref is not None}
        symbols = {(ref, symbol) for ref, symbol, _ in self.definitions}
        graph = {}
        for key, group in self.definitions.items():
            ref = key[0]
            if not self._unique(key):
                graph[key] = {"calls": [], "gaps": ["uncertain_dispatch"]}
                continue
            definition, = group
            calls, gaps = [], list(definition.gaps)
            for site in definition.calls:
                owner = packages.get(site.package) if site.package else ref
                target = owner, site.symbol, site.arity
                if site.package and (not owner or site.package not in self.modules[ref].imports
                                     or (ref or paths.root) not in paths.parents[owner]):
                    gaps.append("unverified_dependency")
                elif target not in self.definitions:
                    gaps.append("argument_mismatch" if target[:2] in symbols else "unresolved_call")
                elif site.package and site.symbol not in self.modules[owner].exports:
                    gaps.append("unexported_call")
                elif not self._unique(target):
                    gaps.append("uncertain_dispatch")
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
        ref, symbol, arity = key
        definition, = self.definitions[key]
        unit = self.units[ref]
        return {"component_ref": ref, "module": unit["module"], "symbol": symbol, "arity": arity,
                "sha256": unit["sha256"], "line": definition.line, "call_line": site.line if site else None,
                "namespace": site.package if site else None}

    def _assess(self, row):
        match = build_calls.match(row, self.targets, self.used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_julia_target"], reviewed=False)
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
        self.julia.inputs.confirm()
        self.inputs.confirm()

    def attach(self, inventory, rows, paths):
        build = self.julia.build
        require(inventory["provider"] == "julia" and inventory["input_sha256"] == build["manifest_sha256"]
                and inventory["manifest_sha256"] == build["project_sha256"]
                and all(ref in paths.previous and paths.components[ref]["purl"] == purl
                        for purl, ref in self.refs.items()))
        counts = Counter()
        for row in rows:
            proof = self._assess(row)
            row["julia_call_evidence"] = proof
            counts[proof["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["julia_call_evidence"]["reasons"] for row in rows)
        stats = {"status": "incomplete" if incomplete else "analyzed", "scope": "julia_module_static_v1",
                 "review_sha256": self.digest, "julia_version": VERSION, "manifest_sha256": build["manifest_sha256"],
                 "julia_build_sha256": build["build_sha256"], "calls_sha256": self.calls_digest,
                 "entry": self._step(self.entry, None), "units": sorted(self.units.values(), key=lambda u: u["module"]),
                 "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                 "unmatched_reviews": len(self.targets) - len(self.used), "runtime_proven": False,
                 "witness_sha256": witness_sha256(rows)}
        stats["selection_sha256"] = selection_sha256(stats)
        return stats
