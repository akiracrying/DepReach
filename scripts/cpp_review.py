"""Follow reviewed Clang calls in approved Linux x86-64 objects without linking or loading code."""
from collections import Counter, defaultdict
import hashlib
import json
import os
import re

from scripts import build_calls, cpp_elf, cpp_ir
from scripts.build_calls import require
from scripts.discovery import DependencyPaths, check_path
from scripts.review_catalog import _ID, _exact, _text


NAME = re.compile(r"[a-z][a-z0-9_]{0,47}")
SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])")
SCOPE = "cpp_clang_elf_static_v1"
GAPS = {"cpp_indirect_call", "cpp_unsupported_ir", "cpp_control_flow", "cpp_unresolved_symbol",
        "cpp_signature_mismatch", "cpp_unverified_dependency", "cpp_unverified_return", "call_depth_limit"}


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def binding(step, predecessor):
    return digest([{k: v for k, v in step.items() if k != "call_line"}, predecessor])


def valid_name(value):
    return _text(value, 48, NAME) and not _RESERVED.fullmatch(value)


def selected(paths, ref):
    if ref is None:
        return True
    if not _text(ref, 128) or ref not in paths.components or ref not in paths.previous:
        return False
    component = paths.components[ref]
    if paths.provider == "conan":
        return component["properties"][0]["value"] == "host"
    from scripts.vcpkg_build import details
    port = details(component)
    return port["triplet"] == "x64-linux" and bool(port["abi"])


def connected(paths, source, target):
    return source == target or (target is not None and (source or paths.root) in paths.parents[target])


def _directory(folder, names):
    check_path(folder)
    remaining = set(names)
    with os.scandir(folder) as entries:
        for entry in entries:
            require(entry.name in remaining)
            remaining.remove(entry.name)
    require(not remaining)


def _pair(ir, elf):
    """Relocations alone include address references. Require a matching compiler call."""
    require(ir and ir.keys() == elf["functions"].keys())
    sites = defaultdict(list)
    for source, target in elf["calls"]:
        sites[source].append(target)
    for symbol, definition in ir.items():
        require(definition["local"] == elf["functions"][symbol]["local"])
        known = []
        for callee, _, _ in definition["calls"]:
            if callee not in ir:
                require(callee in elf["undefined"])
            if callee not in ir or not ir[callee]["local"]:
                known.append(callee)
        # A gap can hide later calls. The prefix must still have the same
        # order and multiplicity, including recursive calls that never return.
        actual = sites[symbol]
        require(known == (actual[:len(known)] if definition["gaps"] else actual))


class Review:
    def __init__(self, selection, directory, catalog):
        self.selection = selection
        self.inputs = selection.inputs
        self.provider = selection.inventory["provider"]
        doc, self.review_digest = self.inputs.document(catalog, 1 << 20)
        require(_exact(doc, {"schema", "provider", "build_sha256", "objects", "entry", "targets"})
                and type(doc["schema"]) is int and doc["schema"] == 1 and doc["provider"] == self.provider
                and doc["build_sha256"] == selection.build["build_sha256"])
        paths = DependencyPaths(selection.bom, provider=self.provider)
        require(".." not in directory.parts and not str(directory).startswith(("//", "\\\\")))
        self.directory = directory.absolute()
        self.units, self.definitions, self.exports = {}, {}, {}
        self._objects(doc["objects"], paths)
        self._targets(doc["entry"], doc["targets"], paths)
        graph = self._link(paths)
        build_calls.bound_continuations(graph, "cpp_unverified_return")
        self.previous, self.gaps = build_calls.walk(self.entry, lambda k: (graph[k]["calls"], graph[k]["gaps"]))
        for key, (parent, site) in self.previous.items():
            before = self._step(parent, site) if parent else None
            self.units[key[0]]["visited_bindings"].append(binding(self._step(key, None), before))
        self.confirm()

    def _objects(self, records, paths):
        require(type(records) is list and 2 <= len(records) <= 128)
        self.files = set()
        remaining, calls = 32 << 20, 50_000
        digests, data_symbols = set(), set()
        for row in records:
            require(_exact(row, {"name", "component_ref", "ir_sha256", "object_sha256"}))
            name, ref = row["name"], row["component_ref"]
            require(valid_name(name) and name not in self.units and selected(paths, ref))
            if ref and self.provider == "conan":
                require(ref in self.selection.linux_x64)
            self.files.update((name + ".ll", name + ".o"))
            raw, ir_hash = self.inputs.capture(self.directory / (name + ".ll"), min(8 << 20, remaining))
            remaining -= len(raw)
            obj, elf_hash = self.inputs.capture(self.directory / (name + ".o"), min(8 << 20, remaining))
            remaining -= len(obj)
            require(ir_hash == row["ir_sha256"] and elf_hash == row["object_sha256"] and elf_hash not in digests)
            digests.add(elf_hash)
            ir, elf = cpp_ir.parse(raw), cpp_elf.parse(obj)
            _pair(ir, elf)
            require(elf["globals"].isdisjoint(self.exports) and elf["globals"].isdisjoint(data_symbols))
            data_symbols.update(elf["globals"])
            require(len(self.definitions) + len(ir) <= 10000)
            lines = raw.count(b"\n") + int(not raw.endswith(b"\n"))
            self.units[name] = dict(row, lines=lines, size=len(obj), functions=len(ir),
                                    visited_bindings=[])
            for symbol, definition in ir.items():
                calls -= len(definition["calls"])
                require(calls >= 0)
                key = name, symbol
                self.definitions[key] = dict(definition, **{k: elf["functions"][symbol][k] for k in ("offset", "size")})
                if not definition["local"]:
                    require(symbol not in self.exports and symbol not in data_symbols)
                    self.exports[symbol] = key

    def _targets(self, entry, targets, paths):
        require(_exact(entry, {"object", "symbol"}) and valid_name(entry["object"])
                and _text(entry["symbol"], 256, SYMBOL))
        self.entry = entry["object"], entry["symbol"]
        require(self.exports.get(entry["symbol"]) == self.entry and self.units[self.entry[0]]["component_ref"] is None
                and type(targets) is list and 1 <= len(targets) <= 256)
        self.targets, self.used = defaultdict(list), set()
        for row in targets:
            require(_exact(row, {"advisory", "object", "symbol", "purl"})
                    and _text(row["advisory"], 192, _ID) and _text(row["purl"], 1024)
                    and valid_name(row["object"]) and _text(row["symbol"], 256, SYMBOL))
            target = row["object"], row["symbol"]
            require(self.exports.get(target[1]) == target)
            ref = self.units[target[0]]["component_ref"]
            require(ref and paths.components[ref]["purl"] == row["purl"])
            group = self.targets[row["purl"], row["advisory"]]
            require(target not in group)
            group.append(target)

    def _link(self, paths):
        graph = {}
        for key, function in self.definitions.items():
            name, _ = key
            ref = self.units[name]["component_ref"]
            calls, gaps = [], []
            for symbol, line, signature in function["calls"]:
                target = (name, symbol)
                if target not in self.definitions:
                    target = self.exports.get(symbol)
                if target is None:
                    gaps.append("cpp_unresolved_symbol")
                elif signature != self.definitions[target]["signature"]:
                    gaps.append("cpp_signature_mismatch")
                elif not connected(paths, ref, self.units[target[0]]["component_ref"]):
                    gaps.append("cpp_unverified_dependency")
                else:
                    calls.append((target, line))
                    continue
                break
            graph[key] = {"calls": calls, "gaps": gaps or list(function["gaps"])}
        return graph

    def _step(self, key, site):
        name, symbol = key
        unit = self.units[name]
        function = self.definitions[key]
        return {"object": name, "symbol": symbol, "component_ref": unit["component_ref"],
                "ir_sha256": unit["ir_sha256"], "object_sha256": unit["object_sha256"],
                "line": function["line"], "call_line": site, "offset": function["offset"],
                "size": function["size"], "local": function["local"]}

    def _assess(self, row):
        match = build_calls.match(row, self.targets, self.used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_cpp_target"], reviewed=False)
        witnesses, reasons = [], set(self.gaps)
        for target in self.targets[match]:
            ref = self.units[target[0]]["component_ref"]
            require(ref in row["component_refs"])
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(key, site) for key, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": match[1], "component_ref": ref, "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def confirm(self):
        self.inputs.confirm()
        _directory(self.directory, self.files)

    def attach(self, inventory, rows, paths):
        require(inventory["provider"] == self.provider)
        counts = Counter()
        for row in rows:
            proof = self._assess(row)
            row["cpp_call_evidence"] = proof
            counts[proof["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["cpp_call_evidence"]["reasons"] for row in rows)
        stats = {"scope": SCOPE, "review_sha256": self.review_digest,
                 "build_selection_sha256": self.selection.build["selection_sha256"],
                 "status": "incomplete" if incomplete else "analyzed", "runtime_proven": False,
                 "entry": self._step(self.entry, None), "objects": list(self.units.values()),
                 "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                 "unmatched_reviews": len(self.targets) - len(self.used),
                 "witness_sha256": digest([row["cpp_call_evidence"] for row in rows])}
        stats["selection_sha256"] = digest(stats)
        return stats
