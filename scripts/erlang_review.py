"""Follow exact Erlang or Elixir calls across approved BEAM modules without invoking an Erlang VM."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import PureWindowsPath

from scripts import beam_file, build_calls
from scripts.build_calls import require
from scripts.review_catalog import _ID, _SHA, _exact, _text


_MFA = {"module", "function", "arity"}
_FIELDS = {"format", "schema_version", "otp", "lock_sha256", "entry", "modules", "targets"}
_LOCAL = {"call", "call_only", "call_last"}


def valid_module(name, *, elixir=False):
    if elixir:
        return beam_file.elixir_module(name)
    return (beam_file.valid_atom(name) and name != "erlang" and len(name) <= 250
            and not PureWindowsPath(name + ".beam").is_reserved())


def identity(data, *, elixir=False):
    module, function, arity = data["module"], data["function"], data["arity"]
    valid = beam_file.elixir_function(function) if elixir else beam_file.valid_atom(function)
    require(valid_module(module, elixir=elixir) and valid and function != "module_info"
            and type(arity) is int and 0 <= arity <= 255)
    return module, function, arity


def witness_sha256(rows, *, elixir=False):
    """Keep ordered observations bound to their package instances."""
    field = "elixir_call_evidence" if elixir else "erlang_call_evidence"
    digest = hashlib.sha256(b"[")
    for index, row in enumerate(rows):
        if index:
            digest.update(b",")
        value = [row["purl"], row["cve"], row["component_refs"], row[field]]
        digest.update(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())
    digest.update(b"]")
    return digest.hexdigest()


class Review:
    def __init__(self, path, beams, catalog, output, *, rebar=None, mix=None):
        require((rebar is None) != (mix is None))
        self.selection = mix if mix is not None else rebar
        self.elixir = mix is not None
        self.language = "elixir" if self.elixir else "erlang"
        self.field = self.language + "_call_evidence"
        self.receipt = "mix_build_sha256" if self.elixir else "rebar_build_sha256"
        self.inputs = build_calls.Inputs(path.parent, output)
        doc, self.digest = self.inputs.document(catalog, 1024 * 1024)
        build = self.selection.build
        require((build["environment"] == "prod" if self.elixir else build["graph"])
                and _exact(doc, _FIELDS | {self.receipt})
                and doc["format"] == f"depreach.{self.language}.review"
                and type(doc["schema_version"]) is int and doc["schema_version"] == 1
                and type(doc["otp"]) is int and doc["otp"] == 27
                and doc["lock_sha256"] == build["lock_sha256"]
                and doc[self.receipt] == build["build_sha256"])
        self.components = {c["bom-ref"]: c["purl"] for c in self.selection.bom["components"]}
        self.modules, self.owners, self.hashes = {}, {}, {}
        self._load(beams, doc["modules"])
        self.modules = beam_file.link(self.modules)
        self.protocols = {name for name, module in self.modules.items() if self.elixir
                          and {("__protocol__", 1), ("__impl__", 1)}.intersection(module.functions)}
        require(_exact(doc["entry"], _MFA))
        self.entry = identity(doc["entry"], elixir=self.elixir)
        start = self._function(self.entry)
        require(self.entry[0] not in self.protocols and start and start.exported and self.owners[self.entry[0]] is None)
        self.targets = defaultdict(list)
        self.used = set()
        targets = doc["targets"]
        require(type(targets) is list and 1 <= len(targets) <= 256)
        for target in targets:
            require(_exact(target, _MFA | {"purl", "app", "advisory"})
                    and _text(target["advisory"], 192, _ID) and _text(target["app"], 255))
            key = identity(target, elixir=self.elixir)
            ref = self.selection.aliases.get(target["app"])
            require(ref and self.owners.get(key[0]) == ref and self._function(key) and key[0] not in self.protocols
                    and self.components[ref] == target["purl"])
            methods = self.targets[target["purl"], target["advisory"]]
            require(key not in methods)
            methods.append(key)
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)
        self.confirm()

    def _load(self, directory, entries):
        require(type(entries) is list and 2 <= len(entries) <= 256)
        names, digests = set(), set()
        remaining, functions, calls, units = 64 << 20, 0, 0, 0
        for item in entries:
            require(_exact(item, {"module", "app", "sha256"}))
            name, app, digest = item["module"], item["app"], item["sha256"]
            require(valid_module(name, elixir=self.elixir) and name.casefold() not in names and _text(digest, 64, _SHA)
                    and digest not in digests and (app is None or _text(app, 255) and app in self.selection.aliases))
            raw, actual = self.inputs.capture(directory / (name + ".beam"), min(4 << 20, remaining))
            require(actual == digest)
            module = beam_file.read(raw, elixir=True) if self.elixir else beam_file.read(raw)
            require(module.name == name)
            remaining -= len(raw)
            functions += len(module.functions)
            calls += sum(len(function.calls) for function in module.functions.values())
            units += module.units
            require(functions <= 20_000 and calls <= 100_000 and units <= 500_000)
            names.add(name.casefold())
            digests.add(digest)
            self.modules[name] = module
            self.hashes[name] = digest
            self.owners[name] = self.selection.aliases.get(app)

    def _function(self, key):
        module = self.modules.get(key[0])
        return module.functions.get(key[1:]) if module else None

    def _outgoing(self, key):
        function = self._function(key)
        edges, gaps = [], set(function.gaps)
        for call in function.calls:
            target = call.module, call.function, call.arity
            declared = self._function(target)
            if call.module in self.protocols:
                gaps.add("protocol_dispatch")
            elif self.elixir and not beam_file.elixir_function(call.function):
                gaps.add("generated_function")
            elif not declared or call.function == "module_info":
                gaps.add("unresolved_call")
            elif call.opcode not in _LOCAL and not declared.exported:
                gaps.add("unexported_call")
            else:
                edges.append((target, (call.offset, call.opcode)))
        return edges, gaps

    def _step(self, key, site):
        module, function, arity = key
        return {"module": module, "function": function, "arity": arity,
                "beam_sha256": self.hashes[module], "component_ref": self.owners[module],
                "offset": site[0] if site else None, "opcode": site[1] if site else None}

    def _assess(self, row):
        key = build_calls.match(row, self.targets, self.used)
        if not key:
            return build_calls.evidence([], [f"no_reviewed_{self.language}_target"], reviewed=False)
        methods = self.targets[key]
        reviewed = {self.owners[target[0]] for target in methods}
        require(reviewed <= set(row["component_refs"]))
        witnesses, reasons = [], set(self.gaps)
        if reviewed != set(row["component_refs"]):
            reasons.add("unreviewed_instances")
        for target in methods:
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(node, site) for node, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": key[1], "component_ref": self.owners[target[0]], "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def confirm(self):
        self.selection.inputs.confirm()
        self.inputs.confirm()

    def attach(self, inventory, rows, paths):
        build = self.selection.build
        require(inventory["provider"] == ("hex" if self.elixir else "rebar")
                and inventory["input_sha256"] == build["lock_sha256"]
                and (not self.elixir or inventory["manifest_sha256"] == build["manifest_sha256"])
                and {ref: c["purl"] for ref, c in paths.components.items()} == self.components
                and self.components.keys() <= paths.previous.keys())
        counts = Counter()
        for row in rows:
            proof = self._assess(row)
            row[self.field] = proof
            counts[proof["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row[self.field]["reasons"] for row in rows)
        modules = [{"module": name, "component_ref": self.owners[name], "beam_sha256": self.hashes[name],
                    "functions": len(self.modules[name].functions)} for name in sorted(self.modules)]
        return {"status": "incomplete" if incomplete else "analyzed", "scope": self.language + "_beam_static_v1",
                "review_sha256": self.digest, "otp": 27, "lock_sha256": build["lock_sha256"],
                self.receipt: build["build_sha256"], "witness_sha256": witness_sha256(rows, elixir=self.elixir),
                "entry": dict(zip(("module", "function", "arity"), self.entry)), "modules": modules,
                "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                "unmatched_reviews": len(self.targets) - len(self.used), "runtime_proven": False}
