"""Follow named ESM calls over a separately approved Deno npm selection."""
from collections import Counter, defaultdict
from hashlib import sha256
from importlib.metadata import version
import json
import re

from scripts import build_calls, deno_esm, deno_lock
from scripts.build_calls import require
from scripts.discovery import DependencyPaths
from scripts.node_resolution import BUILTINS, PREFIX_ONLY_BUILTINS
from scripts.review_catalog import _ID, _exact, _text


SCOPE = "deno_esm_static_v1"
PARSERS = ("tree-sitter", "tree-sitter-javascript", "tree-sitter-typescript")
LINK_GAPS = {"unverified_dependency", "missing_export"}
GAPS = deno_esm.GAPS | LINK_GAPS | {"uncertain_continuation", "call_depth_limit"}
_ENTRY = (None, "@init")
_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", re.I)


def valid_file(file, *, entry):
    if (not _text(file, 512) or file.lower().endswith((".d.ts", ".d.mts"))
            or not file.endswith((".js", ".mjs", ".ts", ".mts") if entry else (".js", ".mjs"))):
        return False
    parts = file.split("/")
    return len(parts) <= 32 and all(_PART.fullmatch(p) and not _DEVICE.fullmatch(p)
                                    and not p.endswith(".") and p.lower() != "node_modules" for p in parts)


def digest(value):
    return sha256(value.encode("utf-8")).hexdigest()


def _encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def selection_sha256(stats):
    return sha256(_encode({k: v for k, v in stats.items() if k != "selection_sha256"})).hexdigest()


def witness_sha256(rows):
    result = sha256()
    for row in rows:
        result.update(_encode([row["purl"], row["cve"], row["component_refs"], row["deno_call_evidence"]]))
        result.update(b"\n")
    return result.hexdigest()


def _schema(doc, fields):
    require(_exact(doc, {"schema"} | fields) and type(doc["schema"]) is int and doc["schema"] == 1)


def _import_ref(deno, paths, parent, spec):
    if parent is None:
        if not spec.startswith("npm:"):
            return None
    else:
        owner = paths.components[parent]
        name = f'{owner["group"]}/{owner["name"]}' if "group" in owner else owner["name"]
        # Built-ins and self references can precede a lock dependency of the same name.
        if spec == name or spec in BUILTINS or spec in PREFIX_ONLY_BUILTINS or not deno_lock.valid_name(spec):
            return None
    return deno.bindings.get(parent, {}).get(spec)


def _link(deno, paths, parsed):
    """Check all static imports in the entry's load closure before following any calls."""
    resolved, pending, loaded, gaps = {}, [None], set(), set()
    while pending:
        parent = pending.pop()
        if parent in loaded:
            continue
        loaded.add(parent)
        for local, (spec, symbol) in parsed[parent]["imports"].items():
            child = _import_ref(deno, paths, parent, spec)
            if child is None or child not in parsed:
                gaps.add("unverified_dependency")
                continue
            if not parsed[child]["functions"].get(symbol, {}).get("exported"):
                gaps.add("missing_export")
                continue
            resolved[parent, local] = child, symbol
            pending.append(child)
    return resolved, loaded, gaps


def _calls(deno, paths, parsed):
    resolved, loaded, gaps = _link(deno, paths, parsed)
    if gaps:
        return {_ENTRY: (None, None)}, gaps
    graph = {}
    total = 0
    for ref, module in parsed.items():
        if ref not in loaded:
            continue
        functions = module["functions"]
        for name, body in functions.items():
            total += len(body["calls"])
            require(total <= 100_000)
            calls = []
            reasons = list(body["gaps"])
            for local, site in body["calls"]:
                callee = (ref, local) if local in functions else resolved.get((ref, local))
                if callee is None:
                    reasons.append("unsupported_expression")
                    break
                calls.append((callee, site))
            graph[ref, name] = {"calls": calls, "gaps": reasons}
    build_calls.bound_continuations(graph, "uncertain_continuation")
    return build_calls.walk(_ENTRY, lambda key: (graph[key]["calls"], graph[key]["gaps"]))


class Review:
    def __init__(self, path, sources, catalog, output, *, deno):
        self.deno = deno
        require(path.name == "deno.lock" and path.absolute() in deno.inputs.states)
        self.paths = DependencyPaths(deno.bom, provider="deno")
        self.inputs = build_calls.Inputs(path.parent, output)
        review, self.review_digest = self.inputs.document(catalog, 1 << 20)
        _schema(review, {"deno_build_sha256", "sources_sha256", "targets"})
        require(review["deno_build_sha256"] == deno.build["build_sha256"])
        data, self.sources_digest = self.inputs.document(sources)
        _schema(data, {"deno_version", "entry", "packages"})
        require(data["deno_version"] == "2.9.10" and review["sources_sha256"] == self.sources_digest)
        self.refs = {info["deno_id"]: ref for ref, info in self.paths.deno.items()}
        self.modules, self.targets = {}, defaultdict(list)
        parsed = self._load(data)
        self.lines = {(ref, name): fn["line"] for ref, mod in parsed.items() for name, fn in mod["functions"].items()}
        self._targets(review["targets"], parsed)
        self.previous, self.gaps = _calls(deno, self.paths, parsed)
        # Bind the whole traversal, including unreported visits, without saving source or local names.
        self.visits = []
        indices = {}
        for (ref, name), (parent, site) in self.previous.items():
            function = parsed[ref]["functions"][name]
            self.visits.append({"component_ref": ref, "name_sha256": digest(name), "line": function["line"],
                                "exported": function["exported"], "parent": indices.get(parent), "site": site})
            indices[ref, name] = len(self.visits) - 1
        self.confirm()

    def _owner(self, identifier):
        require(_text(identifier, 4096))
        ref = self.refs.get(digest(identifier))
        require(ref in self.paths.previous and ref in self.paths.components)
        return ref

    def _load(self, data):
        require(type(data["packages"]) is list and 1 <= len(data["packages"]) <= 255)
        parsed, copies = {}, {}
        count = 0
        for index, row in enumerate([data["entry"], *data["packages"]]):
            entry = index == 0
            require(_exact(row, {"file", "source"} if entry else {"file", "source", "id"})
                    and valid_file(row["file"], entry=entry) and type(row["source"]) is str)
            ref = None if entry else self._owner(row["id"])
            require(ref not in parsed)
            raw = row["source"].encode("utf-8")
            require(len(raw) <= 256 << 10 and not raw.startswith(b"\xef\xbb\xbf"))
            checksum = sha256(raw).hexdigest()
            if not entry:
                purl = self.paths.components[ref]["purl"]
                key = row["file"], checksum
                require(copies.setdefault(purl, key) == key)
            module = deno_esm.read(raw, row["file"], entry=entry)
            count += len(module["functions"])
            require(count <= 20_000)
            parsed[ref] = module
            self.modules[ref] = {"file": row["file"], "source_sha256": checksum, "component_ref": ref,
                                 "deno_id": None if entry else self.paths.deno[ref]["deno_id"],
                                 "functions": len(module["functions"]), "lines": raw.count(b"\n") + 1}
        return parsed

    def _targets(self, targets, parsed):
        require(type(targets) is list and 1 <= len(targets) <= 256)
        for row in targets:
            require(_exact(row, {"advisory", "purl", "id", "file", "source_sha256", "name", "line"})
                    and _text(row["advisory"], 192, _ID) and deno_esm.valid_name(row["name"])
                    and type(row["line"]) is int)
            ref = self._owner(row["id"])
            require(ref in self.modules and self.paths.components[ref]["purl"] == row["purl"])
            module = self.modules[ref]
            name = row["name"]
            function = parsed[ref]["functions"].get(name)
            group = self.targets[row["purl"], row["advisory"]]
            require(function and function["exported"] and row["line"] == function["line"]
                    and row["source_sha256"] == module["source_sha256"] and row["file"] == module["file"]
                    and (ref, name) not in group)
            group.append((ref, name))

    def _step(self, key, site=None):
        ref, name = key
        module = self.modules[ref]
        return {"component_ref": ref, "file": module["file"], "deno_id": module["deno_id"],
                "source_sha256": module["source_sha256"], "name": name, "line": self.lines[key], "call_line": site}

    def _assess(self, row, used):
        match = build_calls.match(row, self.targets, used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_deno_target"], reviewed=False)
        group = self.targets[match]
        reasons = set(self.gaps)
        if {ref for ref, _ in group} != set(row["component_refs"]):
            reasons.add("unreviewed_instances")
        witnesses = []
        for target in group:
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(key, site) for key, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": match[1], "component_ref": target[0], "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def confirm(self):
        self.deno.inputs.confirm()
        self.inputs.confirm()

    def attach(self, inventory, rows, paths):
        build = self.deno.build
        require(inventory["provider"] == paths.provider == "deno" and inventory["input_sha256"] == build["lock_sha256"]
                and self.paths.components == paths.components and self.paths.parents == paths.parents)
        by_package = defaultdict(list)
        for ref, item in paths.components.items():
            by_package[item["purl"]].append(ref)
        counts, used = Counter(), set()
        for row in rows:
            require(row["component_refs"] == sorted(by_package[row["purl"]]) and row["component_refs"])
            proof = self._assess(row, used)
            row["deno_call_evidence"] = proof
            counts[proof["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["deno_call_evidence"]["reasons"] for row in rows)
        targets = [{"advisory_sha256": digest(advisory), "component_ref": ref, "name_sha256": digest(name),
                    "line": self.lines[ref, name]}
                   for (_, advisory), group in self.targets.items() for ref, name in group]
        stats = {"status": "incomplete" if incomplete else "analyzed", "scope": SCOPE,
                 "review_sha256": self.review_digest, "sources_sha256": self.sources_digest,
                 "lock_sha256": build["lock_sha256"], "deno_build_sha256": build["build_sha256"],
                 "deno_version": "2.9.10", "parser_versions": {name: version(name) for name in PARSERS},
                 "entry": self._step(_ENTRY), "modules": list(self.modules.values()), "targets": targets,
                 "visits": self.visits, "visited": len(self.previous), "counts": dict(counts),
                 "reasons": sorted(self.gaps), "unmatched_reviews": len(self.targets) - len(used),
                 "runtime_proven": False, "witness_sha256": witness_sha256(rows)}
        stats["selection_sha256"] = selection_sha256(stats)
        return stats
