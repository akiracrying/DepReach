"""Follow reviewed GHC Core head applications through exact Cabal library units."""
from collections import Counter, defaultdict, deque
import hashlib
import json
import re

from scripts import build_calls, cabal_build, cabal_plan, polyglot
from scripts.build_calls import require
from scripts.discovery import DependencyPaths
from scripts.review_catalog import _ID, _exact, _text


COMPILER = "ghc-9.10.3"
SCOPE = "haskell_core_static_v1"
_BODY_GAPS = {"deferred_argument", "higher_order", "unsupported_body", "unsupported_binding", "control_flow"}
GAPS = _BODY_GAPS | {"unverified_dependency", "unresolved_call", "argument_mismatch", "call_depth_limit"}
_MODULE = re.compile(r"[A-Z][A-Za-z0-9_]*(?:\.[A-Z][A-Za-z0-9_]*)*")
_NAME = re.compile(r"[a-z][A-Za-z0-9_']*")
_FINGERPRINT = re.compile(r"[a-f0-9]{32}")
_SYMBOL = {"unit_id", "module", "name"}


def valid_module(value):
    return _text(value, 192, _MODULE)


def valid_name(value):
    return _text(value, 128, _NAME)


def valid_fingerprint(value):
    return _text(value, 32, _FINGERPRINT)


def module_component(component):
    return "lib" if component == "lib+setup" else component


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def witness_sha256(rows):
    digest = hashlib.sha256()
    for row in rows:
        digest.update(_encode([row["purl"], row["cve"], row["component_refs"], row["haskell_call_evidence"]]))
        digest.update(b"\n")
    return digest.hexdigest()


def selection_sha256(stats):
    return hashlib.sha256(_encode({k: v for k, v in stats.items() if k != "selection_sha256"})).hexdigest()


def binding(step, predecessor=None):
    """Retain a checkable incoming edge without publishing unrelated binding names."""
    return hashlib.sha256(_encode([step, predecessor])).hexdigest()


def library_graph(components, root_uid, executable, *, usage=None):
    """Filter *all* incoming roles, including those omitted from the shortest display path."""
    require(cabal_plan.valid_unit(root_uid) and cabal_plan.valid_component(executable)
            and executable.startswith("exe:"))
    if usage is None:
        usage = cabal_build.Usage(components)
    children = defaultdict(set)
    for (parent, child), records in usage.incoming.items():
        if parent == polyglot._ROOT:
            component, root = executable, root_uid
        else:
            component, root = module_component(usage.details[parent]["component"]), None
            if component != "lib" and not component.startswith("lib:"):
                continue
        if any(edge["kind"] == "library" and edge["component"] == component and edge["root_unit_id"] == root
               for edge in records):
            children[parent].add(child)
    refs, edges = {root_uid: None}, set()
    queue = deque([(root_uid, polyglot._ROOT)])
    while queue:
        uid, parent = queue.popleft()
        for ref in children[parent]:
            child = usage.details[ref]["unit_id"]
            if child not in refs:
                refs[child] = ref
                queue.append((child, ref))
            edges.add((uid, child))
    return refs, edges


def _document(doc, kind, fields):
    require(_exact(doc, {"format", "schema_version"} | fields)
            and doc["format"] == "depreach.haskell." + kind
            and type(doc["schema_version"]) is int and doc["schema_version"] == 1)


def _symbol(item):
    require(cabal_plan.valid_unit(item["unit_id"]) and valid_module(item["module"]) and valid_name(item["name"]))
    return item["unit_id"], item["module"], item["name"]


def _body(body):
    require(type(body) is dict)
    if body.get("kind") == "pure":
        require(_exact(body, {"kind"}))
    elif body.get("kind") == "gap":
        require(_exact(body, {"kind", "reason"}) and type(body["reason"]) is str and body["reason"] in _BODY_GAPS)
    else:
        require(_exact(body, _SYMBOL | {"kind", "arguments"}) and body["kind"] == "call"
                and type(body["arguments"]) is int and 1 <= body["arguments"] <= 64)
        _symbol(body)


class Review:
    def __init__(self, path, calls, catalog, output, *, cabal):
        self.cabal = cabal
        build = cabal.build
        require(path.name == "cabal-plan.json" and path.absolute() in cabal.inputs.states
                and build["compiler_id"] == COMPILER and len(build["roots"]) == 1)
        self.inputs = build_calls.Inputs(path.parent, output)
        review, self.digest = self.inputs.document(catalog, 1 << 20)
        _document(review, "review", {"cabal_build_sha256", "calls_sha256", "entry", "targets"})
        capture, self.calls_digest = self.inputs.document(calls)
        _document(capture, "calls", {"compiler_id", "os", "arch", "modules"})
        require(review["cabal_build_sha256"] == build["build_sha256"] and review["calls_sha256"] == self.calls_digest
                and all(capture[k] == build[k] for k in ("compiler_id", "os", "arch")))
        entry = review["entry"]
        require(_exact(entry, _SYMBOL | {"arity", "component"}) and type(entry["arity"]) is int
                and entry["arity"] == 0)
        self.entry = _symbol(entry)
        require(self.entry == (build["roots"][0], "Main", "main"))
        paths = DependencyPaths(cabal.bom, provider="cabal")
        self.refs, self.edges = library_graph(paths.components, entry["unit_id"], entry["component"], usage=paths.usage)
        self.components = paths.components
        self.modules, self.definitions = {}, {}
        self._load(capture["modules"], paths, entry["component"])
        self.targets = defaultdict(list)
        self._targets(review["targets"])
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)
        for key, (parent, _) in self.previous.items():
            step = self._step(key)
            before = self._step(parent) if parent else None
            self.modules[key[:2]]["visited_bindings"].append(binding(step, before))
        self.confirm()

    def _load(self, modules, paths, executable):
        require(type(modules) is list and 2 <= len(modules) <= 256)
        for item in modules:
            require(_exact(item, {"unit_id", "module", "entry", "source_fingerprint", "functions"}))
            unit, name, functions = item["unit_id"], item["module"], item["functions"]
            require(cabal_plan.valid_unit(unit) and unit in self.refs and valid_module(name)
                    and (unit, name) not in self.modules and item["entry"] is ((unit, name) == self.entry[:2])
                    and valid_fingerprint(item["source_fingerprint"]) and type(functions) is list
                    and 1 <= len(functions) <= 20000 - len(self.definitions))
            ref = self.refs[unit]
            component = executable if ref is None else module_component(paths.usage.details[ref]["component"])
            self.modules[unit, name] = {
                "unit_id": unit, "module": name, "component_ref": ref, "component": component,
                "source_fingerprint": item["source_fingerprint"], "functions": len(functions), "visited_bindings": []}
            for function in functions:
                require(_exact(function, {"name", "arity", "body"}) and valid_name(function["name"])
                        and type(function["arity"]) is int and 0 <= function["arity"] <= 64)
                key = unit, name, function["name"]
                require(key not in self.definitions)
                _body(function["body"])
                self.definitions[key] = function
        require(self.entry in self.definitions and self.definitions[self.entry]["arity"] == 0)

    def _targets(self, targets):
        require(type(targets) is list and 1 <= len(targets) <= 256)
        for item in targets:
            require(_exact(item, _SYMBOL | {"arity", "purl", "advisory"})
                    and _text(item["advisory"], 192, _ID) and _text(item["purl"], 1024)
                    and type(item["arity"]) is int and 1 <= item["arity"] <= 64)
            key = _symbol(item)
            ref = self.refs.get(key[0])
            require(ref is not None and self.components[ref]["purl"] == item["purl"]
                    and key in self.definitions and self.definitions[key]["arity"] == item["arity"]
                    and self.definitions[key]["body"].get("reason") != "unsupported_binding")
            methods = self.targets[item["purl"], item["advisory"]]
            require(key not in methods)
            methods.append(key)

    def _outgoing(self, key):
        body = self.definitions[key]["body"]
        if body["kind"] == "pure":
            return [], []
        if body["kind"] == "gap":
            return [], [body["reason"]]
        target = _symbol(body)
        if key[0] != target[0] and (key[0], target[0]) not in self.edges:
            return [], ["unverified_dependency"]
        if target not in self.definitions:
            return [], ["unresolved_call"]
        function = self.definitions[target]
        if function["body"].get("reason") == "unsupported_binding":
            return [], ["unsupported_binding"]
        if function["arity"] != body["arguments"]:
            return [], ["argument_mismatch"]
        # Every eligible expression has a single head application. There are no
        # continuation edges to follow through a lazy argument or an IO bind.
        return [(target, None)], []

    def _step(self, key):
        module = self.modules[key[:2]]
        return {"component_ref": module["component_ref"], "unit_id": key[0], "component": module["component"],
                "module": key[1], "name": key[2], "arity": self.definitions[key]["arity"],
                "source_fingerprint": module["source_fingerprint"]}

    def _assess(self, row, used):
        match = build_calls.match(row, self.targets, used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_haskell_target"], reviewed=False)
        methods = self.targets[match]
        reviewed = {self.refs[key[0]] for key in methods}
        witnesses, reasons = [], set(self.gaps)
        if reviewed != set(row["component_refs"]):
            reasons.add("unreviewed_instances")
        for target in methods:
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(key) for key, _ in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": match[1], "component_ref": self.refs[target[0]], "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def confirm(self):
        self.cabal.inputs.confirm()
        self.inputs.confirm()

    def attach(self, inventory, rows, paths):
        build = self.cabal.build
        require(inventory["provider"] == paths.provider == "cabal" and inventory["input_sha256"] == build["plan_sha256"]
                and self.components == paths.components)
        by_package = defaultdict(list)
        for ref in sorted(self.components):
            by_package[self.components[ref]["purl"]].append(ref)
        counts, used = Counter(), set()
        for row in rows:
            require(row["purl"] in by_package and row["component_refs"] == by_package[row["purl"]])
            proof = self._assess(row, used)
            row["haskell_call_evidence"] = proof
            counts[proof["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["haskell_call_evidence"]["reasons"] for row in rows)
        modules = sorted(self.modules)
        indices = {key: i for i, key in enumerate(modules)}
        stats = {"status": "incomplete" if incomplete else "analyzed", "scope": SCOPE,
                 "review_sha256": self.digest, "compiler_id": COMPILER, "plan_sha256": build["plan_sha256"],
                 "cabal_build_sha256": build["build_sha256"], "calls_sha256": self.calls_digest,
                 "entry": self._step(self.entry), "modules": [self.modules[k] for k in modules],
                 "visit_modules": [indices[key[:2]] for key in self.previous],
                 "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                 "unmatched_reviews": len(self.targets) - len(used), "runtime_proven": False,
                 "witness_sha256": witness_sha256(rows)}
        stats["selection_sha256"] = selection_sha256(stats)
        return stats
