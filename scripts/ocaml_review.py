"""Follow reviewed OCaml typed head calls through an approved opam switch."""
from collections import Counter, defaultdict, deque
import hashlib
import json
import re

from scripts import build_calls, opam_build
from scripts.build_calls import require
from scripts.discovery import DependencyPaths
from scripts.review_catalog import _ID, _exact, _text


VERSIONS = {"5.4.0", "5.4.1"}
SCOPE = "ocaml_typed_static_v1"
_BODY_GAPS = {"higher_order", "deferred_argument", "unsupported_body", "unsupported_binding", "control_flow",
              "partial_application", "unresolved_call"}
GAPS = _BODY_GAPS | {"unverified_dependency", "argument_mismatch", "call_depth_limit"}
_COMPILERS = {"ocaml-base-compiler", "ocaml-system"}
_MODULE = re.compile(r"[A-Z][A-Za-z0-9_]*")
_NAME = re.compile(r"[a-z][A-Za-z0-9_']*")
_FINGERPRINT = re.compile(r"[a-f0-9]{32}")
_ENTRY = ("Main", "@init")
# Compiler-provided modules must never acquire a reviewed library owner.
_RESERVED = frozenset("""
    Arg Array ArrayLabels Atomic Bigarray Bool Buffer Bytes BytesLabels Callback Char Complex Condition Digest
    Domain Dynarray Effect Either Ephemeron Filename Float Format Fun Gc Hashtbl Iarray In_channel Int Int32
    Int64 Lazy Lexing List ListLabels Map Marshal MoreLabels Mutex Nativeint Obj Oo Option Out_channel Pair
    Parsing Pqueue Printexc Printf Queue Random Repr Result Scanf Semaphore Seq Set Stack StdLabels Std_exit
    Stdlib String StringLabels Sys Type Uchar Unit Weak Unix UnixLabels Str Thread Event Dynlink Runtime_events
""".split())


def valid_module(value):
    return (_text(value, 128, _MODULE) and value not in _RESERVED
            and not value.startswith(("Stdlib__", "Camlinternal")))


def valid_name(value):
    return _text(value, 128, _NAME)


def valid_fingerprint(value):
    return _text(value, 32, _FINGERPRINT)


def compiler_ref(components, compiler, version):
    require(type(version) is str and version in VERSIONS)
    providers = [(ref, item) for ref, item in components.items()
                 if item["name"] in _COMPILERS and opam_build.details(item)["compiler"]]
    require(len(providers) == 1 and providers[0][1]["purl"] == compiler and providers[0][1]["version"] == version)
    return providers[0][0]


def library_refs(paths):
    """Only paths starting at approved roots and avoiding compiler packages can supply module owners."""
    children = defaultdict(list)
    for ref, item in paths.components.items():
        if item["name"] not in _COMPILERS and not opam_build.details(item)["compiler"]:
            for parent in paths.parents.get(ref, ()):
                children[parent].append(ref)
    refs = {}
    pending = deque([paths.root])
    while pending:
        for child in children[pending.popleft()]:
            purl = paths.components[child]["purl"]
            if purl not in refs:
                refs[purl] = child
                pending.append(child)
    return refs


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def witness_sha256(rows):
    digest = hashlib.sha256()
    for row in rows:
        digest.update(_encode([row["purl"], row["cve"], row["component_refs"], row["ocaml_call_evidence"]]))
        digest.update(b"\n")
    return digest.hexdigest()


def selection_sha256(stats):
    return hashlib.sha256(_encode({k: v for k, v in stats.items() if k != "selection_sha256"})).hexdigest()


def binding(step, predecessor=None):
    """Bind the incoming call site even when the current step is a witness endpoint."""
    return hashlib.sha256(_encode([dict(step, call_line=None), predecessor])).hexdigest()


def _document(doc, kind, fields):
    require(_exact(doc, {"format", "schema_version"} | fields)
            and doc["format"] == "depreach.ocaml." + kind
            and type(doc["schema_version"]) is int and doc["schema_version"] == 1)


def _body(body, line):
    require(type(body) is dict)
    if body.get("kind") == "pure":
        require(_exact(body, {"kind"}))
    elif body.get("kind") == "gap":
        require(_exact(body, {"kind", "reason"}) and type(body["reason"]) is str and body["reason"] in _BODY_GAPS)
    else:
        require(_exact(body, {"kind", "module", "name", "arguments", "interface_digest", "line"})
                and body["kind"] == "call" and _text(body["module"], 128, _MODULE) and valid_name(body["name"])
                and valid_fingerprint(body["interface_digest"])
                and type(body["arguments"]) is int and 1 <= body["arguments"] <= 64
                and type(body["line"]) is int and line <= body["line"] <= 10_000_000)


class Review:
    def __init__(self, path, calls, catalog, output, *, opam):
        self.opam = opam
        counts = opam.inventory["opam_counts"]
        require(path.name == "opam-switch.export" and path.absolute() in opam.inputs.states
                and counts["compiler"] == counts["approved_compiler"])
        self.inputs = build_calls.Inputs(path.parent, output)
        review, self.digest = self.inputs.document(catalog, 1 << 20)
        _document(review, "review", {"opam_build_sha256", "calls_sha256", "compiler", "entry", "owners", "targets"})
        capture, self.calls_digest = self.inputs.document(calls)
        _document(capture, "calls", {"ocaml_version", "modules"})
        require(review["opam_build_sha256"] == opam.build["build_sha256"]
                and review["calls_sha256"] == self.calls_digest and review["entry"] == _ENTRY[0])
        self.paths = DependencyPaths(opam.bom, provider="opam")
        self.compiler, self.version = review["compiler"], capture["ocaml_version"]
        compiler_ref(self.paths.components, self.compiler, self.version)
        self.refs = {_ENTRY[0]: None}
        self.modules, self.definitions = {}, {}
        self._load(capture["modules"], review["owners"])
        self.targets = defaultdict(list)
        self._targets(review["targets"])
        self.previous, self.gaps = build_calls.walk(_ENTRY, self._outgoing)
        for key, (parent, site) in self.previous.items():
            before = self._step(parent, site) if parent else None
            self.modules[key[0]]["visited_bindings"].append(binding(self._step(key), before))
        self.confirm()

    def _load(self, modules, owners):
        require(type(modules) is list and 2 <= len(modules) <= 256
                and type(owners) is list and len(owners) == len(modules) - 1)
        approved = library_refs(self.paths)
        for owner in owners:
            require(_exact(owner, {"module", "purl"}) and valid_module(owner["module"])
                    and owner["module"] not in self.refs and _text(owner["purl"], 1024) and owner["purl"] in approved)
            self.refs[owner["module"]] = approved[owner["purl"]]
        interfaces = {}
        for index, item in enumerate(modules):
            require(_exact(item, {"module", "entry", "source_digest", "interface_digest", "functions"}))
            name, functions = item["module"], item["functions"]
            require(valid_module(name) and name in self.refs and name not in self.modules
                    and item["entry"] is (index == 0) and item["entry"] is (name == _ENTRY[0])
                    and valid_fingerprint(item["source_digest"]) and valid_fingerprint(item["interface_digest"])
                    and type(functions) is list and 1 <= len(functions) <= 20000 - len(self.definitions))
            self.modules[name] = {
                "module": name, "component_ref": self.refs[name], "source_digest": item["source_digest"],
                "interface_digest": item["interface_digest"], "functions": len(functions), "visited_bindings": []}
            # Check every imported interface, including imports from unused declarations.
            require(interfaces.setdefault(name, item["interface_digest"]) == item["interface_digest"])
            last = 1
            for number, function in enumerate(functions):
                require(_exact(function, {"name", "arity", "line", "body"}) and type(function["arity"]) is int
                        and type(function["line"]) is int and last <= function["line"] <= 10_000_000)
                if item["entry"] and number == len(functions) - 1:
                    require(function["name"] == _ENTRY[1] and function["arity"] == 0)
                else:
                    require(valid_name(function["name"]) and 1 <= function["arity"] <= 64)
                key = name, function["name"]
                require(key not in self.definitions)
                self.definitions[key] = function
                body = function["body"]
                _body(body, function["line"])
                last = body.get("line", function["line"])
                if body["kind"] == "call":
                    digest = body["interface_digest"]
                    require(interfaces.setdefault(body["module"], digest) == digest)

    def _targets(self, targets):
        require(type(targets) is list and 1 <= len(targets) <= 256)
        for item in targets:
            require(_exact(item, {"module", "name", "arity", "purl", "advisory"})
                    and valid_module(item["module"]) and valid_name(item["name"])
                    and _text(item["advisory"], 192, _ID) and _text(item["purl"], 1024)
                    and type(item["arity"]) is int and 1 <= item["arity"] <= 64)
            key = item["module"], item["name"]
            ref = self.refs.get(key[0])
            require(ref is not None and self.paths.components[ref]["purl"] == item["purl"]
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
        target = body["module"], body["name"]
        if target not in self.definitions:
            return [], ["unresolved_call"]
        parent, child = self.refs[key[0]], self.refs[target[0]]
        if parent != child and (parent or self.paths.root) not in self.paths.parents.get(child, ()):
            return [], ["unverified_dependency"]
        function = self.definitions[target]
        if function["body"].get("reason") == "unsupported_binding":
            return [], ["unsupported_binding"]
        if function["arity"] != body["arguments"]:
            return [], ["argument_mismatch"]
        return [(target, body["line"])], []

    def _step(self, key, site=None):
        module, function = self.modules[key[0]], self.definitions[key]
        return {"component_ref": module["component_ref"], "module": key[0], "name": key[1],
                "arity": function["arity"], "line": function["line"], "call_line": site,
                "source_digest": module["source_digest"], "interface_digest": module["interface_digest"]}

    def _assess(self, row, used):
        match = build_calls.match(row, self.targets, used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_ocaml_target"], reviewed=False)
        witnesses, reasons = [], set(self.gaps)
        for target in self.targets[match]:
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(key, site) for key, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": match[1], "component_ref": self.refs[target[0]], "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def confirm(self):
        self.opam.inputs.confirm()
        self.inputs.confirm()

    def attach(self, inventory, rows, paths):
        build = self.opam.build
        require(inventory["provider"] == paths.provider == "opam"
                and inventory["input_sha256"] == build["selection_sha256"]
                and self.paths.components == paths.components and self.paths.parents == paths.parents)
        by_package = {item["purl"]: ref for ref, item in paths.components.items()}
        counts, used = Counter(), set()
        for row in rows:
            require(row["purl"] in by_package and row["component_refs"] == [by_package[row["purl"]]])
            proof = self._assess(row, used)
            row["ocaml_call_evidence"] = proof
            counts[proof["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["ocaml_call_evidence"]["reasons"] for row in rows)
        modules = sorted(self.modules)
        indices = {key: i for i, key in enumerate(modules)}
        stats = {"status": "incomplete" if incomplete else "analyzed", "scope": SCOPE,
                 "review_sha256": self.digest, "compiler": self.compiler, "ocaml_version": self.version,
                 "switch_sha256": build["selection_sha256"], "opam_build_sha256": build["build_sha256"],
                 "calls_sha256": self.calls_digest, "entry": self._step(_ENTRY),
                 "modules": [self.modules[k] for k in modules],
                 "visit_modules": [indices[key[0]] for key in self.previous],
                 "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                 "unmatched_reviews": len(self.targets) - len(used), "runtime_proven": False,
                 "witness_sha256": witness_sha256(rows)}
        stats["selection_sha256"] = selection_sha256(stats)
        return stats
