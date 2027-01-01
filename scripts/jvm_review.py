"""Follow exact JVM method references on an approved Maven or Gradle classpath."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import PureWindowsPath
import re

from scripts import build_calls, build_paths, jvm_class, jvm_jars
from scripts.build_calls import require
from scripts.review_catalog import _ID, _SHA, _exact, _text


_STATIC = 0x0008
_FINAL = 0x0010
_BRIDGE = 0x0040
_ABSTRACT = 0x0400
_SYNTHETIC = 0x1000
_PUBLIC = 0x0001
_PRIVATE = 0x0002
_INTERFACE = 0x0200
_METHOD = {"owner", "name", "descriptor"}
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\.jar")
_MAIN = ("main", "([Ljava/lang/String;)V")
_OBJECT_INIT = ("java/lang/Object", "<init>", "()V")
_CONSTRUCTOR_MARKER = "Lkotlin/jvm/internal/DefaultConstructorMarker;)V"
_SCALA_DEFAULT = re.compile(r".+\$default\$[1-9][0-9]*")
_CLOJURE_LOAD = {
    "clojure/lang/RT": {"load", "loadResourceScript", "maybeLoadResourceScript"},
    "clojure/lang/Util": {"loadWithClass"},
    "clojure/lang/Compiler": {"load", "loadFile"},
}
_GROOVY_DISPATCH = {
    "org/codehaus/groovy/runtime/callsite/CallSite": {
        "call", "callSafe", "callStatic", "callCurrent", "callConstructor", "getProperty",
        "callGetProperty", "callGetPropertySafe", "callGroovyObjectGetProperty", "callGroovyObjectGetPropertySafe",
    },
    "org/codehaus/groovy/runtime/InvokerHelper": {
        "invokeMethod", "invokeMethodSafe", "invokeStaticMethod", "invokeStaticNoArgumentsMethod",
        "invokeConstructorOf", "invokeNoArgumentsConstructorOf", "invokeClosure", "invokeSuperMethod",
        "invokePojoMethod", "invokePogoMethod", "getProperty", "getPropertySafe", "setProperty", "setProperty2",
    },
    "groovy/lang/MetaClass": {"invokeMethod", "invokeStaticMethod", "invokeConstructor", "invokeMissingMethod",
                              "invokeMissingProperty", "getProperty", "setProperty"},
    "groovy/lang/MetaObjectProtocol": {"invokeMethod", "invokeStaticMethod", "invokeConstructor",
                                       "getProperty", "setProperty"},
    "groovy/lang/GroovyObject": {"invokeMethod", "getProperty", "setProperty"},
    "groovy/lang/Closure": {"call", "run", "getProperty", "setProperty"},
}


def _masked_constructor(cls, descriptor):
    if not descriptor.endswith(_CONSTRUCTOR_MARKER):
        return False
    # One int mask per 32 parameters, within the JVM's 255-slot limit.
    # Private access bridges end in the same marker. Confirm actual delegation
    # to the unmasked constructor, even when shorter overloads also exist.
    delegates = {c.descriptor for c in cls.methods["<init>", descriptor].calls
                 if c.opcode == "invokespecial" and c.name == "<init>" and c.owner == cls.owner}
    if len(delegates) != 1:
        return False
    prefix = descriptor.removesuffix(_CONSTRUCTOR_MARKER)
    for _ in range(8):
        if not prefix.endswith("I") or prefix.endswith("[I"):
            break
        prefix = prefix[:-1]
        if prefix != "(" and prefix + ")V" in delegates and ("<init>", prefix + ")V") in cls.methods:
            return True
    return False


def _method_flags(cls, name, descriptor):
    """Describe bytecode shapes without inferring the source language or adding edges."""
    method = cls.methods[name, descriptor]
    access = method.access
    flags = []
    default_helper = _SCALA_DEFAULT.fullmatch(name) is not None
    if access & _BRIDGE:
        flags.append("bridge")
    if access & _SYNTHETIC:
        flags.append("synthetic")
        if access & _STATIC and name.endswith("$default") and name != "$default":
            default_helper = True
        elif name == "<init>":
            default_helper = _masked_constructor(cls, descriptor)
    if default_helper:
        flags.append("default_argument_helper")
    if (name == "invokeStatic" and "$" in cls.owner.rsplit("/", 1)[-1]
            and access & _PUBLIC and access & _STATIC):
        flags.append("static_invoke_helper")
    if method.groovy_generated:
        flags.append("groovy_generated")
    return flags


def has_groovy_evidence(flags, reasons):
    return "groovy_generated" in flags or "groovy_dynamic_dispatch" in reasons


def _identity(data):
    require(jvm_class.valid_owner(data["owner"]) and jvm_class.valid_name(data["name"])
            and jvm_class.valid_descriptor(data["descriptor"]) and data["name"] != "<clinit>")
    return data["owner"], data["name"], data["descriptor"]


def _reflection(owner, name):
    return (owner.startswith(("java/lang/reflect/", "java/lang/invoke/"))
            or owner == "java/lang/Class" and name.startswith(("forName", "newInstance", "get"))
            or owner == "java/lang/ClassLoader" and name in ("loadClass", "defineClass", "findClass"))


def _runtime_refs(paths, selected):
    instances = defaultdict(list)
    for ref, component in paths.components.items():
        if component["purl"] in selected:
            instances[component["purl"]].append(ref)
    require(instances.keys() == selected)
    result = {}
    for purl, refs in instances.items():
        require(len(refs) == 1)
        path = paths.path(refs[0])
        build_paths._context(path, purl, "scope")
        require(all(s["scope"] in ("compile", "runtime") and s["purl"] in selected for s in path["steps"]))
        result[purl] = refs[0]
    return result


def witness_sha256(rows):
    """Bind the saved method evidence to the exact ordered finding and installation identities."""
    digest = hashlib.sha256()
    digest.update(b"[")
    for index, row in enumerate(rows):
        if index:
            digest.update(b",")
        record = [row["purl"], row["cve"], row["component_refs"], row["jvm_call_evidence"]]
        digest.update(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
    digest.update(b"]")
    return digest.hexdigest()


class Review:
    def __init__(self, path, jars, catalog, output, *, gradle=None):
        self.inputs = build_calls.Inputs(path.parent, output)
        _, self.input_sha256 = self.inputs.capture(path, inventory=True)
        doc, self.catalog_sha256 = self.inputs.document(catalog, 1024 * 1024)
        self.gradle = gradle
        fields = {"format", "schema_version", "input_sha256", "java", "entry", "classpath", "targets"}
        if gradle is not None:
            fields.add("gradle_build_sha256")
            self.build_sha256 = gradle.build["build_sha256"]
            require(doc.get("gradle_build_sha256") == self.build_sha256 and self.input_sha256 == gradle.digest)
        require(_exact(doc, fields)
                and doc["format"] == "depreach.jvm.review"
                and type(doc["schema_version"]) is int and doc["schema_version"] == (2 if gradle is not None else 1)
                and doc["input_sha256"] == self.input_sha256
                and type(doc["java"]) is int and 8 <= doc["java"] <= 21)
        entry = doc["entry"]
        require(_exact(entry, _METHOD | {"file", "sha256"}))
        self.entry = _identity(entry)
        require(self.entry[1:] == _MAIN)
        self.java = doc["java"]
        self.classes = {}
        self.digests = {}
        self.packages = {}
        self.selected = {}
        self.source_jars = set()
        self._load(jars, entry, doc["classpath"])
        method = self._method(self.entry)
        require(method and self.packages[self.entry[0]] is None and method.access & _STATIC
                and method.access & _PUBLIC and not method.access & _ABSTRACT)
        self.targets = defaultdict(list)
        self.used = set()
        require(type(doc["targets"]) is list and 1 <= len(doc["targets"]) <= 256)
        for t in doc["targets"]:
            require(_exact(t, _METHOD | {"advisory", "purl"}) and _text(t["advisory"], 192, _ID)
                    and _text(t["purl"], 2048) and t["purl"] in self.selected)
            target = _identity(t)
            declared = self._method(target)
            require(declared and self.packages[target[0]] == t["purl"] and not declared.access & _ABSTRACT)
            methods = self.targets[t["purl"], t["advisory"]]
            require(target not in methods)
            methods.append(target)
        self.traverse(self.entry)

    def traverse(self, entry):
        """Recompute all traversal-local evidence for one validated method."""
        self.previous, self.gaps = build_calls.walk(entry, self._outgoing)
        if self.source_jars:
            self.gaps.add("clojure_source_unanalyzed")
        self.method_flags = {}
        for key in self.previous:
            if flags := _method_flags(self.classes[key[0]], key[1], key[2]):
                self.method_flags[key] = flags

    def _load(self, jars, entry, classpath):
        require(type(classpath) is list and 1 <= len(classpath) <= 128)
        names = set()
        total = count = calls = 0
        for item in (entry, *classpath):
            purl = None
            if item is not entry:
                require(_exact(item, {"purl", "file", "sha256"}) and _text(item["purl"], 2048)
                        and item["purl"].startswith("pkg:maven/") and item["purl"] not in self.selected)
                purl = item["purl"]
            name = item["file"]
            require(_text(name, 180, _FILE) and name.lower() not in names and not PureWindowsPath(name).is_reserved()
                    and _text(item["sha256"], 64, _SHA))
            names.add(name.lower())
            raw, digest = self.inputs.capture(jars / name, min(16 << 20, (64 << 20) - total))
            total += len(raw)
            require(digest == item["sha256"])
            if purl is not None:
                self.selected[purl] = digest
            classes = jvm_jars.read(raw, java=self.java, allow_clojure_sources=purl is not None)
            if not classes:
                # Source-only dependencies still occupy a position on the approved
                # classpath. Neither an entry point nor a target can come from one.
                require(purl is not None and digest not in self.source_jars)
                self.source_jars.add(digest)
                continue
            require(len(self.classes) + len(classes) <= 8192)
            for owner, cls in classes.items():
                require(owner not in self.classes and not owner.startswith(("java/", "jdk/", "sun/")))
                count += len(cls.methods)
                calls += sum(len(m.calls) for m in cls.methods.values())
                require(count <= 100_000 and calls <= 400_000)
                self.classes[owner] = cls
                self.digests[owner] = digest
                self.packages[owner] = purl

    def _method(self, key):
        cls = self.classes.get(key[0])
        return cls.methods.get(key[1:]) if cls else None

    def _outgoing(self, key):
        method = self._method(key)
        edges, gaps = [], set(method.gaps)
        if ("<clinit>", "()V") in self.classes[key[0]].methods:
            gaps.add("class_initialization")
        for call in method.calls:
            target = call.owner, call.name, call.descriptor
            if target == _OBJECT_INIT and call.opcode == "invokespecial":
                continue
            declared = self._method(target)
            # Keep exact bytecode calls into the runtime when possible. A Var
            # name or a resource load does not resolve a user function.
            if (call.owner in ("clojure/lang/IFn", "clojure/lang/Var")
                    or call.owner.startswith("clojure/lang/IFn$")) and call.name in (
                        "invoke", "invokePrim", "applyTo", "call", "run"):
                gaps.add("clojure_var_dispatch")
            if call.name in _CLOJURE_LOAD.get(call.owner, ()):
                gaps.add("clojure_namespace_loading")
            # A direct reference to the runtime dispatcher can be reviewed
            # independently. Its dynamically chosen destination stays unknown.
            if call.name in _GROOVY_DISPATCH.get(call.owner, ()):
                gaps.add("groovy_dynamic_dispatch")
            if _reflection(call.owner, call.name):
                gaps.add("reflection")
            elif call.opcode == "invokeinterface":
                gaps.add("interface_dispatch")
            elif not declared or declared.access & _ABSTRACT:
                gaps.add("unresolved_call")
            elif (bool(self.classes[call.owner].access & _INTERFACE) != call.interface_ref
                  or bool(declared.access & _STATIC) != (call.opcode == "invokestatic")
                  or call.name == "<init>" and call.opcode != "invokespecial"
                  or call.owner != key[0] and declared.access & _PRIVATE):
                gaps.add("unresolved_call")
            elif (call.owner.rpartition("/")[0] != key[0].rpartition("/")[0]
                  and (not declared.access & _PUBLIC or not self.classes[call.owner].access & _PUBLIC)):
                # Resolving protected access across packages requires a verified hierarchy.
                gaps.add("access_unverified")
            elif (call.opcode == "invokevirtual" and not declared.access & (_FINAL | _PRIVATE)
                  and not self.classes[call.owner].access & _FINAL):
                gaps.add("virtual_dispatch")
            elif call.opcode == "invokespecial" and call.name != "<init>" and call.owner != key[0]:
                gaps.add("special_dispatch")
            else:
                edges.append((target, (call.offset, call.opcode)))
        return edges, gaps

    def _step(self, key, site):
        step = {"owner": key[0], "name": key[1], "descriptor": key[2], "jar_sha256": self.digests[key[0]],
                "offset": site[0] if site else None, "opcode": site[1] if site else None}
        if key in self.method_flags:
            step["method_flags"] = self.method_flags[key]
        return step

    def _assess(self, row, refs):
        key = build_calls.match(row, self.targets, self.used)
        if not key:
            return build_calls.evidence([], ["no_reviewed_jvm_target"], reviewed=False)
        ref = refs[key[0]]
        # A separate Gradle test configuration can carry a second copy of this exact PURL.
        require(ref in row["component_refs"] if self.gradle is not None else row["component_refs"] == [ref])
        witnesses, reasons = [], set(self.gaps)
        for target in self.targets[key]:
            if target not in self.previous:
                continue
            if len(witnesses) >= 8:
                reasons.add("call_witness_limit")
                break
            steps = [self._step(node, site) for node, site in build_calls.trace(self.previous, target)]
            witnesses.append({"advisory": key[1], "component_ref": ref, "steps": steps})
        return build_calls.evidence(witnesses, reasons, reviewed=True)

    def _gradle_refs(self, inventory, paths):
        build = self.gradle.build
        require(inventory["provider"] == "gradle" and inventory["include_dev"] is True
                and inventory["reasons"] == ["gradle_dependency_graph_unknown"]
                and build["configuration"] == "runtimeClasspath" and build["status"] == "analyzed"
                and build["reasons"] == [] and build["lock_sha256"] == self.input_sha256)
        # Compare the approved *ordered* binary list even if no advisory matched.
        # A lock by itself includes other configurations and has no classpath order.
        require([(p["purl"], p["jar_sha256"]) for p in build["packages"]] == list(self.selected.items()))
        require(len({self.digests[self.entry[0]], *self.selected.values()}) == len(self.selected) + 1)
        refs = {p["purl"]: p["ref"] for p in build["packages"]}
        require(set(refs.values()) == self.gradle.runtime
                and all(paths.components[ref]["purl"] == purl for purl, ref in refs.items()))
        return refs

    def confirm(self):
        self.inputs.confirm()
        if self.gradle is not None:
            self.gradle.confirm()
            require(self.gradle.build["build_sha256"] == self.build_sha256)

    def attach(self, inventory, rows, paths):
        require(inventory["input_sha256"] == self.input_sha256)
        if self.gradle is None:
            require(inventory["provider"] == "maven-tree"
                    and set(inventory["reasons"]) == {"maven_tree_coverage_not_verified"})
            refs = _runtime_refs(paths, self.selected.keys())
        else:
            refs = self._gradle_refs(inventory, paths)
        counts = Counter()
        for row in rows:
            data = self._assess(row, refs)
            row["jvm_call_evidence"] = data
            counts[data["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(r["jvm_call_evidence"]["reasons"] for r in rows)
        flags = Counter(flag for labels in self.method_flags.values() for flag in labels)
        profile = {"scope": "jvm_main_static_v1"}
        if self.gradle is not None:
            raw = json.dumps(list(self.selected.items()), separators=(",", ":")).encode()
            profile = {"scope": "gradle_main_static_v1", "gradle_build_sha256": self.build_sha256,
                       "classpath_sha256": hashlib.sha256(raw).hexdigest()}
        if self.gradle is not None or has_groovy_evidence(flags, self.gaps):
            profile["witness_sha256"] = witness_sha256(rows)
        return {"status": "incomplete" if incomplete else "analyzed", **profile,
                "entry": self.entry[0], "java": self.java, "review_sha256": self.catalog_sha256,
                "entry_sha256": self.digests[self.entry[0]], "dependencies": len(self.selected),
                "classes": len(self.classes), "visited": len(self.previous), "counts": dict(counts),
                **({"method_flag_counts": dict(flags)} if flags else {}),
                **({"clojure_source_jars": sorted(self.source_jars)} if self.source_jars else {}),
                "unmatched_reviews": len(self.targets) - len(self.used), "reasons": sorted(self.gaps),
                "runtime_proven": False}
