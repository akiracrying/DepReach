"""Follow exact JVM method references on a selected, approved Maven classpath."""
from collections import Counter, defaultdict
from pathlib import PureWindowsPath
import re

from scripts import build_calls, build_paths, jvm_class, jvm_jars
from scripts.build_calls import require
from scripts.review_catalog import _ID, _SHA, _exact, _text


_STATIC = 0x0008
_FINAL = 0x0010
_ABSTRACT = 0x0400
_PUBLIC = 0x0001
_PRIVATE = 0x0002
_INTERFACE = 0x0200
_METHOD = {"owner", "name", "descriptor"}
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\.jar")
_MAIN = ("main", "([Ljava/lang/String;)V")
_OBJECT_INIT = ("java/lang/Object", "<init>", "()V")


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


class Review:
    def __init__(self, path, jars, catalog, output):
        self.inputs = build_calls.Inputs(path.parent, output)
        _, self.input_sha256 = self.inputs.capture(path, inventory=True)
        doc, self.catalog_sha256 = self.inputs.document(catalog, 1024 * 1024)
        require(_exact(doc, {"format", "schema_version", "input_sha256", "java", "entry", "classpath", "targets"})
                and doc["format"] == "depreach.jvm.review"
                and type(doc["schema_version"]) is int and doc["schema_version"] == 1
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
        self.selected = set()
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
        self.previous, self.gaps = build_calls.walk(self.entry, self._outgoing)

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
                self.selected.add(purl)
            name = item["file"]
            require(_text(name, 180, _FILE) and name.lower() not in names and not PureWindowsPath(name).is_reserved()
                    and _text(item["sha256"], 64, _SHA))
            names.add(name.lower())
            raw, digest = self.inputs.capture(jars / name, min(16 << 20, (64 << 20) - total))
            total += len(raw)
            require(digest == item["sha256"])
            classes = jvm_jars.read(raw, java=self.java)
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
        return {"owner": key[0], "name": key[1], "descriptor": key[2], "jar_sha256": self.digests[key[0]],
                "offset": site[0] if site else None, "opcode": site[1] if site else None}

    def _assess(self, row, refs):
        keys = {(row["purl"], a) for a in {row["cve"], *row.get("aliases", [])}}
        matched = keys.intersection(self.targets)
        if not matched:
            return build_calls.evidence([], ["no_reviewed_jvm_target"], reviewed=False)
        require(len(matched) == 1 and not self.used.intersection(matched))
        self.used.update(matched)
        key, = matched
        ref = refs[key[0]]
        require(row["component_refs"] == [ref])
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

    def attach(self, inventory, rows, paths):
        require(inventory["provider"] == "maven-tree" and inventory["input_sha256"] == self.input_sha256
                and set(inventory["reasons"]) == {"maven_tree_coverage_not_verified"})
        refs = _runtime_refs(paths, self.selected)
        counts = Counter()
        for row in rows:
            data = self._assess(row, refs)
            row["jvm_call_evidence"] = data
            counts[data["status"]] += 1
        self.inputs.confirm()
        incomplete = self.gaps or any(r["jvm_call_evidence"]["reasons"] for r in rows)
        return {"status": "incomplete" if incomplete else "analyzed", "scope": "jvm_main_static_v1",
                "entry": self.entry[0], "java": self.java, "review_sha256": self.catalog_sha256,
                "entry_sha256": self.digests[self.entry[0]], "dependencies": len(self.selected),
                "classes": len(self.classes), "visited": len(self.previous), "counts": dict(counts),
                "unmatched_reviews": len(self.targets) - len(self.used), "reasons": sorted(self.gaps),
                "runtime_proven": False}
