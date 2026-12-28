"""Link a protected Lua 5.4 source snapshot to approved runtime rocks without executing Lua."""
from collections import Counter, defaultdict
from hashlib import sha256
import re

from scripts import build_calls, lua_syntax, luarocks_build, luarocks_lock
from scripts.build_calls import require
from scripts.discovery import DependencyPaths
from scripts.review_catalog import _ID, _exact, _text


SCOPE = "lua_static_v1"
_ENTRY = (None, "@init")
_OWNER = {"purl", "scope", "module", "file"}
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", re.I)
_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def _file(value):
    require(_text(value, 512) and value.endswith(".lua"))
    parts = value.split("/")
    require(len(parts) <= 32 and all(_PART.fullmatch(part) and not _DEVICE.fullmatch(part)
                                     and not part.endswith(".") for part in parts))
    return value.lower()


def _schema(doc, fields):
    require(_exact(doc, {"schema"} | fields) and type(doc["schema"]) is int and doc["schema"] == 1)


def _calls(paths, parsed, owners):
    # Bind every loaded require, including unused imports. Seeing the rock in
    # the runtime lock does not authorize an undeclared edge from its caller.
    links, loaded, pending, gaps = {}, set(), [None], set()
    while pending:
        parent = pending.pop()
        if parent in loaded:
            continue
        loaded.add(parent)
        # Lua parses the entire chunk before running an initializer. A skipped
        # body can contain invalid syntax even when that export is never called.
        for body in parsed[parent]["functions"].values():
            gaps.update(body["gaps"])
        for alias, module in parsed[parent]["imports"].items():
            ref = owners.get(module)
            if ref is None or (parent or paths.root) not in paths.parents[ref]:
                gaps.add("unverified_dependency")
                continue
            links[parent, alias] = ref
            pending.append(ref)
    if gaps:
        return {_ENTRY: (None, None)}, gaps
    graph = {}
    for ref, module in parsed.items():
        if ref not in loaded:
            continue
        for name, body in module["functions"].items():
            calls, reasons = [], list(body["gaps"])
            for alias, member, site in body["calls"]:
                child = links.get((ref, alias))
                if child is None or member not in parsed[child]["functions"]:
                    reasons.append("missing_export")
                    break
                calls.append(((child, member), site))
            graph[ref, name] = {"calls": calls, "gaps": reasons}
    build_calls.bound_continuations(graph, "uncertain_continuation")
    return build_calls.walk(_ENTRY, lambda key: (graph[key]["calls"], graph[key]["gaps"]))


class Review:
    def __init__(self, path, sources, catalog, output, *, rocks):
        require(path.name == "luarocks.lock" and path.absolute() in rocks.inputs.states)
        self.rocks = rocks
        self.paths = DependencyPaths(rocks.bom, provider="luarocks")
        self.inputs = build_calls.Inputs(path.parent, output)
        # A runtime interpreter pin is counted but omitted from the public rock graph.
        raw, digest = self.inputs.capture(path, inventory=True)
        require(digest == rocks.build["lock_sha256"])
        runtime = luarocks_lock.read_lock(raw.decode("utf-8-sig")).get("dependencies", {})
        if "lua" in runtime:
            require(runtime["lua"].removesuffix("-1") in ("5.4", "5.4.9"))
        review, self.review_digest = self.inputs.document(catalog, 1 << 20)
        _schema(review, {"luarocks_build_sha256", "sources_sha256", "targets"})
        require(review["luarocks_build_sha256"] == rocks.build["build_sha256"])
        data, self.sources_digest = self.inputs.document(sources)
        _schema(data, {"lua_version", "path", "entry", "packages"})
        require(data["lua_version"] == "5.4.9" and data["path"] == "?.lua;?/init.lua"
                and review["sources_sha256"] == self.sources_digest)
        refs = {item["purl"]: ref for ref, item in self.paths.components.items()
                if ref in self.paths.previous and luarocks_build.details(item)["scope"] == "dependencies"}
        self.modules, self.targets = {}, defaultdict(list)
        parsed, owners = self._load(data, refs)
        self.lines = {(ref, name): fn["line"] for ref, mod in parsed.items() for name, fn in mod["functions"].items()}
        self._targets(review["targets"], refs)
        self.previous, self.gaps = _calls(self.paths, parsed, owners)
        self.confirm()

    def _load(self, data, refs):
        require(type(data["packages"]) is list and 1 <= len(data["packages"]) <= 255)
        parsed, owners, files, names = {}, {}, set(), set()
        functions = calls = 0
        for index, row in enumerate([data["entry"], *data["packages"]]):
            entry = index == 0
            fields = {"file", "source"} if entry else _OWNER | {"source"}
            require(_exact(row, fields) and type(row["source"]) is str)
            file = _file(row["file"])
            require(file not in files)
            files.add(file)
            ref = module = None
            if not entry:
                require(row["scope"] == "dependencies" and _text(row["purl"], 1024) and row["purl"] in refs)
                ref, module = refs[row["purl"]], row["module"]
                require(ref not in parsed and lua_syntax.valid_module(module) and module.lower() not in names)
                names.add(module.lower())
                owners[module] = ref
            raw = row["source"].encode("utf-8")
            require(len(raw) <= 256 << 10)
            result = lua_syntax.read(raw, entry=entry)
            functions += len(result["functions"])
            calls += sum(len(fn["calls"]) for fn in result["functions"].values())
            require(functions <= 20_000 and calls <= 100_000)
            parsed[ref] = result
            self.modules[ref] = {"component_ref": ref, "module": module, "file": row["file"],
                                 "source_sha256": sha256(raw).hexdigest()}
        for name, ref in owners.items():
            # The first template always wins. Check all files, including the entry.
            stem = name.replace(".", "/")
            first = stem + ".lua"
            expected = first if first.lower() in files else stem + "/init.lua"
            require(self.modules[ref]["file"] == expected)
        return parsed, owners

    def _targets(self, targets, refs):
        require(type(targets) is list and 1 <= len(targets) <= 256)
        for row in targets:
            require(_exact(row, _OWNER | {"advisory", "source_sha256", "name", "line"})
                    and _text(row["advisory"], 192, _ID) and lua_syntax.valid_name(row["name"])
                    and type(row["line"]) is int and row["scope"] == "dependencies"
                    and _text(row["purl"], 1024) and row["purl"] in refs)
            ref, name = refs[row["purl"]], row["name"]
            require(ref in self.modules and self.lines.get((ref, name)) == row["line"]
                    and all(row[k] == self.modules[ref][k] for k in ("module", "file", "source_sha256")))
            group = self.targets[row["purl"], row["advisory"]]
            require((ref, name) not in group)
            group.append((ref, name))

    def _step(self, key, site=None):
        ref, name = key
        return {**self.modules[ref], "name": name, "line": self.lines[key], "call_line": site}

    def _assess(self, row, used):
        match = build_calls.match(row, self.targets, used)
        if not match:
            return build_calls.evidence([], ["no_reviewed_lua_target"], reviewed=False)
        reasons = set(self.gaps)
        group = self.targets[match]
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
        self.rocks.inputs.confirm()
        self.inputs.confirm()

    def attach(self, inventory, rows, paths):
        build = self.rocks.build
        require(inventory["provider"] == paths.provider == "luarocks"
                and inventory["input_sha256"] == build["lock_sha256"]
                and self.paths.components == paths.components and self.paths.parents == paths.parents)
        by_package = defaultdict(list)
        for ref, item in paths.components.items():
            by_package[item["purl"]].append(ref)
        counts, used = Counter(), set()
        self.confirm()
        for row in rows:
            require(row["component_refs"] == sorted(by_package[row["purl"]]) and row["component_refs"])
            proof = self._assess(row, used)
            row["lua_call_evidence"] = proof
            counts[proof["status"]] += 1
        self.confirm()
        incomplete = self.gaps or any(row["lua_call_evidence"]["reasons"] for row in rows)
        return {"status": "incomplete" if incomplete else "analyzed", "scope": SCOPE,
                "review_sha256": self.review_digest, "sources_sha256": self.sources_digest,
                "lock_sha256": build["lock_sha256"], "luarocks_build_sha256": build["build_sha256"],
                "lua_version": "5.4.9", "entry": self._step(_ENTRY), "modules": list(self.modules.values()),
                "visited": len(self.previous), "counts": dict(counts), "reasons": sorted(self.gaps),
                "unmatched_reviews": len(self.targets) - len(used), "runtime_proven": False}
