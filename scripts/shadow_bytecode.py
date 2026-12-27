"""Reconcile saved JVM and IL witnesses before projecting anonymous review priorities."""
from collections import Counter

from scripts import build_paths, dotnet_capture, jvm_class, jvm_review, nuget_assets
from scripts.reach_explain import _check, _hash, _int
from scripts.review_catalog import _text


_COMMON = {"status", "scope", "review_sha256", "visited", "counts", "unmatched_reviews", "reasons",
           "runtime_proven", "entry"}
_SITE = {"offset", "opcode", "owner", "name"}
_FLAGS = ("bridge", "synthetic", "default_argument_helper", "static_invoke_helper", "groovy_generated")


def _bind(index, key, value):
    _check(index.setdefault(key, value) == value)


def _route(row, target, dependencies):
    # A recorded call and a resolved package route must name the same installation.
    path, = (p for p in row["dependency_paths"] if p.get("target") == target)
    ref = path["component_ref"]
    _check(ref in row["component_refs"])
    if target is None:
        _check(row["component_refs"] == [ref])
        build_paths._context(path, row["purl"], "scope")
        _check(all(step["scope"] in ("compile", "runtime") for step in path["steps"]))
        dependencies.update(step["purl"] for step in path["steps"])
    else:
        _check(build_paths._context(path, row["purl"], "target")["target"] == target)
    return ref


class _JVM:
    target = None

    def __init__(self, stats, gradle):
        fields = _COMMON | {"java", "entry_sha256", "dependencies", "classes"}
        self.counts = stats.get("method_flag_counts", {})
        if gradle is not None:
            fields |= {"gradle_build_sha256", "classpath_sha256"}
            _check(stats["scope"] == "gradle_main_static_v1")
            for key in ("gradle_build_sha256", "classpath_sha256"):
                _hash(stats[key])
        else:
            _check(stats["scope"] == "jvm_main_static_v1")
        # Older Maven reports have no witness digest. Groovy markers are
        # always bound to the exact method steps in newly emitted evidence.
        if gradle is not None or jvm_review.has_groovy_evidence(self.counts, stats["reasons"]):
            fields.add("witness_sha256")
            _hash(stats["witness_sha256"])
        if "clojure_source_jars" in stats:
            fields.add("clojure_source_jars")
        _check(stats.keys() in (fields, fields | {"method_flag_counts"}))
        _int(stats["java"], 8, 21)
        self.limit = _int(stats["dependencies"], 1, 128) + 1
        self.sources = set()
        if "clojure_source_jars" in stats:
            values = stats["clojure_source_jars"]
            _check(type(values) is list and 1 <= len(values) <= self.limit - 2)
            self.sources = {_hash(value) for value in values}
            _check(values == sorted(self.sources))
        _check(bool(self.sources) == ("clojure_source_unanalyzed" in stats["reasons"]))
        self.classes = _int(stats["classes"], self.limit - len(self.sources), 8192)
        _check(jvm_class.valid_owner(stats["entry"]) and not stats["entry"].startswith(("java/", "jdk/", "sun/")))
        self.entry = (_hash(stats["entry_sha256"]), stats["entry"], *jvm_review._MAIN)
        _check(self.entry[0] not in self.sources)
        self.owners, self.flags, self.targets = {}, {}, {}
        self.archives = None
        if gradle is not None:
            self.targets = {pkg["ref"]: _hash(pkg["jar_sha256"]) for pkg in gradle.values()}
            self.archives = {self.entry[0], *self.targets.values()}
            _check(len(self.archives) == self.limit == len(gradle) + 1)
            _check(self.sources <= self.archives)
        if "method_flag_counts" in stats:
            _check(type(self.counts) is dict and self.counts and self.counts.keys() <= set(_FLAGS))
            for flag, value in self.counts.items():
                # The public static main is included even without a witness.
                reserved = int(flag in ("static_invoke_helper", "default_argument_helper"))
                _int(value, 1, stats["visited"] - reserved)

    def method(self, step):
        fields = _SITE | {"descriptor", "jar_sha256"}
        _check(step.keys() in (fields, fields | {"method_flags"}))
        digest = _hash(step["jar_sha256"])
        _check(digest not in self.sources)
        _check(self.archives is None or digest in self.archives)
        owner, name, desc = jvm_review._identity(step)
        _check(not owner.startswith(("java/", "jdk/", "sun/")))
        _check(name != "<init>" or desc.endswith(")V"))
        _bind(self.owners, owner, digest)
        key = digest, owner, name, desc
        flags = step.get("method_flags", [])
        if "method_flags" in step:
            _check(type(flags) is list and 1 <= len(flags) <= len(_FLAGS)
                   and flags == [f for f in _FLAGS if f in flags])
            if "default_argument_helper" in flags:
                _check(jvm_review._SCALA_DEFAULT.fullmatch(name) or "synthetic" in flags and (
                    name.endswith("$default") and name != "$default"
                    or name == "<init>" and desc.endswith("I" + jvm_review._CONSTRUCTOR_MARKER)))
            if "static_invoke_helper" in flags:
                _check(name == "invokeStatic" and "$" in owner.rsplit("/", 1)[-1])
        _bind(self.flags, key, tuple(flags))
        return key

    @staticmethod
    def edge(caller, callee):
        op = caller["opcode"]
        # A three-byte invoke must leave at least one successor in a 65535-byte body.
        _int(caller["offset"], 0, 65531)
        _check(op in ("invokestatic", "invokevirtual", "invokespecial"))
        # Instance calls reserve one of the JVM's 255 parameter slots for the receiver.
        _check(op == "invokestatic" or jvm_class._slots(callee["descriptor"]) < 255)
        if "static_invoke_helper" in callee.get("method_flags", ()):
            _check(op == "invokestatic")
        if callee["name"] == "<init>":
            _check(op == "invokespecial")
        elif op == "invokespecial":
            _check(caller["owner"] == callee["owner"])

    def finish(self, visited):
        used = set(self.owners.values())
        _check(len(used) + len(self.sources) <= self.limit)
        # Every binary JAR contributes a distinct class, including the ones
        # missing from the saved witnesses. Source-only JARs cannot do so.
        unseen_archives = self.limit - len(self.sources) - len(used)
        _check(len(self.owners) + unseen_archives <= self.classes)
        visible = Counter(flag for flags in self.flags.values() for flag in flags)
        unseen = visited - len(self.flags)
        _check(all(visible[f] <= self.counts.get(f, 0) <= visible[f] + unseen for f in _FLAGS))


class _IL:
    def __init__(self, stats):
        _check(stats.keys() == _COMMON | {"target", "assemblies", "methods", "il_sha256"})
        _hash(stats["il_sha256"])
        self.limit = _int(stats["assemblies"], 2, 65)
        _int(stats["methods"], max(self.limit, stats["visited"]), 20_000)
        self.target = stats["target"]
        _check(_text(self.target, 257))
        framework, slash, rid = self.target.partition("/")
        _check(framework in ("net8.0", "net9.0", "net10.0")
               and nuget_assets.valid_target(framework, rid if slash else None))
        self.mvids, self.digests, self.tokens, self.methods = {}, {}, {}, {}
        entry = stats["entry"]
        self.entry = self.method(entry)
        _check(stats["scope"] == dotnet_capture.entry_scope(entry)
               and entry["offset"] is None and entry["opcode"] is None)

    def method(self, step):
        _check(step.keys() == _SITE | {"signature", "sha256", "mvid", "token"})
        digest, mvid = _hash(step["sha256"]), step["mvid"]
        _check(_text(mvid, 36, dotnet_capture._GUID) and int(mvid.replace("-", ""), 16))
        _bind(self.mvids, digest, mvid)
        _bind(self.digests, mvid, digest)
        token = _int(step["token"], 0x06000001, 0x06ffffff)
        symbol = dotnet_capture._symbol(step)
        _check(step["name"] != ".cctor")
        _bind(self.tokens, (digest, token), symbol)
        _bind(self.methods, (digest, symbol), token)
        return digest, symbol

    @staticmethod
    def edge(caller, callee):
        op = caller["opcode"]
        _int(caller["offset"])
        _check(op in ("call", "newobj", "callvirt"))
        if op == "newobj":
            _check(callee["name"] == ".ctor")
        if op == "callvirt":
            _check(callee["name"] != ".ctor" and callee["signature"].startswith("instance "))

    def finish(self, visited):
        _check(len(self.mvids) <= self.limit and len(self.methods) <= visited)


def _validate(language, stats, rows, gradle):
    _check(language == "jvm" or (language == "dotnet" and gradle is None))
    graph = _JVM(stats, gradle) if language == "jvm" else _IL(stats)
    # build_calls.walk keeps exactly one predecessor per visited method.
    # A shared prefix is valid. Two paths cannot disagree about a site or prefix.
    previous, edges, packages = {graph.entry: None}, {}, {}
    dependencies = set()
    minimum = stats["unmatched_reviews"]
    for row in rows:
        proof = row[language + "_call_evidence"]
        _check(proof.get("target") == graph.target)
        if proof["status"] == "unsupported":
            _check(not proof["witnesses"])
            continue
        minimum += max(1, len(proof["witnesses"]) + int("call_witness_limit" in proof["reasons"]))
        if gradle is not None:
            ref = gradle[row["purl"]]["ref"]
            _check(ref in row["component_refs"])
            _check(graph.targets[ref] not in graph.sources)
        else:
            ref = _route(row, graph.target, dependencies)
        seen = set()
        for witness in proof["witnesses"]:
            _check(witness.get("target") == graph.target and witness["component_ref"] == ref)
            steps = witness["steps"]
            before = graph.method(steps[0])
            _check(before == graph.entry)
            for caller, callee in zip(steps, steps[1:]):
                current = graph.method(callee)
                graph.edge(caller, callee)
                site = before, caller["offset"]
                if language == "jvm":
                    # Every supported JVM invocation occupies three bytes.
                    # A second call cannot start inside the first one's operands.
                    _check(all((before, caller["offset"] + d) not in edges for d in (-2, -1, 1, 2)))
                _bind(edges, site, (caller["opcode"], current))
                _bind(previous, current, site)
                before = current
            _check(steps[-1]["opcode"] is None and steps[-1]["offset"] is None)
            _check(before not in seen and before[0] != graph.entry[0])
            seen.add(before)
            _bind(packages, before[0], ref)
            if language == "jvm":
                _bind(graph.targets, ref, before[0])
    _check(len(previous) <= stats["visited"] and 1 <= minimum <= 256)
    _check(len(dependencies) < graph.limit)
    graph.finish(stats["visited"])
    if language == "jvm" and "witness_sha256" in stats:
        _check(stats["witness_sha256"] == jvm_review.witness_sha256(rows))


def validate(language: str, stats: dict, rows: list[dict], *, gradle=None) -> None:
    """Validate adapter-specific details of an already checked saved CI run."""
    try:
        _validate(language, stats, rows, gradle)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError):
        raise ValueError("invalid_reachability_evidence") from None
