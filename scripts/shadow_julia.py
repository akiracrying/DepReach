"""Reconcile saved Julia witnesses with the approved environment before ranking."""
from scripts import julia_review, julia_syntax
from scripts.discovery import DependencyPaths
from scripts.reach_explain import _check, _hash, _int


_STATS = {"status", "scope", "review_sha256", "julia_version", "manifest_sha256", "julia_build_sha256",
          "calls_sha256", "entry", "units", "visited", "counts", "reasons", "unmatched_reviews",
          "runtime_proven", "witness_sha256", "selection_sha256"}
_STEP = {"module", "component_ref", "symbol", "arity", "sha256", "line", "call_line", "namespace"}


def _units(stats, paths):
    records = stats["units"]
    _check(type(records) is list and 2 <= len(records) <= 128)
    units, visited, names, digests = {}, {}, set(), set()
    functions = 0
    packages = {item["name"] for item in paths.components.values()}
    for item in records:
        _check(item.keys() == {"module", "component_ref", "sha256", "lines", "functions", "exports", "visited_bindings"})
        ref, name, digest = item["component_ref"], item["module"], _hash(item["sha256"])
        _check(julia_syntax.valid_module(name) and name.casefold() not in names and digest not in digests
               and ref not in units and (name not in packages if ref is None else
                                         ref in paths.previous and paths.components[ref]["name"] == name))
        names.add(name.casefold())
        digests.add(digest)
        count = _int(item["functions"], 1, 20000 - functions)
        functions += count
        exports, bindings = item["exports"], item["visited_bindings"]
        _check(type(exports) is list and len(exports) <= count and exports == sorted(set(exports))
               and all(julia_syntax.valid_symbol(symbol) for symbol in exports)
               and type(bindings) is list and len(bindings) <= count)
        _int(item["lines"], count + 2 + bool(exports), (1 << 20) + 1)
        units[ref] = item
        visited[ref] = {_hash(d) for d in bindings}
        _check(len(visited[ref]) == len(bindings))
    _check(None in units and [u["module"] for u in records] == sorted(u["module"] for u in records)
           and sum(map(len, visited.values())) == stats["visited"])
    if "call_depth_limit" in stats["reasons"]:
        _check(65 <= stats["visited"] < functions)
    return units, visited


def _layout(units, declarations, sites):
    """Reserve enough physical lines for headers, method bodies and closing ends."""
    starts = {ref: [] for ref in units}
    calls = {}
    imports = set()
    for key, (line, _) in declarations.items():
        starts[key[0]].append((line, key))
    for (ref, site), (caller, callee) in sites.items():
        calls.setdefault(caller, set()).add(site)
        if ref != callee[0]:
            imports.add(ref)
    for ref, methods in starts.items():
        unit = units[ref]
        header = 1 + bool(unit["exports"]) + (ref in imports)
        required = header + unit["functions"] + 1
        last = header
        for line, key in sorted(methods):
            _check(line > last)
            body = calls.get(key, {line})
            # A call on the declaration line is the entire short-form body.
            _check(line not in body or len(body) == 1)
            last = line if line in body else max(body) + 1
            required += last - line
        _check(last < unit["lines"] and required <= unit["lines"])


def validate(project, bom, rows):
    # watch._load has already verified the General UUIDs, trees and project graph.
    stats, build = project["julia_calls"], project["julia_build"]
    _check(stats.keys() == _STATS and stats["julia_version"] == julia_review.VERSION
           and stats["manifest_sha256"] == build["manifest_sha256"] == project["input_sha256"]
           and stats["julia_build_sha256"] == build["build_sha256"]
           and stats["selection_sha256"] == julia_review.selection_sha256(stats)
           and stats["witness_sha256"] == julia_review.witness_sha256(rows)
           and set(stats["reasons"]) <= julia_review.GAPS)
    _hash(stats["calls_sha256"])
    paths = DependencyPaths(bom, provider="julia")
    units, visited = _units(stats, paths)
    entry = stats["entry"]
    _check(entry["component_ref"] is None and entry["call_line"] is None and entry["namespace"] is None)
    declarations, locations, sites = {}, {}, {}

    def declare(step, before=None):
        _check(step.keys() == _STEP)
        ref, symbol = step["component_ref"], step["symbol"]
        unit = units[ref]
        key = ref, symbol, _int(step["arity"], 0, 32)
        line = _int(step["line"], 2, unit["lines"] - 1)
        _check(julia_syntax.valid_symbol(symbol) and step["module"] == unit["module"]
               and step["sha256"] == unit["sha256"] and julia_review.binding(step, before) in visited[ref]
               and declarations.setdefault(key, (line, before)) == (line, before)
               and locations.setdefault((ref, line), key) == key)
        return key

    start = declare(entry)
    minimum = stats["unmatched_reviews"]
    for row in rows:
        proof = row["julia_call_evidence"]
        if not proof["calls_evaluated"]:
            continue
        owner, = row["component_refs"]
        _check(owner in units and units[owner]["exports"] and paths.components[owner]["purl"] == row["purl"])
        targets = set()
        for witness in proof["witnesses"]:
            steps = witness["steps"]
            caller = declare(steps[0])
            _check(caller == start)
            for before, after in zip(steps, steps[1:]):
                callee = declare(after, before)
                ref = caller[0]
                site = _int(before["call_line"], before["line"], units[ref]["lines"] - 1)
                _check(sites.setdefault((ref, site), (caller, callee)) == (caller, callee))
                if before["namespace"] is None:
                    _check(ref == callee[0])
                else:
                    _check(callee[0] is not None and before["namespace"] == after["module"]
                           and callee[1] in units[callee[0]]["exports"]
                           and (ref or paths.root) in paths.parents[callee[0]])
                caller = callee
            _check(steps[-1]["call_line"] is None and steps[-1]["namespace"] is None
                   and caller[0] == owner and caller[1] in units[owner]["exports"] and caller not in targets)
            targets.add(caller)
        required = max(1, len(targets)) + int("call_witness_limit" in proof["reasons"])
        _check(required <= units[owner]["functions"])
        minimum += required
    _check(minimum <= 256 and len(declarations) <= stats["visited"])
    _layout(units, declarations, sites)
