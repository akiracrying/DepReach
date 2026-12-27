"""Verify saved Clang witnesses locally before offering opaque ranking candidates."""
from scripts import cpp_review as cpp
from scripts.discovery import DependencyPaths
from scripts.reach_explain import _check, _hash, _int, _same
from scripts.review_catalog import _text


def _objects(stats, paths):
    records = stats["objects"]
    _check(type(records) is list and 2 <= len(records) <= 128)
    units, hashes, bindings = {}, set(), {}
    total = functions = visited = 0
    for row in records:
        name, ref = row["name"], row["component_ref"]
        _check(row.keys() == {"name", "component_ref", "ir_sha256", "object_sha256", "lines", "size",
                              "functions", "visited_bindings"} and cpp.valid_name(name) and name not in units
               and cpp.selected(paths, ref) and _hash(row["object_sha256"]) not in hashes)
        hashes.add(row["object_sha256"])
        _hash(row["ir_sha256"])
        total += _int(row["size"], 64, 8 << 20)
        functions += _int(row["functions"], 1, 4096)
        _int(row["lines"], 1 + 3 * row["functions"], 100000)
        values = row["visited_bindings"]
        _check(type(values) is list and len(values) <= row["functions"])
        bindings[name] = {_hash(value) for value in values}
        _check(len(bindings[name]) == len(values))
        visited += len(values)
        units[name] = row
    _check(visited == stats["visited"] and functions <= 10000 and total <= 32 << 20)
    if "call_depth_limit" in stats["reasons"]:
        _check(65 <= visited < functions)
    return units, bindings


def _layout(units, definitions, sites):
    """Reserve the triple, distinct function bodies, terminators and closing braces."""
    last_site = {}
    for (_, line), (source, _) in sites.items():
        last_site[source] = max(last_site.get(source, 0), line)
    for name, unit in units.items():
        sequence = sorted((s["offset"], s["size"]) for (owner, _), s in definitions.items() if owner == name)
        _check(all(a + size <= b for (a, size), (b, _) in zip(sequence, sequence[1:])))
        previous, space = 1, 0
        starts = sorted((s["line"], key) for key, s in definitions.items() if key[0] == name)
        for line, key in starts:
            _check(line > previous)
            space += (line - previous - 1) // 3
            previous = last_site.get(key, line) + 2
        _check(previous <= unit["lines"])
        space += (unit["lines"] - previous) // 3
        _check(unit["functions"] <= len(starts) + space)


def validate(project, bom, rows):
    stats = project["cpp_calls"]
    build = project[project["provider"] + "_build"]
    _check(stats.keys() == {"scope", "review_sha256", "build_selection_sha256", "status", "runtime_proven",
                            "entry", "objects", "visited", "counts", "reasons", "unmatched_reviews",
                            "witness_sha256", "selection_sha256"}
           and stats["build_selection_sha256"] == build["selection_sha256"] and stats["scope"] == cpp.SCOPE
           and stats["selection_sha256"] == cpp.digest({k: v for k, v in stats.items() if k != "selection_sha256"})
           and stats["witness_sha256"] == cpp.digest([row["cpp_call_evidence"] for row in rows])
           and set(stats["reasons"]) <= cpp.GAPS)
    paths = DependencyPaths(bom, provider=project["provider"])
    units, bindings = _objects(stats, paths)
    entry, definitions, sites, exports = stats["entry"], {}, {}, {}

    def declare(step, parent):
        _check(step.keys() == {"object", "component_ref", "symbol", "local", "line", "call_line",
                               "object_sha256", "ir_sha256", "offset", "size"})
        name, symbol = step["object"], step["symbol"]
        unit = units[name]
        _check(_text(symbol, 256, cpp.SYMBOL) and type(step["local"]) is bool
               and all(step[k] == unit[k] for k in ("ir_sha256", "object_sha256", "component_ref"))
               and cpp.binding(step, parent) in bindings[name])
        _int(step["line"], 2, unit["lines"] - 1)
        _int(step["offset"], 64, unit["size"] - _int(step["size"], 1, unit["size"]))
        key = name, symbol
        if not step["local"]:
            _check(exports.setdefault(symbol, name) == name)
        identity = dict(step, call_line=None)
        _same(definitions.setdefault(key, identity), identity)
        return key

    declare(entry, None)
    _check(entry["component_ref"] is None and entry["local"] is False and entry["call_line"] is None)
    by_ref = {unit["component_ref"] for unit in units.values()}
    for row in rows:
        proof = row["cpp_call_evidence"]
        if proof["calls_evaluated"]:
            _check(len(by_ref.intersection(row["component_refs"])) == 1)
        targets = set()
        for witness in proof["witnesses"]:
            steps = witness["steps"]
            _same(dict(steps[0], call_line=None), entry)
            seen = set()
            parent = None
            for step in steps:
                key = declare(step, parent)
                _check(key not in seen)
                seen.add(key)
                if parent is not None:
                    _check((not step["local"] or step["object"] == parent["object"])
                           and cpp.connected(paths, parent["component_ref"], step["component_ref"]))
                    unit = units[parent["object"]]
                    site = _int(parent["call_line"], parent["line"] + 1, unit["lines"] - 1)
                    edge = ((parent["object"], parent["symbol"]), key)
                    _check(sites.setdefault((parent["object"], site), edge) == edge)
                parent = step
            _check(parent["component_ref"] == witness["component_ref"] and parent["local"] is False
                   and parent["call_line"] is None and key not in targets)
            targets.add(key)
    _check(len(definitions) <= stats["visited"])
    _layout(units, definitions, sites)
