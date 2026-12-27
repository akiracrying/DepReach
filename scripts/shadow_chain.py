"""Validate saved traversals where each function can call at most one successor."""
from scripts.reach_explain import _check, _hash, _int


def traversal(stats, modules, connected):
    """Check visit order, binding capacity and every transition, including hidden suffixes."""
    capacity, bindings = {}, {}
    total = 0
    for key, item in modules.items():
        ref = item["component_ref"]
        size = _int(item["functions"], 1, 20000 - total)
        total += size
        capacity[ref] = capacity.get(ref, 0) + size
        seen = item["visited_bindings"]
        _check(type(seen) is list and len(seen) <= size)
        bindings[key] = {_hash(digest) for digest in seen}
        _check(len(bindings[key]) == len(seen))
    _check(list(modules) == sorted(modules) and sum(map(len, bindings.values())) == stats["visited"])
    # The supported subset has just one outgoing head application per body.
    _int(stats["visited"], 1, 65)
    if "call_depth_limit" in stats["reasons"]:
        _check(stats["visited"] == 65 and total > 65)
    order = stats["visit_modules"]
    _check(type(order) is list and len(order) == stats["visited"])
    keys, offsets, visits = list(modules), dict.fromkeys(modules, 0), []
    for index in order:
        key = keys[_int(index, 0, len(keys) - 1)]
        if visits:
            _check(connected(visits[-1][0], key))
        _check(offsets[key] < len(bindings[key]))
        visits.append((key, modules[key]["visited_bindings"][offsets[key]]))
        offsets[key] += 1
    visited = dict.fromkeys(capacity, 0)
    for key, _ in visits:
        visited[modules[key]["component_ref"]] += 1
    return visits, capacity, visited
