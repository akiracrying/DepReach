"""Reconcile a recorded GHC Core path with its selected Cabal components."""
from scripts import cabal_plan, haskell_review as review
from scripts.discovery import DependencyPaths
from scripts.reach_explain import _check, _hash, _int


_STATS = {"status", "scope", "review_sha256", "compiler_id", "plan_sha256", "cabal_build_sha256",
          "calls_sha256", "entry", "modules", "visited", "counts", "reasons", "unmatched_reviews",
          "runtime_proven", "visit_modules", "witness_sha256", "selection_sha256"}
_MODULE = {"unit_id", "component_ref", "component", "module", "source_fingerprint"}
_STEP = _MODULE | {"name", "arity"}


def _modules(stats, usage, refs, executable, edges):
    records = stats["modules"]
    _check(type(records) is list and 2 <= len(records) <= 256)
    modules, bindings, capacity = {}, {}, {}
    total = 0
    for item in records:
        _check(item.keys() == _MODULE | {"functions", "visited_bindings"})
        unit, name = item["unit_id"], item["module"]
        ref = refs[unit]
        component = executable if ref is None else review.module_component(usage.details[ref]["component"])
        _check(item["component_ref"] == ref and item["component"] == component
               and review.valid_module(name) and review.valid_fingerprint(item["source_fingerprint"]))
        key = unit, name
        _check(key not in modules)
        modules[key] = item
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
            parent = visits[-1][0][0]
            _check(parent == key[0] or (parent, key[0]) in edges)
        _check(offsets[key] < len(bindings[key]))
        visits.append((key, modules[key]["visited_bindings"][offsets[key]]))
        offsets[key] += 1
    return modules, visits, capacity


def validate(project, bom, rows):
    """The saved inventory reader already checked the plan, source hashes and unit graph."""
    stats, build = project["haskell_calls"], project["cabal_build"]
    _check(stats.keys() == _STATS and stats["compiler_id"] == build["compiler_id"] == review.COMPILER
           and stats["plan_sha256"] == build["plan_sha256"] == project["input_sha256"]
           and stats["cabal_build_sha256"] == build["build_sha256"]
           and stats["witness_sha256"] == review.witness_sha256(rows)
           and stats["selection_sha256"] == review.selection_sha256(stats)
           and set(stats["reasons"]) <= review.GAPS and len(stats["reasons"]) <= 1)
    _hash(stats["calls_sha256"])
    entry = stats["entry"]
    root, = build["roots"]
    executable = entry["component"]
    _check(entry["unit_id"] == root and entry["component_ref"] is None
           and cabal_plan.valid_component(executable) and executable.startswith("exe:")
           and entry["module"] == "Main" and entry["name"] == "main")
    paths = DependencyPaths(bom, provider="cabal")
    refs, edges = review.library_graph(paths.components, root, executable, usage=paths.usage)
    modules, visits, capacity = _modules(stats, paths.usage, refs, executable, edges)

    def check_step(item, depth, previous):
        key = item["unit_id"], item["module"]
        module = modules[key]
        _check(item.keys() == _STEP and all(item[field] == module[field] for field in _MODULE)
               and review.valid_name(item["name"]) and visits[depth] == (key, review.binding(item, previous)))
        _int(item["arity"], int(depth > 0), 64 if depth else 0)
        return key, item["name"]

    check_step(entry, 0, None)
    visited = dict.fromkeys(capacity, 0)
    for key, _ in visits:
        visited[modules[key]["component_ref"]] += 1
    minimum = stats["unmatched_reviews"]
    for row in rows:
        proof = row["haskell_call_evidence"]
        if not proof["calls_evaluated"]:
            continue
        owners = set(row["component_refs"]) & capacity.keys()
        incomplete = "unreviewed_instances" in proof["reasons"]
        _check(owners and (incomplete or len(owners) == len(row["component_refs"])))
        targets, covered = set(), set()
        for witness in proof["witnesses"]:
            ref, steps = witness["component_ref"], witness["steps"]
            _check(ref in owners and steps[0] == entry and steps[-1]["component_ref"] == ref)
            seen = set()
            for depth, item in enumerate(steps):
                key = check_step(item, depth, steps[depth - 1] if depth else None)
                _check(key not in seen)
                seen.add(key)
            _check(key not in targets)
            targets.add(key)
            covered.add(ref)
        _check(not incomplete or len(covered) < len(row["component_refs"]))
        limited = "call_witness_limit" in proof["reasons"]
        if limited:
            _check(sum(visited[ref] for ref in owners) > len(targets))
        else:
            # A reviewed but unwitnessed target must fit outside the visited
            # bindings. A single function may be reviewed by several advisories.
            unvisited = {ref for ref in owners if visited[ref] < capacity[ref]}
            _check(targets or unvisited)
            _check(incomplete or owners - covered <= unvisited)
        count = max(1, len(targets)) + int(limited)
        if not incomplete:
            count = max(count, len(targets) + len(owners - covered))
        _check(count <= sum(capacity[ref] for ref in owners))
        minimum += count
    _check(minimum <= 256)
