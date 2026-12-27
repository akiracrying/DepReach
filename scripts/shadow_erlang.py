"""Reconcile saved BEAM call witnesses with the approved Rebar, Mix or Gleam selection."""
from collections import Counter

from scripts import erlang_review
from scripts.reach_explain import _check, _hash, _int


_STATS = {"status", "scope", "review_sha256", "visited", "counts", "unmatched_reviews", "reasons",
          "runtime_proven", "entry", "otp", "lock_sha256", "modules", "witness_sha256"}
_MFA = {"module", "function", "arity"}
_STEP = _MFA | {"beam_sha256", "component_ref", "offset", "opcode"}
_LOCAL = {"call", "call_only", "call_last"}
_REMOTE = {"call_ext", "call_ext_only", "call_ext_last"}
_GAPS = {"dynamic_apply", "dynamic_fun", "builtin_operation", "unresolved_call", "unexported_call",
         "call_depth_limit"}
_ELIXIR_GAPS = _GAPS | {"generated_function", "protocol_dispatch"}
_GLEAM_GAPS = _GAPS | {"generated_function", "unapproved_dependency_call"}


def _modules(stats, components, mode):
    records = stats["modules"]
    _check(type(records) is list and 2 <= len(records) <= 256)
    modules, names, digests = {}, set(), set()
    for item in records:
        _check(item.keys() == {"module", "component_ref", "beam_sha256", "functions"})
        name, ref = item["module"], item["component_ref"]
        _check(erlang_review.valid_module(name, **mode) and name.casefold() not in names)
        digest = _hash(item["beam_sha256"])
        _check(digest not in digests and (ref is None or ref in components))
        names.add(name.casefold())
        digests.add(digest)
        _int(item["functions"], 1, 4096)
        modules[name] = item
    _check(list(modules) == sorted(modules))
    return modules


def _step(step, modules, mode):
    _check(step.keys() == _STEP)
    key = erlang_review.identity(step, **mode)
    owner = modules[key[0]]
    _check(step["beam_sha256"] == owner["beam_sha256"] and step["component_ref"] == owner["component_ref"])
    return key


def _trace(witness, entry, modules, previous, sites, mode, graph):
    steps = witness["steps"]
    caller = _step(steps[0], modules, mode)
    _check(caller == entry)
    for before, after in zip(steps, steps[1:]):
        callee = _step(after, modules, mode)
        if graph is not None:
            source, dest = before["component_ref"], after["component_ref"]
            _check(source == dest or dest in graph[source])
        op = before["opcode"]
        _check(op in _REMOTE or (op in _LOCAL and caller[0] == callee[0]))
        offset = _int(before["offset"], 8, (4 << 20) - 1)
        # Offsets start at the first instruction in the module. A site cannot
        # denote two instructions, even in witnesses for different advisories.
        site = caller[0], offset
        edge = caller, op, callee
        _check(sites.setdefault(site, edge) == edge and previous.setdefault(callee, site) == site)
        caller = callee
    last = steps[-1]
    _check(last["offset"] is None and last["opcode"] is None and last["component_ref"] == witness["component_ref"])
    return caller


def _positions(modules, sites):
    # Reserve the container, five required chunks, Code header, four table
    # counts, end opcode and one export/local table record per function.
    overhead = 12 + 5 * 8 + 20 + 4 * 4 + 1
    sizes = {name: overhead + 12 * item["functions"] for name, item in modules.items()}
    seen, previous, end = set(), None, 0
    for (name, offset), (caller, op, callee) in sorted(sites.items()):
        if previous != caller:
            _check(caller not in seen)
            seen.add(caller)
            if previous is None or previous[0] != name:
                end = 0
            # Each function starts with label, func_info and entry label.
            end += 8
        _check(offset >= end)
        # Opcode, arity, label/import and optionally stack deallocation.
        end = offset + 3 + int(callee[2] >= 16) + int(op.endswith("_last"))
        sizes[name] = overhead + 12 * modules[name]["functions"] + end
        _check(sizes[name] <= 4 << 20)
        previous = caller
    _check(sum(sizes.values()) <= 64 << 20)


def _gleam_capacity(graph, modules, missed_refs):
    # A missing BEAM owner breaks the route even when the lock contains the
    # complete chain. Unvisited targets outside this closure consume no slots.
    capacity = Counter()
    for item in modules.values():
        capacity[item["component_ref"]] += item["functions"]
    _check(capacity.keys() <= graph.keys())
    reached = frontier = {None}
    for _ in range(64):
        frontier = {ref for source in frontier for ref in graph[source] if ref in capacity} - reached
        if not frontier:
            break
        reached |= frontier
    return sum(capacity[ref] for ref in reached) - len(missed_refs & reached)


def validate(project, bom, rows):
    # watch._load already reconstructed the graph, instance references and
    # selection digest. The receipt deliberately keeps private aliases local.
    elixir = project["provider"] == "hex"
    gleam = project["provider"] == "gleam"
    mode = {"elixir": elixir, "gleam": gleam}
    graph = None
    lock_key = "lock_sha256"
    compiler = {}
    gaps = _GAPS
    if gleam:
        language, receipt = "gleam", "gleam_build"
        build = project[receipt]
        lock_key = "manifest_sha256"
        compiler = erlang_review.GLEAM_COMPILER
        gaps = _GLEAM_GAPS
        _check(build["project_sha256"] == project["manifest_sha256"])
        graph = erlang_review.gleam_graph(build, project["gleam_counts"], bom)
    elif elixir:
        language, receipt = "elixir", "mix_build"
        build = project[receipt]
        gaps = _ELIXIR_GAPS
        _check("graph" not in build and build["environment"] == "prod"
               and build["manifest_sha256"] == project["manifest_sha256"]
               and build["selected"] == len(bom["components"]))
    else:
        language, receipt = "erlang", "rebar_build"
        build = project[receipt]
        _check(project["provider"] == "rebar" and build["graph"] is True)
    stats = project[language + "_calls"]
    digest_key = receipt + "_sha256"
    _check(stats.keys() == _STATS | {digest_key} | compiler.keys()
           and all(stats[key] == value for key, value in compiler.items())
           and stats["lock_sha256"] == build[lock_key] == project["input_sha256"]
           and stats[digest_key] == build["build_sha256"]
           and stats["witness_sha256"] == erlang_review.witness_sha256(rows, **mode))
    _int(stats["otp"], 27, 27)
    components = {item["bom-ref"]: item["purl"] for item in bom["components"]}
    modules = _modules(stats, components, mode)
    owners = {item["component_ref"] for item in modules.values()} - {None}
    _check(owners and stats["entry"].keys() == _MFA)
    entry = erlang_review.identity(stats["entry"], **mode)
    _check(modules[entry[0]]["component_ref"] is None and (not gleam or entry[1:] == ("main", 0)))
    functions = _int(sum(item["functions"] for item in modules.values()), len(modules), 20_000)
    visited = _int(stats["visited"], 1, functions)
    # The approved modules fit within the full walk's node and edge budgets.
    _check(set(stats["reasons"]) <= gaps)
    if "call_depth_limit" in stats["reasons"]:
        _check(65 <= visited < functions)
    previous, sites = {entry: None}, {}
    minimum = stats["unmatched_reviews"]
    missed_refs, missed_packages = set(), set()
    for row in rows:
        proof = row[language + "_call_evidence"]
        if not proof["calls_evaluated"]:
            continue
        refs = set(row["component_refs"])
        _check(refs & owners and all(components[ref] == row["purl"] for ref in refs))
        targets, represented = set(), set()
        for path in proof["witnesses"]:
            target = _trace(path, entry, modules, previous, sites, mode, graph)
            _check(target not in targets and path["component_ref"] in refs)
            targets.add(target)
            represented.add(path["component_ref"])
        partial = "unreviewed_instances" in proof["reasons"]
        limited = "call_witness_limit" in proof["reasons"]
        unwitnessed = set() if partial else refs - represented
        if partial:
            _check(represented < refs)
            if not targets:
                missed_packages.add(row["purl"])
        else:
            _check(refs <= owners)
            if not limited:
                missed_refs.update(unwitnessed)
        if limited:
            _check(visited > len(targets) + 1)
        minimum += max(1, len(targets) + max(int(limited), len(unwitnessed)))
    # Each reviewed but unwitnessed installation needs at least one unvisited
    # function. With partial coverage only the package may be known.
    visible = Counter(key[0] for key in previous)
    _check(all(count <= modules[name]["functions"] for name, count in visible.items()))
    spare = {item["component_ref"] for name, item in modules.items()
             if item["component_ref"] and visible[name] < item["functions"]}
    _check(missed_refs <= spare and missed_packages <= {components[ref] for ref in spare})
    missing = len(missed_refs) + len(missed_packages - {components[ref] for ref in missed_refs})
    _check(minimum <= 256 and len(previous) <= visited <= functions - missing)
    if gleam:
        _check(visited <= _gleam_capacity(graph, modules, missed_refs))
    _positions(modules, sites)
