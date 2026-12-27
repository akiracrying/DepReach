"""Reconcile saved OCaml call evidence with an approved opam switch."""
from scripts import ocaml_review as review
from scripts.discovery import DependencyPaths
from scripts.reach_explain import _check, _hash, _int
from scripts.shadow_chain import traversal


_STATS = {"status", "scope", "review_sha256", "compiler", "ocaml_version", "switch_sha256",
          "opam_build_sha256", "calls_sha256", "entry", "modules", "visited", "counts", "reasons",
          "unmatched_reviews", "runtime_proven", "visit_modules", "witness_sha256", "selection_sha256"}
_MODULE = {"module", "component_ref", "source_digest", "interface_digest"}
_STEP = _MODULE | {"name", "arity", "line", "call_line"}


def validate(project, bom, rows):
    """The inventory reader has already validated each switch edge and component."""
    stats, build = project["ocaml_calls"], project["opam_build"]
    counts = project["opam_counts"]
    _check(stats.keys() == _STATS and counts["compiler"] == counts["approved_compiler"]
           and stats["switch_sha256"] == build["selection_sha256"] == project["input_sha256"]
           and stats["opam_build_sha256"] == build["build_sha256"]
           and stats["witness_sha256"] == review.witness_sha256(rows)
           and stats["selection_sha256"] == review.selection_sha256(stats)
           and set(stats["reasons"]) <= review.GAPS and len(stats["reasons"]) <= 1)
    _hash(stats["calls_sha256"])
    paths = DependencyPaths(bom, provider="opam")
    review.compiler_ref(paths.components, stats["compiler"], stats["ocaml_version"])
    allowed = set(review.library_refs(paths).values())
    modules = {}
    records = stats["modules"]
    _check(type(records) is list and 2 <= len(records) <= 256)
    for record in records:
        name, ref = record["module"], record["component_ref"]
        _check(record.keys() == _MODULE | {"functions", "visited_bindings"}
               and review.valid_module(name) and name not in modules
               and (ref is None if name == "Main" else ref in allowed)
               and review.valid_fingerprint(record["source_digest"])
               and review.valid_fingerprint(record["interface_digest"]))
        modules[name] = record

    def connected(a, b):
        parent, child = modules[a]["component_ref"], modules[b]["component_ref"]
        return parent == child or (parent or paths.root) in paths.parents.get(child, ())

    visits, capacity, visited = traversal(stats, modules, connected)

    locations = {}

    def check_step(item, depth, previous, terminal):
        name = item["module"]
        module = modules[name]
        _check(item.keys() == _STEP and all(item[field] == module[field] for field in _MODULE)
               and (review.valid_name(item["name"]) if depth else (name, item["name"]) == ("Main", "@init"))
               and visits[depth] == (name, review.binding(item, previous)))
        _int(item["arity"], int(depth > 0), 64 if depth else 0)
        line = _int(item["line"], 1, 10_000_000)
        if terminal:
            _check(item["call_line"] is None)
        else:
            _int(item["call_line"], line, 10_000_000)
        end = item["call_line"] or line
        if name == "Main" and depth:
            _check(end <= entry["line"])
        key = name, item["name"]
        # A shorter witness may terminate at a function that makes another
        # call in a longer witness. Both must identify the same definition.
        prior = locations.get(key)
        if prior:
            _check(prior[:2] == (depth, line) and (terminal or prior[2] in (None, end)))
        if not prior or not terminal:
            locations[key] = depth, line, item["call_line"]
        return key

    entry = stats["entry"]
    check_step(entry, 0, None, True)
    minimum = stats["unmatched_reviews"]
    for row in rows:
        proof = row["ocaml_call_evidence"]
        if not proof["calls_evaluated"]:
            continue
        ref, = row["component_refs"]
        _check(ref in allowed and ref in capacity)
        targets = set()
        for witness in proof["witnesses"]:
            steps = witness["steps"]
            _check(witness["component_ref"] == ref == steps[-1]["component_ref"]
                   and dict(steps[0], call_line=None) == entry)
            seen = set()
            for depth, item in enumerate(steps):
                key = check_step(item, depth, steps[depth - 1] if depth else None, depth == len(steps) - 1)
                _check(key not in seen)
                seen.add(key)
            _check(key not in targets)
            targets.add(key)
        limited = "call_witness_limit" in proof["reasons"]
        # A reviewed function needs an available binding even with no witness.
        _check(targets or visited[ref] < capacity[ref])
        _check(not limited or visited[ref] > len(targets))
        minimum += max(1, len(targets)) + int(limited)
    _check(minimum <= 256)
    # Definitions in a typed unit are ordered. Adjacent spans can share a line.
    for name in modules:
        spans = sorted((start, site or start) for (unit, _), (_, start, site) in locations.items() if unit == name)
        _check(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])))
