"""Reconcile Deno npm instance ownership, visits and reviewed targets before ranking."""
from collections import Counter, defaultdict
import re

from scripts import build_calls, deno_esm, deno_review as review
from scripts.discovery import DependencyPaths
from scripts.reach_explain import _check, _hash, _int, _same
from scripts.review_catalog import _text


_STATS = {"status", "scope", "review_sha256", "sources_sha256", "lock_sha256", "deno_build_sha256",
          "deno_version", "parser_versions", "entry", "modules", "targets", "visits", "visited", "counts",
          "reasons", "unmatched_reviews", "runtime_proven", "witness_sha256", "selection_sha256"}
_OWNER = {"component_ref", "file", "deno_id", "source_sha256"}
_STEP = _OWNER | {"name", "line", "call_line"}
_BINDING = {"component_ref", "name_sha256", "line"}
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+_-]{0,127}")


def _modules(records, paths):
    _check(type(records) is list and 2 <= len(records) <= 256)
    modules, copies = {}, {}
    total = 0
    for i, record in enumerate(records):
        ref = record["component_ref"]
        _check(record.keys() == _OWNER | {"functions", "lines"} and ref not in modules
               and review.valid_file(record["file"], entry=i == 0))
        _hash(record["source_sha256"])
        _int(record["lines"], 1, (256 << 10) + 1)
        total += _int(record["functions"], int(i == 0), 20_000 - total)
        if i:
            _check(ref in paths.deno and ref in paths.previous and record["deno_id"] == paths.deno[ref]["deno_id"])
            purl = paths.components[ref]["purl"]
            identity = {k: record[k] for k in ("file", "source_sha256", "lines", "functions")}
            _check(copies.setdefault(purl, identity) == identity)
        else:
            _check(ref is None and record["deno_id"] is None)
        modules[ref] = record
    return modules, total


def _traversal(stats, paths, modules, capacity):
    """Check all visits, including the ones outside the reported witness paths."""
    visits = stats["visits"]
    _check(type(visits) is list and len(visits) == _int(stats["visited"], 1, capacity))
    init = review.digest("@init")
    depths, seen, sites, declarations = [], {}, {}, {}
    symbols = defaultdict(set)

    def bind(row, exported):
        ref, name = row["component_ref"], _hash(row["name_sha256"])
        _check(ref in modules and type(exported) is bool)
        line = _int(row["line"], 1, modules[ref]["lines"])
        purl = None if ref is None else paths.components[ref]["purl"]
        # Peer contexts share source declarations even where their calls resolve differently.
        _check(declarations.setdefault((purl, name), (line, exported)) == (line, exported))
        symbols[purl].add(name)
        _check(len(symbols[purl]) <= modules[ref]["functions"])
        return ref, name

    parent = 0
    for i, visit in enumerate(visits):
        _check(visit.keys() == _BINDING | {"parent", "site", "exported"})
        ref, name = bind(visit, visit["exported"])
        _check((ref, name) not in seen and (name == init) == (i == 0))
        seen[ref, name] = i
        if not i:
            _check(ref is None and visit["parent"] is None and visit["site"] is None
                   and visit["line"] == 1 and not visit["exported"])
            depths.append(0)
            continue
        parent = _int(visit["parent"], parent, i - 1)
        caller = visits[parent]
        owner = caller["component_ref"]
        if ref != owner:
            _check(ref is not None and visit["exported"] and (owner or paths.root) in paths.parents[ref])
        site = _int(visit["site"], sites.get(parent, caller["line"]), modules[owner]["lines"])
        sites[parent] = site
        depths.append(depths[parent] + 1)
        _check(depths[-1] <= 64)
    if "call_depth_limit" in stats["reasons"]:
        _check(depths[-1] == 64 and len(visits) < capacity)
    if review.LINK_GAPS.intersection(stats["reasons"]):
        _check(len(visits) == 1 and set(stats["reasons"]) <= review.LINK_GAPS)
    targets = stats["targets"]
    _check(type(targets) is list and 1 <= len(targets) <= 256)
    groups = defaultdict(list)
    for row in targets:
        _check(row.keys() == _BINDING | {"advisory_sha256"})
        ref, name = bind(row, True)
        _check(ref is not None and name != init)
        key = paths.components[ref]["purl"], _hash(row["advisory_sha256"])
        _check((ref, name) not in groups[key])
        groups[key].append((ref, name))
    return groups, seen


def _step(step, module, visit, call_line):
    name = step["name"]
    _check(step.keys() == _STEP and all(step[k] == module[k] for k in _OWNER)
           and (name == "@init" if visit["parent"] is None else deno_esm.valid_name(name))
           and review.digest(name) == visit["name_sha256"] and _int(step["line"], 1) == visit["line"])
    _same(step["call_line"], call_line)


def _witness(path, advisory, end, modules, visits):
    """Walk backwards to the entry, binding each outgoing site to the next visit."""
    _check(path.keys() == {"advisory", "component_ref", "steps"} and path["advisory"] == advisory
           and path["component_ref"] == visits[end]["component_ref"]
           and type(path["steps"]) is list and 2 <= len(path["steps"]) <= 65)
    site = None
    for step in reversed(path["steps"]):
        _check(end is not None)
        visit = visits[end]
        _step(step, modules[visit["component_ref"]], visit, site)
        end, site = visit["parent"], visit["site"]
    _check(end is None)


def validate(project, bom, rows):
    """Validate a saved CI snapshot without rereading the protected source files."""
    stats, build = project["deno_calls"], project["deno_build"]
    _check(stats.keys() == _STATS and stats["scope"] == review.SCOPE and stats["deno_version"] == "2.9.10"
           and stats["lock_sha256"] == build["lock_sha256"] == project["input_sha256"]
           and stats["deno_build_sha256"] == build["build_sha256"] and stats["runtime_proven"] is False
           and stats["witness_sha256"] == review.witness_sha256(rows)
           and stats["selection_sha256"] == review.selection_sha256(stats)
           and stats["reasons"] == sorted(set(stats["reasons"])) and set(stats["reasons"]) <= review.GAPS)
    _hash(stats["review_sha256"])
    _hash(stats["sources_sha256"])
    versions = stats["parser_versions"]
    _check(versions.keys() == set(review.PARSERS) and all(_text(v, 128, _VERSION) for v in versions.values()))
    paths = DependencyPaths(bom, provider="deno")
    modules, capacity = _modules(stats["modules"], paths)
    groups, seen = _traversal(stats, paths, modules, capacity)
    _step(stats["entry"], modules[None], stats["visits"][0], None)
    refs = defaultdict(list)
    for ref, component in paths.components.items():
        refs[component["purl"]].append(ref)
    counts, used = Counter(), set()
    for row in rows:
        purl = row["purl"]
        _check(refs[purl] and row["component_refs"] == sorted(refs[purl]))
        matches = {identity for identity in (row["cve"], *row.get("aliases", []))
                   if (purl, review.digest(identity)) in groups}
        _check(len(matches) <= 1)
        proof = row["deno_call_evidence"]
        if matches:
            advisory = matches.pop()
            key = purl, review.digest(advisory)
            _check(key not in used)
            used.add(key)
            targets = groups[key]
            reasons = set(stats["reasons"])
            if {ref for ref, _ in targets} != set(refs[purl]):
                reasons.add("unreviewed_instances")
            reached = [seen[t] for t in targets if t in seen]
            if len(reached) > 8:
                reasons.add("call_witness_limit")
            witnesses = proof["witnesses"]
            _check(type(witnesses) is list and len(witnesses) == min(len(reached), 8))
            for path, end in zip(witnesses, reached[:8]):
                _witness(path, advisory, end, modules, stats["visits"])
            _same(proof, build_calls.evidence(witnesses, reasons, reviewed=True))
        else:
            _same(proof, build_calls.evidence([], ["no_reviewed_deno_target"], reviewed=False))
        counts[proof["status"]] += 1
    _same(stats["counts"], dict(counts))
    _int(stats["unmatched_reviews"], len(groups) - len(used), len(groups) - len(used))
    incomplete = stats["reasons"] or any(row["deno_call_evidence"]["reasons"] for row in rows)
    _check(stats["status"] == ("incomplete" if incomplete else "analyzed"))
