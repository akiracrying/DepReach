"""Reconcile saved namespace calls with one approved renv graph and parse selection."""
from collections import Counter, defaultdict

from scripts import r_review, r_syntax
from scripts.discovery import DependencyPaths
from scripts.reach_explain import _check, _hash, _int


_STATS = {"status", "scope", "review_sha256", "visited", "counts", "unmatched_reviews", "reasons",
          "runtime_proven", "entry", "r_version", "lock_sha256", "renv_build_sha256", "calls_sha256",
          "units", "witness_sha256", "selection_sha256"}
_ENTRY = {"symbol", "sha256", "line"}
_STEP = _ENTRY | {"component_ref", "call_line", "namespace"}


def _units(records, paths):
    _check(type(records) is list and 2 <= len(records) <= 128)
    units, exports = {}, {}
    functions = 0
    for item in records:
        _check(item.keys() == {"sha256", "component_ref", "functions", "lines", "exports"})
        ref, digest, names = item["component_ref"], _hash(item["sha256"]), item["exports"]
        _check(digest not in units)
        if ref is not None:
            _check(ref in paths.previous and paths.components[ref]["name"] not in r_review._BASE)
        count = _int(item["functions"], 1, 20_000 - functions)
        functions += count
        _check(type(names) is list and len(names) <= count and names == sorted(set(names))
               and (ref is not None or not names))
        for name in names:
            _check(r_syntax.valid_symbol(name) and (ref, name) not in exports)
            exports[ref, name] = digest
        _int(item["lines"], 1, 1 << 20)
        units[digest] = item
    _check(list(units) == sorted(units) and exports)
    return units, exports, functions


class _Witnesses:
    """Keep declarations, exported names and traversal predecessors consistent across advisories."""

    def __init__(self, stats, paths):
        self.paths = paths
        self.units, self.exports, self.functions = _units(stats["units"], paths)
        self.previous, self.locations, self.ends = {}, {}, Counter()
        entry = stats["entry"]
        _check(entry.keys() == _ENTRY)
        self.entry = self._declare(dict(entry, component_ref=None))
        self.previous[self.entry] = None

    def _declare(self, node):
        digest, ref, name = node["sha256"], node["component_ref"], node["symbol"]
        unit = self.units[digest]
        _check(ref == unit["component_ref"] and r_syntax.valid_symbol(name))
        key = ref, name
        place = digest, _int(node["line"], 1, unit["lines"])
        _check(self.locations.setdefault(key, place) == place and self.exports.get(key, digest) == digest)
        return key

    def trace(self, path, owner):
        steps = path["steps"]
        _check(all(step.keys() == _STEP for step in steps))
        caller = self._declare(steps[0])
        _check(caller == self.entry)
        for before, after in zip(steps, steps[1:]):
            callee = self._declare(after)
            _check(r_syntax.static_call_symbol(callee[1]))
            namespace = before["namespace"]
            if namespace is None:
                _check(caller[0] == callee[0])
            else:
                parent = self.paths.root if caller[0] is None else caller[0]
                _check(callee in self.exports and namespace == self.paths.components[callee[0]]["name"]
                       and (parent == callee[0] or parent in self.paths.parents[callee[0]]))
            line = _int(before["call_line"], before["line"], self.units[before["sha256"]]["lines"])
            self.ends[caller] = max(line, self.ends[caller])
            edge = caller, line, namespace
            _check(self.previous.setdefault(callee, edge) == edge)
            caller = callee
        _check(caller in self.exports and caller[0] == path["component_ref"] == owner
               and steps[-1]["call_line"] is None and steps[-1]["namespace"] is None)
        return caller

    def _bounds(self):
        # x<-function()0 takes fourteen bytes and six terminals. Replace
        # the name and body placeholders once per declaration and edge.
        sizes = {digest: item["lines"] - 1 + 14 * item["functions"] for digest, item in self.units.items()}
        tokens = 6 * self.functions
        for (_, name), digest in self.exports.items():
            sizes[digest] += len(name) - 1
        for key, (digest, _) in self.locations.items():
            if key not in self.exports:
                sizes[digest] += len(key[1]) - 1
            if key == self.entry:
                continue
            caller, _, namespace = self.previous[key]
            source = self.locations[caller][0]
            sizes[source] += len(key[1]) + 1 + (len(namespace) + 2 if namespace else 0)
            tokens += 4 if namespace else 2
        _check(tokens <= 100_000 and max(sizes.values()) <= 1 << 20 and sum(sizes.values()) <= 8 << 20)

    def _visit_limit(self, available, callable_exports, missed, depth_limit):
        # A package can be entered only through a callable export, even
        # if other declarations in that namespace are private helpers.
        children = defaultdict(list)
        for ref in callable_exports:
            for parent in self.paths.parents[ref]:
                children[parent].append(ref)
        reachable, pending = {None}, [self.paths.root]
        while pending:
            for child in children[pending.pop()]:
                if child not in reachable:
                    reachable.add(child)
                    pending.append(child)
        limit = sum(item["functions"] for item in self.units.values() if item["component_ref"] in reachable)
        unseen = 0
        for ref in reachable:
            # A restricted export can itself explain a missed target.
            # The application entry is chosen explicitly, without dispatch.
            restricted = available[ref] - callable_exports[ref]
            limit -= restricted
            if not restricted and ref in missed:
                unseen += 1
        return limit - max(unseen, int(depth_limit))

    def finish(self, visited, missed, limited, depth_limit):
        # Declarations can share a line. A function body cannot extend
        # beyond the following declaration in the same source file.
        ends = Counter()
        for digest, start, end in sorted((digest, start, self.ends[key])
                                         for key, (digest, start) in self.locations.items()):
            _check(ends[digest] <= start)
            ends[digest] = max(ends[digest], end)
        known = Counter(self.exports.values())
        known.update(self.locations[key][0] for key in self.locations.keys() - self.exports.keys())
        _check(all(count <= self.units[digest]["functions"] for digest, count in known.items()))
        self._bounds()
        # A reviewed but unwitnessed target still needs an unseen export.
        # A ninth witnessed target is required to hit the eight-path limit.
        visible = Counter(ref for ref, name in self.locations.keys() & self.exports.keys())
        available = Counter(ref for ref, name in self.exports)
        callable_exports = Counter(ref for ref, name in self.exports if r_syntax.static_call_symbol(name))
        extra = 0
        for ref in missed | limited:
            needed = max(visible[ref], 9 if ref in limited else 0)
            _check(needed <= callable_exports[ref] and needed + int(ref in missed) <= available[ref])
            extra += needed - visible[ref]
        maximum = self._visit_limit(available, callable_exports, missed, depth_limit)
        _check(len(self.locations) + extra <= visited <= maximum)


def validate(project, bom, rows):
    # watch._load already validated the inventory graph and its root receipt.
    stats, build = project["r_calls"], project["renv_build"]
    if "bioconductor" in build:
        _check(stats["r_version"] == build["bioconductor"]["r_version"])
    _check(stats.keys() == _STATS and r_review.valid_version(stats["r_version"])
           and stats["lock_sha256"] == build["lock_sha256"] == project["input_sha256"]
           and stats["renv_build_sha256"] == build["build_sha256"]
           and stats["selection_sha256"] == r_review.selection_sha256(stats)
           and stats["witness_sha256"] == r_review.witness_sha256(rows)
           and set(stats["reasons"]) <= r_review.GAPS)
    _hash(stats["calls_sha256"])
    paths = DependencyPaths(bom, provider="renv")
    walk = _Witnesses(stats, paths)
    if "call_depth_limit" in stats["reasons"]:
        _check(65 <= stats["visited"] < walk.functions)
    minimum = stats["unmatched_reviews"]
    missed, limited = set(), set()
    for row in rows:
        proof = row["r_call_evidence"]
        if not proof["calls_evaluated"]:
            continue
        ref, = row["component_refs"]
        _check(paths.components[ref]["purl"] == row["purl"])
        targets = [walk.trace(path, ref) for path in proof["witnesses"]]
        _check(len(targets) == len(set(targets)))
        if not targets:
            missed.add(ref)
        truncated = "call_witness_limit" in proof["reasons"]
        if truncated:
            limited.add(ref)
        minimum += max(1, len(targets)) + int(truncated)
    _check(minimum <= 256)
    walk.finish(stats["visited"], missed, limited, "call_depth_limit" in stats["reasons"])
