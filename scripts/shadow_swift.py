"""Validate SwiftPM package paths and raw SIL witnesses in a trusted saved report."""
from collections import Counter, defaultdict, deque

from scripts import swift_build, swift_graph, swift_lock, swift_review, swift_sil
from scripts.polyglot import _ROOT
from scripts.reach_explain import _check, _hash, _int, _same
from scripts.review_catalog import _text


_DIGESTS = {"lock_sha256", "manifest_sha256", "deps_sha256", "build_sha256"}
_STATS = {"scope", "status", "swift_build_sha256", "review_sha256", "entry_sha256", "modules", "functions",
          "visited", "counts", "targets", "unmatched_reviews", "reasons", "runtime_proven"}
_GAPS = {"swift_unsupported_signature", "swift_control_flow", "swift_indirect_call", "swift_dynamic_dispatch",
         "swift_unsupported_instruction", "swift_unselected_function", "swift_return_unverified",
         "call_depth_limit", "call_node_limit"}
_STEP = {"module", "symbol", "purl", "sha256", "line", "call_line"}


def _selection(project, bom, build):
    _check(project["completeness"] == "partial"
           and project["inventory_reasons"] == ["swift_dependency_graph_unavailable"]
           and build.keys() == _DIGESTS | {"schema", "packages", "edges"}
           and build["lock_sha256"] == project["input_sha256"])
    _int(build["schema"], 1, 1)
    for field in _DIGESTS:
        _hash(build[field])
    packages = build["packages"]
    _check(type(packages) is list and 1 <= len(packages) == len(bom["components"]) <= swift_lock._MAX_PINS)
    # Replay the public pin projection. Original manifest and lock bytes are
    # intentionally unavailable, so their digests still require a trusted run.
    # The lock reader assigns numeric ordinals. Graph packages are sorted by reference.
    by_ref = {item["ref"]: item for item in packages}
    pins, revisions = [], {}
    for component in bom["components"]:
        item = by_ref[component["bom-ref"]]
        name = component["name"]
        revisions[name.lower()] = item["revision"]
        pins.append({"identity": name, "kind": "remoteSourceControl",
                     "location": f'https://{component["group"]}/{name}',
                     "state": {"version": component["version"], "revision": item["revision"]}})
    selected, _ = swift_graph._bind({"version": 2, "pins": pins}, revisions, bom)
    _same(packages, sorted(selected.values(), key=lambda p: p["ref"]))
    return {p["purl"]: p for p in packages}


def _edges(build):
    # The SwiftPM export repeats shared subtrees. Count occurrences without
    # expanding the graph, including longer routes to an already seen package.
    edges = build["edges"]
    _check(type(edges) is list and len(edges) <= swift_graph._MAX_OCCURRENCES)
    refs = {item["ref"] for item in build["packages"]}
    children, incoming = defaultdict(list), Counter()
    pairs = []
    for edge in edges:
        parent, child = edge["from"], edge["to"]
        _check(edge.keys() == {"from", "to"} and (parent == _ROOT or parent in refs) and child in refs)
        pairs.append((parent, child))
        children[parent].append(child)
        incoming[child] += 1
    _check(pairs == sorted(set(pairs)))
    pending, depth, paths = deque([_ROOT]), Counter(), Counter({_ROOT: 1})
    remaining = swift_graph._MAX_OCCURRENCES
    while pending:
        parent = pending.popleft()
        for child in children[parent]:
            paths[child] += paths[parent]
            remaining -= paths[parent]
            depth[child] = max(depth[child], depth[parent] + 1)
            _check(remaining >= 0 and depth[child] <= swift_graph._MAX_DEPTH)
            incoming[child] -= 1
            if not incoming[child]:
                pending.append(child)
    _check(incoming.keys() == refs and not any(incoming.values()))
    return set(pairs)


def _bind(mapping, key, value):
    _check(mapping.setdefault(key, value) == value)


class _Witnesses:
    """A single entry and one predecessor tree must explain all saved witnesses."""

    def __init__(self, stats, packages, edges):
        self.entry = _hash(stats["entry_sha256"])
        self.packages, self.edges = packages, edges
        self.modules, self.digests, self.symbols = {}, {}, {}
        self.sites, self.ends, self.definitions = {}, Counter(), {}

    def trace(self, path, package):
        _check(path["revision"] == package["revision"] and path["component_ref"] == package["ref"])
        previous, seen = None, set()
        for i, step in enumerate(path["steps"]):
            _check(step.keys() == _STEP)
            module, symbol = swift_review._identity(step)
            digest, purl = _hash(step["sha256"]), step["purl"]
            line = _int(step["line"], 2, 499_997)
            _check(symbol not in seen and (i == 0 or symbol != "main"))
            seen.add(symbol)
            if purl is None:
                _check(digest == self.entry)
                ref = _ROOT
            else:
                selected = self.packages[purl]
                _check(digest != self.entry and _text(selected["revision"], 40, swift_review._REVISION))
                ref = selected["ref"]
            _bind(self.modules, module.lower(), (module, digest, purl))
            _bind(self.digests, digest, module)
            _bind(self.symbols, symbol, (module, line, previous))
            _bind(self.definitions, (module, line), symbol)
            if previous is None:
                _check(ref == _ROOT)
                _bind(self.sites, None, symbol)
            else:
                _check(ref == previous[2] or (previous[2], ref) in self.edges)
                _bind(self.sites, previous, symbol)
            if i + 1 == len(path["steps"]):
                _check(step["call_line"] is None and purl == package["purl"])
            else:
                site = _int(step["call_line"], line + 3, 499_998)
                previous = (symbol, site, ref)
                self.ends[symbol] = max(self.ends[symbol], site)
        return symbol

    def finish(self, stats, reviewed):
        # A reviewed but unseen target still needs a selected module in the
        # same package. More than one module can belong to a single package.
        visible = {purl for _, _, purl in self.modules.values()}
        additional = (reviewed | {None}) - visible
        _check(len(self.modules) + len(additional) <= stats["modules"] and len(self.symbols) <= stats["visited"]
               and len(self.symbols) + stats["modules"] - len(self.modules) <= stats["functions"])
        # A recorded apply must fit in the caller's body, before the next
        # observed declaration in that SIL file.
        minimum, counts = Counter(), Counter()
        for (module, line), symbol in sorted(self.definitions.items()):
            counts[module] += 1
            _check(line >= minimum[module] and counts[module] <= swift_sil._LIMIT_FUNCTIONS)
            minimum[module] = max(line + 4, self.ends[symbol] + 3)


def validate(project, bom, rows):
    stats, build = project["swift_calls"], project["swift_build"]
    packages = _selection(project, bom, build)
    edges = _edges(build)
    _check(stats.keys() == _STATS and stats["swift_build_sha256"] == build["build_sha256"]
           and set(stats["reasons"]) <= _GAPS)
    modules = _int(stats["modules"], 2, 128)
    functions = _int(stats["functions"], modules, min(50_000, modules * swift_sil._LIMIT_FUNCTIONS))
    visited = _int(stats["visited"], 1, min(20_000, functions))
    targets = _int(stats["targets"], 1, 256)
    if "call_node_limit" in stats["reasons"]:
        _check(visited == 20_000 and visited < functions)
    if "call_depth_limit" in stats["reasons"]:
        _check(65 <= visited < functions)
    witnesses = _Witnesses(stats, packages, edges)
    minimum, reviewed, missed, truncated = stats["unmatched_reviews"], set(), set(), False
    for row, expected in zip(rows, swift_build.evidence(build, rows), strict=True):
        _same(row["swift_build_evidence"], expected)
        data = row["swift_call_evidence"]
        if not data["calls_evaluated"]:
            continue
        purl = row["purl"]
        reviewed.add(purl)
        _check(_text(packages[purl]["revision"], 40, swift_review._REVISION))
        symbols = [witnesses.trace(path, packages[purl]) for path in data["witnesses"]]
        _check(len(set(symbols)) == len(symbols))
        if not symbols:
            missed.add(purl)
        limited = "call_witness_limit" in data["reasons"]
        truncated |= limited
        minimum += max(1, len(symbols)) + int(limited)
    _check(minimum <= targets and len(missed) + visited <= functions)
    if visited == functions and not stats["unmatched_reviews"] and not truncated:
        _check(minimum == targets)
    witnesses.finish(stats, reviewed)
