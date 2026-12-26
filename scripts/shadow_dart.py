"""Reconcile saved Dart witnesses with the same hosted Pub selection without reading sources."""
from collections import defaultdict

from packageurl import PackageURL

from scripts import dart_units, polyglot, pub_build, pub_graph, pub_lock
from scripts.reach_explain import _check, _hash, _int, _same
from scripts.review_catalog import _exact, _text


_ROOT = polyglot._ROOT
_DIGESTS = {"lock_sha256", "manifest_sha256", "deps_sha256", "build_sha256"}
_STATS = {"scope", "status", "sdk", "analyzer", "pub_build_sha256", "entry_sha256", "calls_sha256",
          "review_sha256", "units", "functions", "targets", "unmatched_reviews", "visited", "counts",
          "reasons", "runtime_proven"}
_GAPS = dart_units._GAPS | {"dart_return_unverified", "call_depth_limit", "call_node_limit"}
_STEP = {"package", "purl", "symbol", "offset", "sha256", "line", "call_line", "call_offset"}


def _inventory(project, bom):
    inv = polyglot._Inventory("pub", include_dev=True)
    scopes, names = {}, set()
    _int(project["instances"], 1, pub_graph._MAX_PACKAGES)
    _check(len(bom["components"]) == project["instances"])
    for item in bom["components"]:
        name, version = item["name"], item["version"]
        _check(pub_graph._name(name) and name not in names and pub_graph._version(version))
        names.add(name)
        prop, = item["properties"]
        scope = prop["value"]
        _check(scope in ("main", "dev", "transitive"))
        ref = inv.add(PackageURL(type="pub", name=name, version=version), scope=scope)
        scopes[ref] = scope
        if scope != "transitive":
            inv.link(_ROOT, [ref])
    expected = inv.export(b"")
    expected.pop("depreach")
    _same(bom, expected)
    gaps = {"pub_transitive_paths_unknown"} if "transitive" in scopes.values() else set()
    if "pub_sdk_constraints_not_verified" in project["inventory_reasons"]:
        gaps.add("pub_sdk_constraints_not_verified")
    _check(project["inventory_reasons"] == sorted(gaps)
           and project["completeness"] == ("partial" if gaps else "complete"))
    return scopes


def _selection(project, bom, build):
    scopes = _inventory(project, bom)
    _check(_exact(build, _DIGESTS | {"schema", "sdks", "packages", "edges"}))
    _int(build["schema"], 1, 1)
    for key in _DIGESTS:
        _hash(build[key])
    _check(build["lock_sha256"] == project["input_sha256"]
           and build["sdks"] == [{"name": "Dart", "version": "3.14.5"}])
    edges = build["edges"]
    _check(type(edges) is list and len(edges) <= pub_graph._MAX_EDGES)
    roots = {ref for ref, scope in scopes.items() if scope != "transitive"}
    links = set()
    for edge in edges:
        _check(_exact(edge, {"from", "to", "kind"}))
        parent, child = edge["from"], edge["to"]
        _check(child in scopes and parent != child and (parent, child) not in links)
        if parent == _ROOT:
            _check(child in roots and edge["kind"] == scopes[child])
            roots.remove(child)
        else:
            _check(parent in scopes and edge["kind"] == "dependency")
        links.add((parent, child))
    _check(not roots and edges == sorted(edges, key=lambda e: (e["from"] != _ROOT, e["from"], e["to"])))
    previous = pub_graph.paths(build)
    packages, eligible = [], {None: _ROOT}
    for item in sorted(bom["components"], key=lambda c: c["bom-ref"]):
        ref, purl = item["bom-ref"], item["purl"]
        selected = [s for s in ("dev", "main") if (ref, s) in previous]
        _check(selected)
        packages.append({"ref": ref, "source": "hosted", "purl": purl, "scopes": selected})
        # A direct development dependency can also appear on a main package path.
        # The Dart producer never selects its sources, even in that case.
        if "main" in selected and scopes[ref] != "dev":
            eligible[purl] = ref
    _check(len(eligible) > 1)
    _same(build["packages"], packages)
    return eligible, links, previous


def _stats(stats, build):
    _check(_exact(stats, _STATS) and stats["sdk"] == "3.14.5" and stats["analyzer"] == "14.8.0"
           and stats["pub_build_sha256"] == build["build_sha256"] and set(stats["reasons"]) <= _GAPS)
    _hash(stats["entry_sha256"])
    _hash(stats["calls_sha256"])
    _int(stats["units"], 2, 512)
    _int(stats["functions"], max(2, stats["visited"]), min(50_000, stats["units"] * 20_000))
    _int(stats["targets"], 1, 256)
    if "call_node_limit" in stats["reasons"]:
        _check(stats["visited"] == 20_000 < stats["functions"])
    if "call_depth_limit" in stats["reasons"]:
        _check(65 <= stats["visited"] < stats["functions"])


def _site(step, next_step, packages, units):
    _check(_exact(step, _STEP))
    purl, symbol = step["purl"], step["symbol"]
    _check(purl in packages and step["package"] == ("application" if purl is None else PackageURL.from_string(purl).name)
           and _text(symbol, 256, dart_units._SYMBOL) and symbol not in pub_lock._RESERVED)
    unit = purl, _hash(step["sha256"])
    # Offsets are UTF-16 code units. A declaration requires at least name(){}.
    offset = _int(step["offset"], 0, dart_units._LIMIT - len(symbol) - 4)
    line = _int(step["line"], 1, offset + 1)
    decl = line, symbol, None
    _check(units[unit].setdefault(offset, decl) == decl)
    if next_step is None:
        _check(step["call_offset"] is None and step["call_line"] is None)
    else:
        _check(_text(next_step["symbol"], 256, dart_units._SYMBOL))
        start = offset + len(symbol) + 3
        call = _int(step["call_offset"], start, dart_units._LIMIT - len(next_step["symbol"]) - 3)
        call_line = _int(step["call_line"], line, line + call - start)
        target = next_step["purl"], next_step["sha256"], next_step["offset"]
        invocation = call_line, next_step["symbol"], (offset, target)
        _check(units[unit].setdefault(call, invocation) == invocation)
        if (next_step["purl"], next_step["sha256"]) != unit:
            _check(not next_step["symbol"].startswith("_"))
    return unit, offset


def _positions(units):
    """Known call sites must fit inside the caller and respect source order."""
    for sites in units.values():
        end, last_line, caller = 0, 1, None
        for offset, (line, symbol, call) in sorted(sites.items()):
            _check(end <= offset and last_line <= line <= last_line + offset - end)
            if call is None:
                caller = offset
            else:
                _check(call[0] == caller)
            end, last_line = offset + len(symbol) + 3, line


def _validate(project, bom, rows):
    build, stats = project["pub_build"], project["dart_calls"]
    packages, links, previous = _selection(project, bom, build)
    _stats(stats, build)
    units, parents, symbols = defaultdict(dict), {}, {}
    minimum, truncated, unvisited = stats["unmatched_reviews"], False, set()
    for row, expected in zip(rows, pub_build.evidence(build, rows, previous), strict=True):
        _same(row["pub_build_evidence"], expected)
        data = row["dart_call_evidence"]
        if not data["calls_evaluated"]:
            continue
        _check(row["purl"] in packages)
        witnesses = data["witnesses"]
        limited = "call_witness_limit" in data["reasons"]
        truncated |= limited
        minimum += max(1, len(witnesses)) + int(limited)
        if not witnesses:
            unvisited.add(row["purl"])
        targets = set()
        for witness in witnesses:
            steps = witness["steps"]
            first = steps[0]
            _check(first["purl"] is None and first["symbol"] == "main" and first["sha256"] == stats["entry_sha256"]
                   and steps[-1]["purl"] == row["purl"] and witness["component_ref"] == packages[row["purl"]])
            parent = None
            for index, step in enumerate(steps):
                following = steps[index + 1] if index + 1 < len(steps) else None
                key = _site(step, following, packages, units)
                unit, offset = key
                _check(symbols.setdefault((unit, step["symbol"]), offset) == offset)
                if parent is not None:
                    caller = steps[index - 1]
                    source, dest = packages[caller["purl"]], packages[step["purl"]]
                    _check(source == dest or (source, dest) in links)
                    parent = (parent, caller["call_offset"])
                # All recorded traces are prefixes of one shortest-predecessor tree.
                _check(parents.setdefault(key, parent) == parent)
                parent = key
            _check(parent not in targets)
            targets.add(parent)
    missing_units = (unvisited | {None}) - {purl for purl, _ in units}
    _check(minimum <= stats["targets"] and len(units) + len(missing_units) <= stats["units"]
           and len(parents) <= stats["visited"] <= stats["functions"] - len(unvisited))
    if stats["visited"] == stats["functions"] and not stats["unmatched_reviews"] and not truncated:
        _check(minimum == stats["targets"])
    _positions(units)


def validate(project, bom, rows):
    """Check observable consistency only. The caller authenticates the original build artifacts."""
    try:
        _validate(project, bom, rows)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError):
        raise ValueError("invalid_reachability_evidence") from None
