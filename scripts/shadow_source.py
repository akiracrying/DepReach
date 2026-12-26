"""Check saved source adapter paths before projecting anonymous review candidates."""
import re
import unicodedata

from scripts import cargo_graph, go_capture, go_list, php_inputs, ruby_calls, ruby_inputs, rust_inputs
from scripts.reach_explain import _check, _hash, _int, _same
from scripts.review_catalog import _exact, _text


_COMMON = {"status", "scope", "review_sha256", "visited", "counts", "unmatched_reviews", "reasons",
           "runtime_proven", "entry"}
_EXTRA = {
    "go": {"build", "calls_sha256", "targets", "functions"},
    "rust": {"build_sha256", "target", "sources", "functions"},
    "php": {"classes", "methods", "references"},
    "ruby": {"classes", "methods", "platform"},
}
_SITE = {"sha256", "line", "call_line"}


def _cargo(stats, project, rows, bom):
    build = project["cargo_build"]
    _check(_int(build["schema"]) == 1 and build["lock_sha256"] == project["input_sha256"]
           and _hash(stats["build_sha256"]) == build["build_sha256"]
           and build["feature_scope"] == "metadata_union" and build["evaluated_predicates"] is False
           and stats["target"] == build["target"] and _text(stats["target"], 128)
           and re.fullmatch(r"[a-zA-Z0-9_]+(?:-[a-zA-Z0-9_]+){1,5}", stats["target"]))
    _hash(build["metadata_sha256"])
    cargo_graph._rows(build["packages"], cargo_graph._MAX_PACKAGES)
    cargo_graph._rows(build["edges"], cargo_graph._MAX_EDGES)
    locked = {c["bom-ref"]: c["purl"] for c in bom["components"]}
    allowed = {d["ref"]: set(d["dependsOn"]) for d in bom["dependencies"]}
    outgoing = {p["ref"]: set() for p in build["packages"]}
    outgoing[cargo_graph._ROOT] = set()
    for edge in build["edges"]:
        parent, child = edge["from"], edge["to"]
        link = child, edge["alias"], edge["kind"], edge["target"]
        _check(child in allowed[parent] and link not in outgoing[parent]
               and link[2] in ("normal", "build", "dev") and _text(link[1], 128) and link[1].isidentifier()
               and (link[3] is None or _text(link[3], 1024, cargo_graph._TARGET)))
        outgoing[parent].add(link)
    scopes = cargo_graph._selection(outgoing)
    for pkg in build["packages"]:
        _check(locked[pkg["ref"]] == pkg["purl"] and pkg["scopes"] == sorted(scopes[pkg["ref"]]))
    features, aliases = rust_inputs._normal_graph(build)
    _check(type(stats["sources"]) is dict and stats["sources"].keys() == features.keys())
    for crate, source in stats["sources"].items():
        _check(_exact(source, {"sha256", "features"}))
        _hash(source["sha256"])
        active = cargo_graph._features(source["features"])
        _check(active == source["features"] and set(active) <= set(cargo_graph._features(features[crate])))
    by_ref = {pkg["ref"]: pkg for pkg in build["packages"]}
    for row in rows:
        selected = [by_ref[ref] for ref in row["component_refs"] if ref in by_ref]
        _same(row["cargo_build_evidence"], {
            "status": "selected" if selected else "not_in_selection",
            "target": stats["target"], "packages": selected,
        })
        review = row["rust_call_evidence"]
        _check(review["target"] == stats["target"] and all(p["purl"] == row["purl"] for p in selected))
        if review["status"] != "unsupported":
            _check(len(selected) == 1 and row["purl"] in features
                   and all(w["component_ref"] == selected[0]["ref"] for w in review["witnesses"]))
    return {name: set(children.values()) for name, children in aliases.items()}


def _context(language, stats, project, rows, bom):
    _check(_exact(stats, _COMMON | _EXTRA[language]))
    total = stats["functions" if language in {"go", "rust"} else "methods"]
    _int(total, _int(stats["visited"], 1), 20_000)
    if language == "go":
        _check(go_list._path(stats["entry"]) and project["completeness"] == "complete")
        go_capture._build(stats["build"])
        _hash(stats["calls_sha256"])
        minimum = stats["unmatched_reviews"] + sum(max(1, len(r["go_call_evidence"]["witnesses"]))
                                                  for r in rows if r["go_call_evidence"]["calls_evaluated"])
        _int(stats["targets"], max(1, minimum), 256)
        imports = {c["bom-ref"]: set() for c in bom["components"]}
        _check("go-import:" + stats["entry"] not in imports)
        imports.update({d["ref"]: set(d["dependsOn"]) for d in bom["dependencies"]})
        return imports
    elif language == "rust":
        return _cargo(stats, project, rows, bom)
    else:
        _int(stats["classes"], 2, 256)
        if language == "ruby":
            _check(stats["platform"] == "ruby")
        else:
            refs = stats["references"]
            runtime = {c["purl"] for c in bom["components"]
                       if {"name": "depreach:scope", "value": "runtime"} in c["properties"]}
            _check(type(refs) is dict and 0 < len(refs) < stats["classes"] and refs.keys() <= runtime)
            for value in refs.values():
                _check(type(value) is str and re.fullmatch(r"[a-f0-9]{40}", value) and value != "0" * 40)
    return {}


def _method(language, step, packages, files):
    _check(_exact(step, _SITE | {"purl", "symbol"}))
    name, purl = step["symbol"], step["purl"]
    _check(purl == "root" or purl in packages)
    if language == "php":
        owner = php_inputs._owner(name)
        key = owner.lower()
        name = name.lower()
    else:
        owner = key = ruby_inputs._symbol_owner(name)
        first = owner.partition("::")[0]
        _check(first not in ruby_calls._RESERVED and not first.startswith("RUBY_")
               and name.partition(".")[2] not in ruby_calls._HOOKS)
    identity = owner, purl, step["sha256"]
    _check(files.setdefault(key, identity) == identity)
    return purl, name


def _node(language, step, stats, packages, files, parent, last):
    _check(type(step) is dict)
    _hash(step["sha256"])
    maximum = go_capture._MAX_LINE if language == "go" else 1 << 20
    line = _int(step["line"], 1, maximum)
    if last:
        _check(step["call_line"] is None)
    else:
        _int(step["call_line"], line, maximum)
    if language == "go":
        _check(_exact(step, _SITE | {"package", "symbol"}))
        package, name = step["package"], step["symbol"]
        _check(go_list._path(package) and _text(name, 256) and name != "init" and name.count(".") <= 1
               and all(go_capture._identifier(part) for part in name.split(".")))
        if parent and package != parent[0]:
            _check(unicodedata.category(name.rpartition(".")[2][0]) == "Lu")
        return package, name
    if language == "rust":
        _check(_exact(step, _SITE | {"crate", "function"}))
        crate, name = step["crate"], step["function"]
        _check(_text(name, 512) and name.count("::") < 32 and
               all(len(part) <= 128 and rust_inputs._identifier(part) for part in name.split("::")))
        _check(stats["sources"][crate]["sha256"] == step["sha256"])
        return crate, name
    return _method(language, step, packages, files)


def _go_target(row, witness):
    ref = witness["component_ref"]
    _check(ref == "go-import:" + witness["steps"][-1]["package"])
    _check(any(p["component_ref"] == ref and p["status"] == "resolved" and not p.get("truncated")
               and p["steps"] and p["steps"][-1]["to"] == ref and p["steps"][-1]["purl"] == row["purl"]
               for p in row["dependency_paths"]))
    scope = row.get("go_package_evidence")
    if scope and scope["complete"]:
        _check(ref in scope["imported_refs"])


def _go_edge(imports, parent, child):
    # Local helpers have no inventory node. Only a direct import from a
    # local package can enter the external graph through the projected root.
    caller, target = "go-import:" + parent, "go-import:" + child
    if caller in imports:
        _check(target in imports[caller])
    elif target in imports:
        _check(target in imports["depreach:root"])


def _validate(language, stats, rows, project, bom):
    packages = set(project["packages"])
    adjacent = _context(language, stats, project, rows, bom)
    files, declarations = {}, {}
    if language == "go":
        entry = stats["entry"], "main"
    else:
        entry = _node(language, stats["entry"], stats, packages, files, None, True)
        _check(entry[0] == "root" and (language != "rust" or entry[1] == "main"))
    for row in rows:
        targets = set()
        for witness in row[language + "_call_evidence"]["witnesses"]:
            previous = site = None
            steps = witness["steps"]
            for i, step in enumerate(steps):
                key = _node(language, step, stats, packages, files, previous, i == len(steps) - 1)
                if not i:
                    _check(key == entry)
                    if language != "go":
                        _same(dict(step, call_line=None), stats["entry"])
                elif key[0] != previous[0]:
                    if language == "rust":
                        _check(key[0] in adjacent[previous[0]])
                    elif language == "go":
                        _go_edge(adjacent, previous[0], key[0])
                if language == "php" and key[0] != "root":
                    _check(key[0] in stats["references"])
                # The scanner records one shortest path per declaration. Repeated
                # prefixes must agree, including the predecessor's call site.
                origin = previous, site, step.get("symbol"), step["line"], step["sha256"]
                _check(declarations.setdefault(key, origin) == origin)
                previous, site = key, step["call_line"]
            _check(previous not in targets)
            targets.add(previous)
            if language == "go":
                _go_target(row, witness)
            else:
                _check(previous[0] == row["purl"])
                if language in {"php", "ruby"}:
                    _check(row["component_refs"] == [witness["component_ref"]])
                if language == "php":
                    _check(witness["reference"] == stats["references"][row["purl"]])
    _check(len(declarations) <= stats["visited"] and len(files) <= stats.get("classes", 0))


def validate(language: str, stats: dict, rows: list[dict], *, project: dict, bom: dict) -> None:
    """Validate all recorded witnesses, including ones outside the ranking window."""
    try:
        _validate(language, stats, rows, project, bom)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OverflowError):
        raise ValueError("invalid_reachability_evidence") from None
