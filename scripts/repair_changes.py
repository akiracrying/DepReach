"""Reconcile saved repair candidates with both inventories and the original findings."""
from collections import defaultdict
import json
import re

from packageurl import PackageURL
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from scripts import cargo_fix, dependency_explain, npm_fix, npm_parent, python_alternatives
from scripts.npm_paths import instance_ref
from scripts.osv import package_key
from scripts.remediation import build_plan, version_hint
from scripts.watch_events import severity


_KINDS = {"pinned_requirements": "pypi", "npm": "npm", "composer": "composer", "cargo": "cargo",
          "bundler": "gem", "pub": "pub", "yarn": "npm"}
_GAPS = {"pypi": ["transitive_closure_not_established"], "npm": [],
         "gem": ["bundler_platform_selection_unknown", "version_ranges_not_validated"],
         "composer": ["composer_platform_not_verified"], "cargo": ["cargo_features_and_target_unknown"]}
PROVIDERS = frozenset(_KINDS)
_DIGEST = re.compile(r"[a-f0-9]{64}")


def _require(ok):
    if not ok:
        raise ValueError("Inconsistent repair evidence")


def _same(actual, expected):
    # JSON booleans are not valid counts or version numbers.
    _require(json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(expected, sort_keys=True))


def _npm_routes(findings, before):
    from scripts.npm_explain_paths import _place
    from scripts.npm_inventory import _resolve

    # Both SBOMs can agree on the same impossible edge. Replay nearest-ancestor
    # lookup for every parent of a route step, including unlisted alternatives.
    # An npm alias is selected by its declared name, not the package's PURL.
    locations = {c["bom-ref"]: _place(c["bom-ref"]) for c in before["components"]}
    locations[instance_ref("")] = ""
    installed = set(locations.values())
    names = {}
    for row in findings:
        for path in row["installation_paths"]:
            _require(path["status"] == "resolved")
            for step in path["steps"]:
                name = step["declared_name"]
                _require(names.setdefault(step["to"], name) == name)
    for edge in before["dependencies"]:
        parent = locations[edge["ref"]]
        for ref in edge["dependsOn"]:
            target = locations[ref]
            if target in names:
                _require(_resolve(parent, names[target], installed) == target)


def _plan(findings, plan, project, copies, before):
    graph = dependency_explain._graph(project, before)
    _require(type(plan["actions"]) is list and type(findings) is list and findings)
    for row in findings:
        package = PackageURL.from_string(row["purl"])
        _require(row["manifest"] == project["manifest"] and row["purl"] in copies
                 and row["package"] == package_key(package)[1] and row["installed_version"] == package.version
                 and row["component_refs"] == sorted(copies[row["purl"]]))
        dependency_explain._paths(row, graph, project["provider"] == "npm")
    if project["provider"] == "npm":
        _npm_routes(findings, before)
    rebuilt = build_plan(findings)
    if project["provider"] == "pinned_requirements":
        rebuilt["requirements_sha256"] = project["input_sha256"]
    _same({k: v for k, v in plan.items() if k != "actions"},
          {k: v for k, v in rebuilt.items() if k != "actions"})
    for action, expected in zip(plan["actions"], rebuilt["actions"], strict=True):
        # Pin previews include line numbers derived from the private input.
        # Only the advisory and package facts can be rebuilt from findings.
        if project["provider"] == "pinned_requirements" and expected["status"] == "review_candidate":
            if project.get("hash_mode") == "declared":
                _require(type(action["next_action"]) is str and action["next_action"])
                expected.update(pin_preview_unavailable="requires_wheel_hash", next_action=action["next_action"])
            else:
                expected["pin_preview"] = action["pin_preview"]
        _same(action, expected)
    return {a["purl"]: a for a in plan["actions"]}


def _python_action(item, action, package, alternate, hashed):
    version = item["candidate_version"]
    line = item["line"]
    _require(type(line) is int and line > 0 and item["reasons"] == [])
    _same(item["target_findings"], 0)
    filename = item["wheel_filename"]
    _require(re.fullmatch(r"[a-zA-Z0-9._+-]{1,255}", filename))
    name, wheel_version, _, _ = parse_wheel_filename(filename)
    _require(name == package.name and wheel_version == Version(version))
    if alternate:
        # Recompute the fixed boundary independently from the original hints.
        facts = {}
        pins = {name: (line, name, package.version)}
        _, _, current, minimum = python_alternatives._boundary(action, facts, pins)
        selected = Version(version)
        _require(item["original_candidate_version"] == action["candidate_version"]
                 and item["minimum_version"] == minimum and item["advisory_floors"] == facts["advisory_floors"]
                 and python_alternatives._branch(selected) == python_alternatives._branch(current)
                 and (version == minimum or selected > Version(minimum)))
    if hashed:
        _require(item["changes_sha256"] is True and action["pin_preview_unavailable"] == "requires_wheel_hash")
    elif action["candidate_version"] is not None:
        preview = action["pin_preview"]
        _same(preview["line"], line)
        spelling, old = preview["before"].split("==")
        _require(canonicalize_name(spelling, validate=True) == name and old == package.version
                 and preview["after"] == spelling + "==" + action["candidate_version"])


def _npm_action(item, package, strategy, refs, edges, leaf_refs):
    locations = item["locations"]
    _require(type(locations) is list and locations == sorted(set(locations))
             and all(npm_fix._LOCATION.fullmatch(loc) for loc in locations)
             and {instance_ref(loc) for loc in locations} == refs)
    if strategy == "parent_upgrade" and item["role"] == "parent":
        # A parent can lack a finding. Its own version must stay in the
        # supported branch and one of its copies must require this leaf.
        version = item["candidate_version"]
        _require(npm_parent._candidates(package, [version]) == [version]
                 and any(leaf_refs.intersection(edges[ref]) for ref in refs))
    elif strategy == "unchanged_npm_dependencies":
        count = item["dependency_count"]
        _require(type(count) is int and count > 0 and all(len(edges[ref]) == count for ref in refs))
    else:
        _require(all(not edges[ref] for ref in refs))


def _actions(project, proposal, plan, copies, edges):
    provider = project["provider"]
    strategy = proposal.get("strategy")
    actions = proposal["actions"]
    _require(type(actions) is list and actions and proposal.get("reason") is None)
    parent = strategy == "parent_upgrade"
    alternate = "selection" in proposal
    hashed = strategy == "hashed_python_pins"
    _require(not alternate or (provider == "pinned_requirements" and not hashed
                               and proposal["selection"] == "minimum_compatible_snapshot"))
    if provider == "pinned_requirements":
        constraints = proposal["constraints"]
        missing = constraints["missing_requires_dist"]
        _require(strategy in (None, "hashed_python_pins") and hashed == ("hash_mode" in project)
                 and proposal["requirements_sha256"] == proposal["before_sha256"]
                 and proposal["updated_sha256"] == proposal["after_sha256"]
                 and constraints["issues"] == [] and constraints["unresolved_dependencies"] == []
                 and type(missing) is list and missing == sorted(set(missing)))
        if hashed:
            _require(project["hash_mode"] == "declared" and proposal["declared_hashes_verified"] is True)
        if missing:
            _require(proposal["wheel_validation"] == "passed"
                     and set(missing) <= {PackageURL.from_string(purl).name for purl in copies})
    elif provider == "npm":
        _require(strategy in (None, "parent_upgrade", "unchanged_npm_dependencies"))
        if parent:
            _require(len(plan) == 1 and len(actions) > 1 and actions[0]["role"] == "leaf"
                     and proposal["direct_reason"] == "dependency_range_mismatch"
                     and all(a["role"] == "parent" for a in actions[1:]))
        if strategy == "unchanged_npm_dependencies":
            _require(len(plan) == 1)
    else:
        _require(len(actions) == 1 and len(copies[actions[0]["purl"]]) == 1)
        if provider == "cargo":
            _require(strategy is None and proposal["manifest_sha256"] == project["manifest_sha256"])
        else:
            gem = provider == "bundler"
            tools = ("ruby",) if gem else ("resolver", "php")
            if provider == "yarn":
                from scripts.yarn_resolver import CLI_SHA256
                tools = ("node", "yarn_cli")
                _require(project["manifest"] == "yarn.lock" and project["instances"] <= 128
                         and _DIGEST.fullmatch(proposal["project_sha256"])
                         and proposal["yarn_cli_sha256"] == CLI_SHA256 and proposal["yarn_version"] == "1.22.22"
                         and re.fullmatch(r"(?:22|24)(?:\.(?:0|[1-9][0-9]{0,5})){2}", proposal["node_version"]))
            if provider == "pub":
                from scripts.pub_packages import bounds, satisfies
                tools = ("dart", "dartaotruntime", "dartdev")
                sdk = proposal["sdk_constraint"]
                _require(bounds(sdk)[0][0] >= 3 and not sdk.startswith("^")
                         and satisfies(proposal["dart_version"], sdk) and _DIGEST.fullmatch(proposal["project_sha256"])
                         and project["manifest"] == "pubspec.lock" and project["instances"] <= 128)
            _require(strategy == provider + "_locked_patch" and proposal["provider"] == provider
                     and proposal["project_sha256"] == project["manifest_sha256"]
                     and proposal["verification"] == f"verified_{'gem' if gem else provider}_archives"
                     and proposal["archive_verified"] is True
                     and proposal["previous_archive_sha256"] != proposal["candidate_archive_sha256"]
                     and all(_DIGEST.fullmatch(proposal[k + "_sha256"]) for k in
                             ("previous_archive", "candidate_archive", *tools, "manifest")))
            if gem:
                _require(re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", proposal["ruby_version"])
                         and re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}", proposal["rubygems_version"])
                         and _DIGEST.fullmatch(proposal["project_sha256"])
                         and project["instances"] <= 128 and project["manifest"] == "Gemfile.lock")
            _same(proposal["packages_checked"], project["instances"])
            plan = {key: action for key, action in plan.items() if action["status"] == "review_candidate"}
    _require([a["purl"] for a in (actions[:1] if parent else actions)] == list(plan))
    changes = {}
    for item in actions:
        purl, version = item["purl"], item["candidate_version"]
        _require(purl in copies and purl not in changes and (parent or "role" not in item))
        action = plan.get(purl)
        if item["status"] == "blocked":
            _require(provider == "pinned_requirements" and not alternate and not hashed
                     and type(item["reasons"]) is list and item["reasons"] and version == action["candidate_version"])
            if action["status"] != "review_candidate":
                _require(item["reasons"] == [action["status"]] and "target_purl" not in item)
            elif "target_purl" in item:
                _require(item["target_purl"] == PackageURL.from_string(purl)._replace(version=version).to_string())
            continue
        _require(item["status"] == "proposed" and item.get("reason") is None and item.get("reasons", []) == [])
        if not alternate and not (parent and item["role"] == "parent"):
            _require(action["status"] == "review_candidate" and version == action["candidate_version"])
        package = PackageURL.from_string(purl)
        prefix = package._replace(version=None).to_string()
        target = package._replace(version=version).to_string()
        _require(type(version) is str and version_hint(purl, prefix, version) == version
                 and item["target_purl"] == target and target not in plan)
        refs = copies[purl]
        if provider == "pinned_requirements":
            _python_action(item, action, package, alternate, hashed)
        elif provider == "npm":
            if not parent or item["role"] == "leaf":
                npm_fix._candidate(action, {})
            _npm_action(item, package, strategy, refs, edges, copies[actions[0]["purl"]])
        elif provider != "pub":
            if provider == "cargo":
                cargo_fix._candidate(action)
            count = sum(bool(refs.intersection(children)) for children in edges.values())
            _require(count > 0)
            _same(item["incoming_constraints"] if provider == "cargo" else proposal["incoming_requirements"], count)
        changes[purl] = target
    _require(changes and changes.keys().isdisjoint(changes.values()))
    return changes


def _edges(bom, refs, root):
    edges = {}
    _require(type(bom["dependencies"]) is list and root not in refs)
    for row in bom["dependencies"]:
        ref, children = row["ref"], row["dependsOn"]
        _require(row.keys() == {"ref", "dependsOn"} and ref not in edges and (ref in refs or ref == root)
                 and type(children) is list and len(set(children)) == len(children)
                 and all(child in refs for child in children))
        edges[ref] = children
    return edges


def _reachable(edges, starts):
    reached, pending = set(starts), list(starts)
    while pending:
        for child in edges.get(pending.pop(), ()):
            if child not in reached:
                reached.add(child)
                pending.append(child)
    return reached


def _pins(bom, graph, refs):
    root = "depreach:root"
    edges = _edges(bom, refs, root)
    _require(list(edges) == sorted(refs | {root}) and edges[root] and _reachable(edges, [root]) == set(edges)
             and all(items == sorted(items) for items in edges.values()))
    _same(graph, {"status": "resolved", "reasons": [], "pins": len(refs), "roots": len(edges[root]),
                  "reachable": len(refs), "metadata_checked": len(refs), "edges": sum(map(len, edges.values()))})
    return edges


def _validate(project, findings, proposal, plan, before, after):
    kind = _KINDS[project["provider"]]
    if kind == "pub":
        from scripts.pub_fix import validate_selection
        # A plain Pub lock omits transitive edges. Verify every parent against
        # the concrete graph used in both isolated resolutions.
        gaps = validate_selection(before, after, proposal)
    else:
        gaps = _GAPS[kind]
    _require(project["update"] == proposal["status"] == "proposed" and project["status"] == "scanned"
             and type(proposal["schema_version"]) is int and proposal["schema_version"] == 1
             and proposal["before_sha256"] != proposal["after_sha256"]
             and _DIGEST.fullmatch(proposal["before_sha256"]) and _DIGEST.fullmatch(proposal["after_sha256"])
             and _DIGEST.fullmatch(project["input_sha256"]) and _DIGEST.fullmatch(proposal["rescan"]["input_sha256"])
             and project["input_sha256"] != proposal["rescan"]["input_sha256"]
             and project["lookup_issues"] == [] and project["inventory_reasons"] == gaps
             and project["completeness"] == ("partial" if gaps else "complete"))
    # npm's inventory hashes bind package.json, the lock and target options.
    # Proposal digests cover only the lock. The report binds both sets of hashes.
    if project["provider"] == "yarn":
        from scripts.yarn_fix import validate_proof, validate_selection
        from scripts.yarn_lock import input_digest
        validate_proof(project, proposal)
        yarn_ref = validate_selection(before, after, proposal)
        _require(project["input_sha256"] == input_digest(proposal["before_sha256"], proposal["project_sha256"])
                 and proposal["rescan"]["input_sha256"] == input_digest(
                     proposal["after_sha256"], proposal["project_sha256"]))
    elif kind != "npm":
        _require(proposal["before_sha256"] == project["input_sha256"]
                 and proposal["rescan"]["input_sha256"] == proposal["after_sha256"])
    copies, refs = defaultdict(set), set()
    for component in before["components"]:
        ref, purl = component["bom-ref"], component["purl"]
        pkg = PackageURL.from_string(purl)
        _require(type(ref) is str and ref and ref not in refs and component["type"] == "library"
                 and pkg.type == kind and pkg.to_string() == purl and pkg.version == component["version"]
                 and not pkg.qualifiers and not pkg.subpath)
        if kind == "pypi":
            _require(ref == f"python:{pkg.name}@{pkg.version}")
        if kind == "gem":
            _require(ref == f"depreach:bundler:{len(refs) + 1}" and not pkg.namespace and purl not in copies
                     and component["name"] == pkg.name and project["manifest_sha256"] is not None)
        refs.add(ref)
        copies[purl].add(ref)
    _same(project["instances"], len(refs))
    _same(project["versions_checked"], len(copies))
    _same(project["findings"], len(findings))
    _require(project["packages"] == sorted(copies))
    approved = _plan(findings, plan, project, copies, before)
    root = instance_ref("") if project["provider"] == "npm" else "depreach:root"
    edges = _edges(before, refs, root)
    changes = _actions(project, proposal, approved, copies, edges)
    projected, mapping = [], {}
    for component in before["components"]:
        new = component.copy()
        ref = component["bom-ref"]
        if target := changes.get(component["purl"]):
            pkg = PackageURL.from_string(target)
            new.update(purl=target, version=pkg.version)
            if kind == "pypi":
                new["bom-ref"] = f"python:{pkg.name}@{pkg.version}"
            elif project["provider"] == "yarn":
                new["bom-ref"] = yarn_ref
        projected.append(new)
        mapping[ref] = new["bom-ref"]
    expected = dict(before, components=projected)
    if project["provider"] == "yarn":
        # Both endpoints of an edge can change identity when the target has children.
        mapped = {root: root, **mapping}
        expected["dependencies"] = sorted(
            ({"ref": mapped[ref], "dependsOn": sorted(mapped[c] for c in children)}
             for ref, children in edges.items()), key=lambda row: row["ref"])
    rescan = proposal["rescan"]
    changed_refs = {ref for purl in changes for ref in copies[purl]}
    if "pin_graph" in project:
        _require(kind == "pypi" and _DIGEST.fullmatch(project["manifest_sha256"]))
        # A new release may change requirements and activate extras downstream.
        # Preserve the roots and all parents outside either changed subtree.
        previous = _pins(before, project["pin_graph"], refs)
        current = _pins(after, rescan["pin_graph"], set(mapping.values()))
        affected = _reachable(previous, changed_refs) | _reachable(current, [mapping[r] for r in changed_refs])
        for parent in previous.keys() - affected:
            _require(current[parent] == sorted(mapping[child] for child in previous[parent]))
        expected["dependencies"] = after["dependencies"]
    elif kind == "pypi":
        _require(not edges and "pin_graph" not in rescan)
    _same(after, expected)
    versions = {c["purl"] for c in projected}
    _require(versions.isdisjoint(changes))
    original = {(row["purl"], row["cve"]): row for row in findings}
    _require(len(original) == len(findings))
    removed, remaining = [], []
    high = 0
    for (purl, advisory), row in sorted(original.items()):
        changed = purl in changes
        (removed if changed else remaining).append({"purl": purl, "advisory": advisory})
        if changed and severity(row) in ("HIGH", "CRITICAL"):
            high += 1
    _require(removed)
    _same(rescan, {"status": "passed", "instances": len(projected), "versions_checked": len(versions),
                   "input_sha256": rescan["input_sha256"], "completeness": project["completeness"],
                   "removed": removed, "remaining": remaining,
                   **({"pin_graph": rescan["pin_graph"]} if "pin_graph" in project else {})})
    direct = set(edges.get(root, []))
    if kind not in ("pypi", "pub") or "pin_graph" in project:
        _require(before["metadata"]["component"]["bom-ref"] == root and changed_refs <= _reachable(edges, [root]))
    return {"changes": len(changes), "removed": len(removed), "remaining": len(remaining), "high": high,
            "transitive": bool(edges and changed_refs - direct), "instances": len(changed_refs)}


def validate(project, findings, proposal, plan, before, after):
    """Return bounded-input counts only after validating the complete atomic update."""
    try:
        return _validate(project, findings, proposal, plan, before, after)
    except (AttributeError, IndexError, KeyError, TypeError, RecursionError, OverflowError, ValueError,
            npm_fix._Blocked, cargo_fix._Blocked, python_alternatives._Blocked):
        raise ValueError("Inconsistent repair evidence") from None
