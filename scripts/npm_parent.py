"""Bounded npm v3 fallback for a leaf blocked by its immediate parents.

Work only with a caller-provided version snapshot. All copies of one parent
PURL must admit the same release. Only its existing range on the affected
leaf may change. The caller reparses and rescans the proposed bytes.
"""
import hashlib
import re

from packageurl import PackageURL

from scripts import npm_fix as fix
from scripts.npm_constraints import satisfies, validate_lock
from scripts.remediation import version_hint


_STABLE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


def _index(records):
    fix._check(isinstance(records, list), "missing_release_snapshot")
    result = {}
    for row in records:
        fix._check(isinstance(row, dict) and isinstance(row.get("name"), str)
                   and isinstance(row.get("version"), str), "invalid_release_snapshot")
        versions = result.setdefault(row["name"], {})
        fix._check(row["version"] not in versions, "duplicate_release")
        versions[row["version"]] = row
    return result


def _without_dependencies(row):
    # All other leaf safety checks, including scripts, peers and bins, still apply.
    return {key: value for key, value in row.items() if key != "dependencies"}


def _project(inventory, changes, *, node_version, libc):
    instances = [{**item, **changes.get(item["location"], {})} for item in inventory["instances"]]
    edges = []
    for edge in inventory["edges"]:
        dependencies = changes.get(edge["from"], {}).get("dependencies")
        if dependencies is not None and edge["kind"] == "dependencies":
            edge = {**edge, "requested": dependencies[edge["name"]]}
        edges.append(edge)
    graph = {**inventory, "instances": instances, "edges": edges}
    return edges, validate_lock(graph, node_version=node_version, libc=libc)


def _blockers(issues, instances, leaf, locations):
    fix._check(issues, "direct_leaf_update_available")
    parents = set()
    for issue in issues:
        fix._check(issue["reason"] == "dependency_range_mismatch" and issue["location"] in locations,
                   "unsupported_dependency_conflict")
        fix._check(issue["parent"], "root_range_blocks_update")
        fix._check(issue["kind"] == "dependencies" and issue["name"] == leaf,
                   "unsupported_parent_edge")
        parents.add(instances[issue["parent"]]["purl"])
    return parents


def _parent_source(purl, packages, instances, reachable, records, leaf):
    identity = PackageURL.from_string(purl)
    name = f"{identity.namespace}/{identity.name}" if identity.namespace else identity.name
    version = identity.version
    fix._check(identity.type == "npm" and not identity.qualifiers and not identity.subpath
               and re.fullmatch(fix._NAME, name) and _STABLE.fullmatch(version) and satisfies(version, "*"),
               "unsupported_parent_identity")
    source = records.get(name, {}).get(version)
    fix._check(source is not None, "missing_parent_source_metadata")
    fix._check_leaf(_without_dependencies(source))
    dist = source.get("dist")
    fix._check(isinstance(dist, dict), "missing_parent_source_dist")
    fix._dist(name, version, dist.get("tarball"), dist.get("integrity"))
    dependencies = source.get("dependencies")
    fix._check(isinstance(dependencies, dict) and leaf in dependencies, "missing_parent_dependency")
    # The lock and the exact installed release must agree on every dependency.
    # Only after proving this can the shared source checks see the dependency-free projection.
    projected = packages.copy()
    for item in instances:
        if item.get("purl") != purl:
            continue
        location = item["location"]
        row = packages[location]
        fix._check(row.get("dependencies") == dependencies and row.get("resolved") == dist["tarball"]
                   and row.get("integrity") == dist["integrity"]
                   and all(row.get(k) == source.get(k) for k in fix._CONDITIONS),
                   "parent_source_mismatch")
        projected[location] = _without_dependencies(row)
    locations = fix._locations({"purl": purl}, instances, reachable, name, version, projected)
    return identity, name, locations, dependencies


def _candidates(identity, versions):
    """Keep the installed major, or its minor for pre-1.0 parents, even under a wildcard."""
    major, minor, _ = identity.version.split(".")
    branch = f"{major}.{minor}." if major == "0" else f"{major}."
    prefix = identity._replace(version=None).to_string()
    allowed = [v for v in versions if v.startswith(branch) and _STABLE.fullmatch(v)
               and version_hint(identity.to_string(), prefix, v) and satisfies(v, ">" + identity.version)]
    return sorted(allowed, key=lambda version: tuple(int(part) for part in version.split(".")))


def _parent_patch(metadata, name, version, locations, packages, old_dependencies, leaf, target):
    dependencies = metadata.get("dependencies")
    fix._check(isinstance(dependencies, dict) and dependencies.keys() == old_dependencies.keys()
               and all(dependencies[k] == value for k, value in old_dependencies.items() if k != leaf),
               "parent_dependency_shape_changed")
    fix._check(satisfies(target, dependencies[leaf]) is True, "parent_leaf_range_mismatch")
    patch = fix._release(_without_dependencies(metadata), name, version, locations, packages)
    return {**patch, "dependencies": {**old_dependencies, leaf: dependencies[leaf]}}


def _clean_target(lookup_findings, purl):
    findings = fix._lookup(lookup_findings, purl)
    fix._check(isinstance(findings, list), "advisory_lookup_unavailable")
    return not findings


def _search(inventory, packages, action, records, lookup_findings, options, evidence, max_attempts):
    reachable = fix._reachable(inventory["edges"])
    instances = {item["location"]: item for item in inventory["instances"]}
    summary = {"status": "blocked", "reason": None, "role": "leaf", "locations": []}
    evidence["actions"].append(summary)
    leaf, current, version = fix._candidate(action, summary)
    locations = fix._locations(action, instances.values(), reachable, leaf, current, packages)
    summary["locations"] = locations
    patch = fix._release(records.get(leaf, {}).get(version), leaf, version, locations, packages)
    fix._check(_clean_target(lookup_findings, summary["target_purl"]), "candidate_has_findings")
    changes = {loc: patch for loc in locations}
    _, issues = _project(inventory, changes, **options)
    parents = _blockers(issues, instances, leaf, changes)
    rejected = evidence["rejected"]
    for purl in sorted(parents):
        identity, name, copies, dependencies = _parent_source(
            purl, packages, instances.values(), reachable, records, leaf)
        fix._check(name != leaf and not changes.keys() & set(copies), "overlapping_parent_update")
        proposal = {"status": "blocked", "reason": None, "role": "parent", "purl": purl,
                    "candidate_version": None, "target_purl": None, "locations": copies}
        evidence["actions"].append(proposal)
        for candidate in _candidates(identity, records[name]):
            fix._check(evidence["attempts"] < max_attempts, "parent_attempt_limit")
            evidence["attempts"] += 1
            target = identity._replace(version=candidate).to_string()
            try:
                fix._check(target not in parents, "overlapping_parent_update")
                patch = _parent_patch(records[name][candidate], name, candidate, copies, packages,
                                      dependencies, leaf, version)
                attempt = {**changes, **{loc: patch for loc in copies}}
                _, remaining = _project(inventory, attempt, **options)
                # Other as-yet unchanged parents may still reject this leaf.
                # No release may change their incoming constraints, so each
                # parent can be minimized independently without backtracking.
                for issue in remaining:
                    fix._check(issue["reason"] == "dependency_range_mismatch"
                               and issue["location"] in locations and issue["parent"] not in attempt,
                               "parent_range_conflict")
            except fix._Blocked as exc:
                rejected[str(exc)] = rejected.get(str(exc), 0) + 1
                continue
            if not _clean_target(lookup_findings, target):
                rejected["parent_has_findings"] = rejected.get("parent_has_findings", 0) + 1
                continue
            proposal.update(candidate_version=candidate, target_purl=target)
            changes = attempt
            break
        else:
            raise fix._Blocked("no_compatible_parent_release")
    edges, issues = _project(inventory, changes, **options)
    fix._check(not issues, "parent_range_conflict")
    for location, patch in changes.items():
        packages[location].update(patch)
    fix._check_edges(packages, edges)


def propose_parent_update(inventory, lock: bytes, plan, *, release_records: list[dict], lookup_findings,
                          node_version=None, libc=None, max_attempts=64):
    """Propose one atomic batch for a single leaf PURL and all blocking parent copies."""
    digest = hashlib.sha256(lock).hexdigest()
    evidence = {"schema_version": 1, "strategy": "parent_upgrade", "verification": "metadata_only",
                "project_tests": "not_run", "archive_verified": False, "status": "blocked", "reason": None,
                "before_sha256": digest, "after_sha256": digest, "actions": [], "attempts": 0, "rejected": {}}
    try:
        actions = plan["actions"]
        fix._check(isinstance(actions, list) and len(actions) == 1, "single_leaf_plan_required")
        fix._check(type(max_attempts) is int and max_attempts > 0, "invalid_attempt_limit")
        options = {"node_version": node_version, "libc": libc}
        data = fix._baseline(inventory, lock, digest, **options)
        _search(inventory, data["packages"], actions[0], _index(release_records), lookup_findings,
                options, evidence, max_attempts)
        result = fix._encode(data, lock)
    except fix._Blocked as exc:
        evidence["reason"] = str(exc)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        evidence["reason"] = "invalid_update_input"
    else:
        evidence.update(status="proposed", after_sha256=hashlib.sha256(result).hexdigest())
        for item in evidence["actions"]:
            item["status"] = "proposed"
        return result, evidence
    for item in evidence["actions"]:
        item["reason"] = evidence["reason"]
    return lock, evidence
