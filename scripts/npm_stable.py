"""Update a single npm v3 PURL without changing any dependency declaration.

The two exact registry records are evidence about metadata only. The caller
reconstructs the inventory, rescans the result and runs any required checks.
"""
import hashlib
import re

from packageurl import PackageURL

from scripts import npm_fix as fix
from scripts.npm_inventory import DEPENDENCY_FIELDS, VERSION
from scripts.npm_parent import _candidates, _project, _without_dependencies


def _shape(row):
    """Keep the leaf safeguards on every field other than ordinary dependencies."""
    fix._check_leaf(_without_dependencies(row))
    fix._check(all(row.get(flag, False) is False for flag in ("optional", "devOptional", "peer")),
               "unsupported_dependency_graph")


def _conditions(row):
    return {key: row[key] for key in fix._CONDITIONS if key in row}


def _instance(item, row, packages):
    location = item["location"]
    parent, _, name = location.removeprefix("node_modules/").rpartition("/node_modules/")
    version = row["version"]
    fix._check(len(location) <= 2048 and fix._LOCATION.fullmatch(location)
               and (not parent or "node_modules/" + parent in packages)
               and len(name) <= 214 and re.fullmatch(fix._NAME, name)
               and all(fix._safe_part(part) and part not in {"node_modules", "package.json"}
                       for part in name.split("/"))
               and row.get("name", name) == name and VERSION.fullmatch(version),
               "unsupported_install_location")
    namespace, _, short = name.rpartition("/")
    purl = PackageURL(type="npm", namespace=namespace or None, name=short, version=version).to_string()
    fix._check(item["purl"] == purl and item["name"] == name and item["version"] == version
               and item["source_kind"] == "registry_tarball" and item["source_location"] == location
               and item["link"] is False and item["in_bundle"] is False and item["has_install_script"] is False
               and item["flags"] == {k: row.get(k, False) for k in ("dev", "optional", "devOptional")}
               and item["conditions"] == _conditions(row)
               and item["declared_dependencies"] == {k: row.get(k, {}) for k in DEPENDENCY_FIELDS}
               and item["resolved"] == row.get("resolved") and item["integrity"] == row.get("integrity"),
               "inventory_lock_mismatch")
    fix._dist(name, version, item["resolved"], item["integrity"])


def _graph(inventory, packages):
    # _baseline reconstructs the set of resolved edges from the lock. Also
    # check multiplicity and missing edges so a fabricated partial set cannot pass.
    edges = inventory["edges"]
    instances = inventory["instances"]
    fix._check(len(instances) == len(packages) - 1
               and inventory["root_lock_conditions"] == _conditions(packages[""]), "inventory_lock_mismatch")
    count = 0
    for location, row in packages.items():
        _shape(row)
        regular, development = row.get("dependencies", {}), row.get("devDependencies", {})
        fix._check(not (location and development) and not regular.keys() & development.keys(),
                   "unsupported_dependency_graph")
        count += len(regular) + len(development)
    fix._check(count == len(edges) == len({(e["from"], e["name"]) for e in edges})
               and all(e["status"] == "resolved" and e["optional"] is False
                       and e["requested"].strip() and not e["requested"].startswith("npm:") for e in edges),
               "unsupported_dependency_graph")
    reachable = fix._reachable(edges)
    production = fix._reachable(e for e in edges if e["kind"] == "dependencies")
    digests, declarations = {}, {}
    for item in instances:
        location = item["location"]
        fix._check(location in reachable, "installation_path_unknown")
        _instance(item, packages[location], packages)
        fix._check(item["flags"]["dev"] is (location not in production), "ambiguous_dependency_scope")
        fix._check(digests.setdefault(item["purl"], item["integrity"]) == item["integrity"],
                   "inconsistent_source_integrity")
        # A PURL has one published declaration. Its installation scope and
        # actual child locations can differ among copies of that declaration.
        shape = (item["declared_dependencies"], item["conditions"])
        fix._check(declarations.setdefault(item["purl"], shape) == shape, "installed_release_mismatch")
    return reachable


def _metadata(lookup, name, version, dependencies, copies):
    metadata = fix._lookup(lookup, name, version)
    fix._check(isinstance(metadata, dict), "missing_release_metadata")
    fix._check(metadata.get("name") == name and metadata.get("version") == version, "release_identity_mismatch")
    fix._check(not metadata.get("deprecated") and not metadata.get("withdrawn"), "deprecated_release")
    _shape(metadata)
    fix._check(metadata.get("dependencies") == dependencies, "dependency_shape_changed")
    dist = metadata.get("dist")
    fix._check(isinstance(dist, dict), "missing_release_dist")
    fix._dist(name, version, dist.get("tarball"), dist.get("integrity"))
    for row in copies:
        fix._check(row.get("dependencies") == dependencies and row["resolved"] == dist["tarball"]
                   and row["integrity"] == dist["integrity"]
                   and _conditions(row) == _conditions(metadata)
                   and all(k not in row or row[k] == metadata.get(k)
                           for k in ("license", "funding", "deprecated", "directories")),
                   "installed_release_mismatch")
    return metadata


def _update(inventory, packages, action, summary, lookup_release, lookup_findings, options):
    name, current, version = fix._candidate(action, summary)
    identity = PackageURL.from_string(summary["purl"])
    fix._check(_candidates(identity, [version]) == [version], "incompatible_release_branch")
    reachable = _graph(inventory, packages)
    instances = inventory["instances"]
    projected = packages.copy()
    existing = []
    for item in instances:
        location = item["location"]
        if item["purl"] == summary["purl"]:
            projected[location] = _without_dependencies(packages[location])
        elif item["purl"] == summary["target_purl"]:
            existing.append(packages[location])
    declared = action.get("instances", [])
    fix._check(isinstance(declared, list) and len(declared) == len({row["component_ref"] for row in declared}),
               "installation_set_changed")
    locations = fix._locations(action, instances, reachable, name, current, projected)
    dependencies = packages[locations[0]].get("dependencies")
    fix._check(isinstance(dependencies, dict) and dependencies and name not in dependencies,
               "unsupported_dependency_graph")
    summary.update(locations=locations, dependency_count=len(dependencies))
    source = _metadata(lookup_release, name, current, dependencies, [packages[loc] for loc in locations])
    target = _metadata(lookup_release, name, version, dependencies, existing)
    fix._check(_conditions(source) == _conditions(target), "release_conditions_changed")
    fix._check(all("directories" not in packages[loc] or packages[loc]["directories"] == target.get("directories")
                   for loc in locations), "lock_metadata_changed")
    patch = fix._release(_without_dependencies(target), name, version, locations, packages)
    # Each copy can use a different hoisted or nested child. Revalidate every
    # incoming constraint and the same exact outgoing targets at each location.
    edges, issues = _project(inventory, {location: patch for location in locations}, **options)
    if issues:
        raise fix._Blocked(issues[0]["reason"])
    findings = fix._lookup(lookup_findings, summary["target_purl"])
    fix._check(isinstance(findings, list), "advisory_lookup_unavailable")
    fix._check(not findings, "candidate_has_findings")
    for location in locations:
        packages[location].update(patch)
    fix._check_edges(packages, edges)


def propose_updates(inventory, lock, plan, *, lookup_release, lookup_findings, node_version=None, libc=None):
    """Return original bytes and a fixed diagnostic on any inconclusive check."""
    digest = hashlib.sha256(lock).hexdigest()
    evidence = {"schema_version": 1, "strategy": "unchanged_npm_dependencies", "verification": "metadata_only",
                "project_tests": "not_run", "archive_verified": False, "status": "blocked", "reason": None,
                "before_sha256": digest, "after_sha256": digest, "actions": []}
    try:
        actions = plan["actions"]
        fix._check(isinstance(actions, list) and len(actions) == 1, "single_package_plan_required")
        summary = {"status": "blocked", "reason": None, "locations": [], "dependency_count": 0}
        evidence["actions"].append(summary)
        options = {"node_version": node_version, "libc": libc}
        data = fix._baseline(inventory, lock, digest, **options)
        fix._check(type(data["lockfileVersion"]) is int, "unsupported_lockfile_version")
        _update(inventory, data["packages"], actions[0], summary, lookup_release, lookup_findings, options)
        result = fix._encode(data, lock)
    except fix._Blocked as exc:
        evidence["reason"] = str(exc)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError):
        evidence["reason"] = "invalid_update_input"
    else:
        evidence.update(status="proposed", after_sha256=hashlib.sha256(result).hexdigest())
        summary["status"] = "proposed"
        return result, evidence
    for item in evidence["actions"]:
        item.update(reason=evidence["reason"], reasons=[evidence["reason"]])
    return lock, evidence
