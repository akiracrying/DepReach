"""Collect a bounded registry snapshot for the existing npm parent proposal checks.

The caller supplies both authorized transports. Only the version keys from the
package index are considered. No link or archive from a response is followed.
"""
import re
from urllib.parse import quote

from packageurl import PackageURL

from scripts import npm_fix as fix, npm_parent
from scripts.npm_constraints import _alias, satisfies, validate_lock
from scripts.npm_inventory import VERSION


_PARENTS = 4
_OPTIONS = 8
_REQUESTS = 32
_VERSIONS = 10_000


def _copies(instances, reachable, action, name, version, *, parent=False):
    # Check all copies and the public registry URL before disclosing a name.
    # npm_parent will revalidate the original lock bytes independently.
    locations = fix._locations(action, instances.values(), reachable, name, version, instances)
    for location in locations:
        item = instances[location]
        declarations = item["declared_dependencies"]
        if parent:
            declarations = npm_parent._without_dependencies(declarations)
        fix._check_leaf({**declarations, "hasInstallScript": item["has_install_script"]})
    return set(locations)


def _parents(inventory, plan, stats):
    actions = plan["actions"]
    fix._check(isinstance(actions, list) and len(actions) == 1, "single_leaf_plan_required")
    action = actions[0]
    leaf, current, version = fix._candidate(action, {})
    fix._check(len(leaf) <= 214, "invalid_npm_identity")
    selection = inventory["selection"]
    options = {k: selection.get(k) for k in ("node_version", "libc")}
    fix._check(inventory["lockfile_version"] == 3 and inventory["tree_complete"] is True
               and not any(inventory[k] for k in ("issues", "omitted", "root_overrides", "root_has_bundles",
                                                   "root_workspaces"))
               and not selection["omit_dev"] and not selection["omit_optional"]
               and not validate_lock(inventory, **options), "incomplete_inventory")
    instances = {item["location"]: item for item in inventory["instances"]}
    fix._check(len(instances) == len(inventory["instances"]), "duplicate_install_location")
    reachable = fix._reachable(inventory["edges"])
    locations = _copies(instances, reachable, action, leaf, current)
    changes = {loc: {"version": version} for loc in locations}
    _, issues = npm_parent._project(inventory, changes, **options)
    blockers = npm_parent._blockers(issues, instances, leaf, changes)
    stats["parents"] = len(blockers)
    if len(blockers) > _PARENTS:
        stats["truncated"] = True
        raise fix._Blocked("parent_count_limit")

    parents = {}
    for purl in sorted(blockers):
        identity = PackageURL.from_string(purl)
        name = f"{identity.namespace}/{identity.name}" if identity.namespace else identity.name
        fix._check(identity.type == "npm" and not identity.qualifiers and not identity.subpath
                   and identity.to_string() == purl and len(name) <= 214 and re.fullmatch(fix._NAME, name)
                   and npm_parent._STABLE.fullmatch(identity.version) and satisfies(identity.version, "*"),
                   "unsupported_parent_identity")
        # A combined snapshot is indexed by name. Never leak another version's
        # candidate window into this parent's search.
        fix._check(name != leaf, "overlapping_parent_update")
        fix._check(name not in parents, "multiple_parent_versions")
        copies = _copies(instances, reachable, {"purl": purl}, name, identity.version, parent=True)
        constraints = set()
        for edge in inventory["edges"]:
            if edge["status"] != "resolved":
                continue
            if edge["from"] in copies and edge["to"] in changes and not satisfies(version, edge["requested"]):
                fix._check(not edge["optional"] and edge["kind"] == "dependencies" and edge["name"] == leaf
                           and satisfies(current, edge["requested"]) is True, "unsupported_parent_edge")
            if edge["to"] in copies:
                # All installations of this parent move together, including
                # installations with different incoming peers or aliases.
                actual, spec = _alias(edge["name"], edge["requested"])
                fix._check(actual == name, "dependency_identity_mismatch")
                constraints.add(spec)
        fix._check(constraints, "missing_parent_constraints")
        parents[name] = identity, sorted(constraints)
    return (leaf, version), parents


def _options(document, name, identity, constraints, stats):
    fix._check(isinstance(document, dict) and document.get("name") == name and "error" not in document,
               "invalid_package_index")
    versions = document.get("versions")
    fix._check(isinstance(versions, dict) and identity.version in versions, "missing_parent_versions")
    if len(versions) > _VERSIONS:
        stats["truncated"] = True
        raise fix._Blocked("package_version_limit")
    for key in versions:
        fix._check(isinstance(key, str) and len(key) <= 256 and VERSION.fullmatch(key)
                   and satisfies(key, "*", include_prerelease=True) is True, "invalid_package_version")
    found = []
    work = 0
    for version in npm_parent._candidates(identity, versions):
        for spec in constraints:
            work += 1 + len(spec)
            if work > 1_000_000:
                stats["truncated"] = True
                raise fix._Blocked("parent_constraint_limit")
            if not satisfies(version, spec):
                break
        else:
            if len(found) == _OPTIONS:
                stats["truncated"] = True
                break
            found.append(version)
    fix._check(found, "no_compatible_parent_versions")
    return found


def parent_records(inventory, plan, *, fetch, lookup_release):
    """Produce metadata only. npm_parent must still check the lock, releases and advisories."""
    stats = {"scope": "stable_same_major_or_same_minor_for_zero", "max_requests": _REQUESTS,
             "max_versions_per_package": _OPTIONS, "max_parents": _PARENTS, "parents": 0, "candidates": 0,
             "requests": 0, "index_requests": 0, "release_requests": 0, "truncated": False, "reason": None}

    def request(category, callback, *args):
        fix._check(stats["requests"] < _REQUESTS, "registry_request_limit")
        stats["requests"] += 1
        stats[category] += 1
        return fix._lookup(callback, *args)

    def release(name, version):
        row = request("release_requests", lookup_release, name, version)
        fix._check(isinstance(row, dict), "missing_release_metadata")
        fix._check(row.get("name") == name and row.get("version") == version and "error" not in row,
                   "release_identity_mismatch")
        dist = row.get("dist")
        fix._check(isinstance(dist, dict), "missing_release_dist")
        fix._dist(name, version, dist.get("tarball"), dist.get("integrity"))
        return row

    try:
        leaf, parents = _parents(inventory, plan, stats)
        choices = {}
        for name, (identity, ranges) in parents.items():
            index = request("index_requests", fetch, "https://registry.npmjs.org/" + quote(name, safe="@"))
            choices[name] = _options(index, name, identity, ranges, stats)
        records = [release(*leaf)]
        for name, (identity, _) in parents.items():
            records.append(release(name, identity.version))
        # Share the remaining requests fairly. Every parent's window is an
        # ascending prefix even when there are four separate blockers.
        for rank in range(_OPTIONS):
            for name, options in choices.items():
                if rank >= len(options):
                    continue
                if stats["requests"] >= _REQUESTS:
                    stats["truncated"] = True
                    return records, stats
                records.append(release(name, options[rank]))
                stats["candidates"] += 1
        return records, stats
    except fix._Blocked as exc:
        stats["reason"] = str(exc)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError, OverflowError):
        stats["reason"] = "invalid_candidate_input"
    return [], stats
