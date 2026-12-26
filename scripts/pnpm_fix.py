"""Propose one pnpm lock update against a fully checked, unchanged registry graph."""
import hashlib
import json
import re
from collections import defaultdict

from packageurl import PackageURL

from scripts import npm_fix as fix
from scripts.npm_constraints import _conditions, satisfies
from scripts.npm_inventory import _unique_object
from scripts.npm_parent import _candidates, _without_dependencies
from scripts.npm_supply import _integrity
from scripts.pnpm_changes import Lock


_GROUPS = ("dependencies", "devDependencies")
_ROOT = {"name", "version", "private", "packageManager", "type", "engines", "scripts", *_GROUPS,
         "main", "types", "module", "exports", "files", "sideEffects", "description", "license",
         "author", "repository", "bugs", "funding", "keywords", "homepage"}
_SETTINGS = {"autoInstallPeers", "excludeLinksFromLockfile"}
_MAX_PACKAGES = 63
_MAX_EDGES = 512
_STABLE = re.compile(r"[0-9]{1,16}\.[0-9]{1,16}\.[0-9]{1,16}")


def _name(name):
    fix._check(isinstance(name, str) and len(name) <= 214 and re.fullmatch(fix._NAME, name)
               and all(fix._safe_part(part) and part not in {"node_modules", "package.json", "constructor",
                                                            "prototype", "__proto__"} for part in name.split("/")),
               "unsupported_package_name")


def _version(version):
    fix._check(isinstance(version, str) and _STABLE.fullmatch(version) and satisfies(version, "*"),
               "unsupported_package_version")


def _edge(version, spec):
    _version(version)
    fix._check(isinstance(spec, str) and 0 < len(spec) <= 512 and spec.strip() == spec
               and spec.isascii() and spec.isprintable(), "dependency_range_unsupported")
    result = satisfies(version, spec)
    fix._check(result is not None, "dependency_range_unsupported")
    fix._check(result, "dependency_range_mismatch")


def _scripts(record):
    scripts = record.get("scripts", {})
    fix._check(isinstance(scripts, dict) and scripts.keys() <= {"test", "test:unit"}
               and all(isinstance(s, str) and len(s) <= 4096 for s in scripts.values()), "install_script")


def _reject_number(_):
    raise fix._Blocked("unsupported_root_manifest")


def _manifest(raw, node_version):
    fix._check(len(raw) <= 1024 * 1024, "pnpm_input_limit")
    root = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique_object, parse_constant=_reject_number,
                      parse_float=_reject_number, parse_int=_reject_number)
    fix._check(isinstance(root, dict) and root.keys() <= _ROOT and type(root.get("private", False)) is bool,
               "unsupported_root_manifest")
    if "name" in root:
        _name(root["name"])
    if "version" in root:
        _version(root["version"])
    if "packageManager" in root:
        fix._check(re.fullmatch(r"pnpm@(?:9|10|11)\.(?:0|[1-9][0-9]{0,15})\.(?:0|[1-9][0-9]{0,15})"
                                r"(?:\+sha512\.[0-9a-f]{128}|\+sha224\.[0-9a-f]{56})?", root["packageManager"]),
                   "unsupported_package_manager")
    _scripts(root)
    issues = list(_conditions("", root, {}, node_version))
    if issues:
        raise fix._Blocked(issues[0]["reason"])
    fix._check(all(isinstance(root.get(group, {}), dict) for group in _GROUPS)
               and not root.get("dependencies", {}).keys() & root.get("devDependencies", {}).keys(),
               "unsupported_root_manifest")
    return root


def _graph(data, root):
    """Validate all edges and index every incoming scalar by exact snapshot key."""
    fix._check(data.get("lockfileVersion") == "9.0", "unsupported_lockfile_version")
    fix._check(data.keys() <= {"lockfileVersion", "settings", "importers", "packages", "snapshots"}
               and isinstance(data.get("settings", {}), dict) and data.get("settings", {}).keys() <= _SETTINGS,
               "unsupported_pnpm_settings")
    fix._check(isinstance(data.get("importers"), dict) and data["importers"].keys() == {"."}, "unsupported_importers")
    importer = data["importers"]["."]
    fix._check(isinstance(importer, dict) and importer.keys() <= set(_GROUPS), "unsupported_importers")
    packages, snapshots = data["packages"], data["snapshots"]
    fix._check(isinstance(packages, dict) and isinstance(snapshots, dict)
               and packages.keys() == snapshots.keys(), "incomplete_pnpm_graph")
    fix._check(0 < len(packages) <= _MAX_PACKAGES, "pnpm_input_limit")
    incoming, children = defaultdict(list), defaultdict(list)

    def link(owner, name, version, path):
        _name(name)
        _version(version)
        target = f"{name}@{version}"
        fix._check(target in packages, "incomplete_pnpm_graph")
        incoming[target].append(path)
        children[owner].append(target)

    for group in _GROUPS:
        specs, locked = root.get(group, {}), importer.get(group, {})
        fix._check(isinstance(locked, dict) and specs.keys() == locked.keys(), "root_declaration_mismatch")
        for name, row in locked.items():
            fix._check(isinstance(row, dict) and row.keys() == {"specifier", "version"}
                       and row["specifier"] == specs[name], "root_declaration_mismatch")
            _edge(row["version"], specs[name])
            link("", name, row["version"], ("importers", ".", group, name, "version"))
    for key, entry in packages.items():
        name, _, version = key.rpartition("@")
        _name(name)
        _version(version)
        fix._check(isinstance(entry, dict) and entry.keys() == {"resolution"}
                   and isinstance(entry["resolution"], dict) and entry["resolution"].keys() == {"integrity"},
                   "unsupported_pnpm_resolution")
        # A single canonical SRI is mandatory even before any provider gets called.
        integrity = entry["resolution"]["integrity"]
        fix._check(isinstance(integrity, str) and len(integrity.split()) == 1 and integrity == integrity.strip()
                   and "sha512" in _integrity(integrity, set()), "invalid_sha512_integrity")
        row = snapshots[key]
        fix._check(isinstance(row, dict) and row.keys() <= {"dependencies"}
                   and isinstance(row.get("dependencies", {}), dict), "unsupported_pnpm_snapshot")
        for child, value in row.get("dependencies", {}).items():
            link(key, child, value, ("snapshots", key, "dependencies", child))
    fix._check(sum(map(len, incoming.values())) <= _MAX_EDGES, "pnpm_input_limit")
    visited, stack = set(), set()

    def visit(key):
        fix._check(key not in stack, "cyclic_pnpm_graph")
        if key in visited:
            return
        stack.add(key)
        for child in children[key]:
            visit(child)
        stack.remove(key)
        visited.add(key)

    visit("")
    fix._check(visited == {"", *packages}, "incomplete_pnpm_graph")
    return incoming


def _release(lookup, key):
    name, _, version = key.rpartition("@")
    row = fix._lookup(lookup, name, version)
    fix._check(isinstance(row, dict), "missing_release_metadata")
    fix._check(row.get("name") == name and row.get("version") == version, "release_identity_mismatch")
    fix._check(not row.get("deprecated") and not row.get("withdrawn"), "deprecated_release")
    _scripts(row)
    fix._check_leaf(_without_dependencies(row))
    fix._check(not row.keys() & {"pnpm", "dependenciesMeta", "packageExtensions", "patchedDependencies",
                                 "requiresBuild", "hasBin", "optional", "peer", "devOptional", *fix._CONDITIONS},
               "unsupported_package_shape")
    dist = row.get("dist")
    fix._check(isinstance(dist, dict), "missing_release_dist")
    fix._dist(name, version, dist.get("tarball"), dist.get("integrity"))
    deps = row.get("dependencies", {})
    fix._check(isinstance(deps, dict) and len(deps) <= _MAX_PACKAGES, "unsupported_dependency_graph")
    return dist["integrity"], deps.copy()


def _verify(data, records):
    """A snapshot gives concrete versions. Only the exact release gives their ranges."""
    digests = set()
    for key, entry in data["packages"].items():
        integrity, declarations = records[key]
        fix._check(entry["resolution"]["integrity"] == integrity, "installed_release_mismatch")
        fix._check(integrity not in digests, "inconsistent_source_integrity")
        digests.add(integrity)
        locked = data["snapshots"][key].get("dependencies", {})
        fix._check(declarations.keys() == locked.keys(), "dependency_shape_changed")
        for name, spec in declarations.items():
            _edge(locked[name], spec)


def _update(raw, manifest, action, summary, lookup_release, lookup_findings, node_version):
    name, current, version = fix._candidate(action, summary)
    _name(name)
    _version(current)
    _version(version)
    fix._check(_candidates(PackageURL.from_string(action["purl"]), [version]) == [version],
               "incompatible_release_branch")
    old, new = f"{name}@{current}", f"{name}@{version}"
    ref = "depreach:pnpm:" + hashlib.sha256(old.encode()).hexdigest()
    instances = action.get("instances")
    fix._check(isinstance(instances, list) and len(instances) == 1 and instances[0]["component_ref"] == ref,
               "installation_set_changed")
    root, lock = _manifest(manifest, node_version), Lock(raw)
    incoming = _graph(lock.data, root)
    fix._check(old in incoming, "missing_installation")
    fix._check(new not in incoming, "target_already_present")
    records = {key: _release(lookup_release, key) for key in sorted(incoming)}
    _verify(lock.data, records)
    records[new] = _release(lookup_release, new)
    digest, dependencies = records[new]
    fix._check(digest != records[old][0], "unchanged_archive_integrity")
    fix._check(dependencies == records[old][1], "dependency_shape_changed")
    summary.update(incoming_count=len(incoming[old]), dependency_count=len(dependencies))
    result, after = lock.replace(old, new, digest, incoming[old])
    _graph(after, root)
    _verify(after, records)
    findings = fix._lookup(lookup_findings, summary["target_purl"])
    fix._check(isinstance(findings, list), "advisory_lookup_unavailable")
    fix._check(not findings, "candidate_has_findings")
    return result


def propose_updates(raw: bytes, manifest: bytes, plan: dict, *, lookup_release, lookup_findings,
                    node_version=None, libc=None):
    """Return original bytes and bounded reasons on any incomplete check.

    Platform-dependent releases (including libc constraints) are unsupported.
    No registry archive, installation or test result is inferred from metadata.
    """
    before = hashlib.sha256(raw).hexdigest()
    evidence = {"schema_version": 1, "strategy": "pnpm_frozen_graph", "verification": "metadata_only",
                "project_tests": "not_run", "archive_verified": False, "status": "blocked", "reason": None,
                "before_sha256": before, "after_sha256": before, "actions": []}
    try:
        actions = plan["actions"]
        if actions == []:
            evidence["status"] = "no_changes"
            return raw, evidence
        fix._check(isinstance(actions, list) and len(actions) == 1, "single_package_plan_required")
        summary = {"status": "blocked", "reasons": [], "incoming_count": 0, "dependency_count": 0}
        evidence["actions"].append(summary)
        result = _update(raw, manifest, actions[0], summary, lookup_release, lookup_findings, node_version)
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
    return raw, evidence
