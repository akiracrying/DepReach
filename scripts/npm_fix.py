"""Prepare an atomic npm v3 leaf update using supplied release and advisory evidence.

No package manager, archive, install hook or network client is invoked here.
The result remains a proposal until an independent re-read, rescan and tests.
"""
import base64
import hashlib
import json
import re
from collections import defaultdict, deque

from packageurl import PackageURL

from scripts.npm_constraints import satisfies, validate_lock
from scripts.npm_inventory import DEPENDENCY_FIELDS, _name, _resolve, _unique_object
from scripts.npm_paths import instance_ref
from scripts.remediation import version_hint


_NAME = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
_LOCATION = re.compile(rf"node_modules/{_NAME}(?:/node_modules/{_NAME})*")
_INSTALL = {"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"}
_CONDITIONS = ("engines", "os", "cpu", "libc")
_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", re.I)
_UNSUPPORTED = {"acceptDependencies", "workspaces", "overrides", "resolutions", "bin", "binary", "devEngines"}


class _Blocked(Exception):
    """Only fixed, non-sensitive reason codes are propagated to the caller."""


def _check(condition, reason):
    if not condition:
        raise _Blocked(reason)


def _dist(name, version, url, integrity):
    filename = name.rsplit("/", 1)[-1]
    expected = f"https://registry.npmjs.org/{name}/-/{filename}-{version}.tgz"
    _check(url == expected, "registry_tarball_mismatch")
    # Validate canonical SRI shape. No claim is made about unseen archive bytes.
    _check(isinstance(integrity, str) and re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", integrity),
           "invalid_sha512_integrity")
    payload = integrity[7:]
    _check(base64.b64encode(base64.b64decode(payload, validate=True)).decode() == payload,
           "invalid_sha512_integrity")


def _safe_part(part):
    return (part not in {".", ".."} and not part.endswith((".", " "))
            and not _RESERVED.fullmatch(part) and re.fullmatch(r"[a-zA-Z0-9_@.+ -]{1,214}", part))


def _empty_bundles(row):
    return all(row.get(key, []) == [] for key in ("bundleDependencies", "bundledDependencies"))


def _empty_extra_dependencies(row):
    # A missing property and its correctly typed empty value add no edges.
    return _empty_bundles(row) and all(row.get(key, {}) == {} for key in (
        "optionalDependencies", "peerDependencies", "peerDependenciesMeta"))


def _supported_metadata(row):
    # Shared by leaf and parent proposals, the lock reader and archive checks.
    # These directories are descriptive only. Never resolve or open a path.
    directories = row.get("directories", {})
    if (_UNSUPPORTED.intersection(row) or not isinstance(directories, dict)
            or directories.keys() - {"test", "lib", "doc"}):
        return False
    for path in directories.values():
        if not isinstance(path, str) or len(path) > 1024:
            return False
        parts = path.removeprefix("./").removesuffix("/").split("/")
        if len(parts) > 32 or any(not _safe_part(p) or p.startswith((".", " "))
                                  or p.lower() in {"node_modules", "package.json", "npm-shrinkwrap.json"}
                                  for p in parts):
            return False
    return True


def _check_leaf(row):
    _check(row.get("dependencies", {}) == {} and _empty_extra_dependencies(row), "non_leaf_package")
    scripts = row.get("scripts", {})
    _check(isinstance(scripts, dict) and not _INSTALL.intersection(scripts)
           and row.get("hasInstallScript", False) is False and row.get("gypfile", False) is False, "install_script")
    _check(_supported_metadata(row) and all(row.get(k, False) is False for k in (
           "link", "inBundle", "hasShrinkwrap", "patched", "packageExtensionsApplied", "npmExtensionApplied")),
           "unsupported_package_shape")


def _lookup(callback, *args):
    try:
        return callback(*args)
    except Exception:
        # Provider failures can mention file paths, registry credentials or tokens.
        raise _Blocked("lookup_failed") from None


def _candidate(action, summary):
    _check(action.get("status") == "review_candidate", "no_verified_candidate")
    package = PackageURL.from_string(action["purl"])
    name = f"{package.namespace}/{package.name}" if package.namespace else package.name
    _check(package.type == "npm" and package.version and not package.qualifiers and not package.subpath
           and re.fullmatch(_NAME, name) and package.to_string() == action["purl"], "invalid_npm_identity")
    candidate = action.get("candidate_version")
    prefix = package._replace(version=None).to_string()
    _check(version_hint(action["purl"], prefix, candidate) and satisfies(candidate, ">" + package.version),
           "invalid_candidate_version")
    advisories = action.get("advisories")
    _check(isinstance(advisories, list) and advisories, "missing_advisory_evidence")
    for advisory in advisories:
        fields = advisory.keys() & {"vdb_fix_versions", "osv_fix_versions"}
        _check(len(fields) == 1, "conflicting_advisory_versions")
        versions = advisory[fields.pop()]
        _check(versions == [candidate], "conflicting_advisory_versions")
    target_purl = package._replace(version=candidate).to_string()
    summary.update(purl=action["purl"], target_purl=target_purl, candidate_version=candidate)
    return name, package.version, candidate


def _reachable(edges):
    children = defaultdict(set)
    for edge in edges:
        if edge["status"] == "resolved":
            children[edge["from"]].add(edge["to"])
    pending = deque([""])
    reached = set()
    while pending:
        for target in children[pending.popleft()] - reached:
            reached.add(target)
            pending.append(target)
    return reached


def _locations(action, instances, reachable, name, version, packages):
    selected = set()
    for row in instances:
        locked = packages[row["location"]]
        same = locked.get("version") == version and _name(row["location"], locked) == name
        _check(same == (row.get("purl") == action["purl"]), "inventory_lock_mismatch")
        if row.get("purl") != action["purl"]:
            continue
        location = row["location"]
        _check(_LOCATION.fullmatch(location) and row["source_kind"] == "registry_tarball"
               and row["source_location"] == location, "unsupported_install_location")
        _check(location in reachable, "installation_path_unknown")
        _check(locked.get("version") == row.get("version") == version
               and row["name"] == name
               and locked.get("integrity") == row.get("integrity")
               and locked.get("resolved") == row.get("resolved"), "inventory_lock_mismatch")
        _check_leaf(locked)
        _dist(name, version, locked.get("resolved"), locked.get("integrity"))
        selected.add(location)
    _check(selected, "missing_installation")
    _check(len({packages[loc]["integrity"] for loc in selected}) == 1, "inconsistent_source_integrity")
    if action.get("instances"):
        refs = {item["component_ref"] for item in action["instances"]}
        _check(refs == {instance_ref(loc) for loc in selected}, "installation_set_changed")
    return sorted(selected)


def _release(metadata, name, version, locations, packages):
    _check(isinstance(metadata, dict), "missing_release_metadata")
    _check(metadata.get("name") == name and metadata.get("version") == version, "release_identity_mismatch")
    _check(not metadata.get("deprecated") and not metadata.get("withdrawn"), "deprecated_release")
    _check_leaf(metadata)
    dist = metadata.get("dist")
    _check(isinstance(dist, dict), "missing_release_dist")
    _dist(name, version, dist.get("tarball"), dist.get("integrity"))
    _check(packages[locations[0]]["integrity"] != dist["integrity"], "unchanged_archive_integrity")
    for loc, entry in packages.items():
        if loc and entry.get("version") == version and _name(loc, entry) == name:
            _check(entry.get("integrity") == dist["integrity"] and entry.get("resolved") == dist["tarball"],
                   "inconsistent_target_integrity")
    for location in locations:
        original = packages[location]
        _check(all(original.get(k) == metadata.get(k) for k in _CONDITIONS), "release_conditions_changed")
        _check(all(k not in original or original[k] == metadata.get(k)
                   for k in ("license", "funding", "deprecated")), "lock_metadata_changed")
    return {"version": version, "resolved": dist["tarball"], "integrity": dist["integrity"]}


def _check_edges(packages, edges):
    """Reconstruct incoming declarations even if an inventory edge was dropped."""
    expected = set()
    for owner, row in packages.items():
        _check(not row.get("link") and (not owner or owner.startswith("node_modules/")),
               "unsupported_install_location")
        for field in DEPENDENCY_FIELDS:
            if owner and field == "devDependencies":
                continue
            for name, spec in row.get(field, {}).items():
                if field == "dependencies" and name in row.get("optionalDependencies", {}):
                    continue
                target = _resolve(owner, name, packages)
                if target:
                    expected.add((owner, field, name, spec, target))
    actual = {(e["from"], e["kind"], e["name"], e["requested"], e["to"])
              for e in edges if e["status"] == "resolved"}
    _check(expected == actual, "inventory_edges_changed")


def _baseline(inventory, lock, digest, node_version, libc):
    _check(inventory.get("lock_sha256") == digest, "lock_changed")
    data = json.loads(lock.decode("utf-8-sig"), object_pairs_hook=_unique_object)
    _check(data.get("lockfileVersion") == inventory["lockfile_version"] == 3
           and "dependencies" not in data, "unsupported_lockfile_version")
    root = data["packages"][""]
    _check(not inventory["root_overrides"] and "overrides" not in root, "root_overrides_unsupported")
    _check(not inventory["root_has_bundles"] and _empty_bundles(root), "root_bundles_unsupported")
    _check(not inventory["root_workspaces"] and "workspaces" not in root, "root_workspaces_unsupported")
    _check(_supported_metadata(root), "unsupported_package_shape")
    selection = inventory["selection"]
    _check(all(k not in selection or selection[k] == v for k, v in (("node_version", node_version), ("libc", libc))),
           "selection_changed")
    _check(not inventory["omitted"] and not selection["omit_dev"] and not selection["omit_optional"],
           "incomplete_installation_scope")
    _check(inventory["tree_complete"] is True and not inventory["issues"], "incomplete_inventory")
    _check(set(data["packages"]) == {"", *(i["location"] for i in inventory["instances"])},
           "inventory_lock_mismatch")
    _check_edges(data["packages"], inventory["edges"])
    issues = validate_lock(inventory, node_version=node_version, libc=libc)
    if issues:
        raise _Blocked(issues[0]["reason"])
    return data


def _encode(data, raw):
    """Follow npm indentation and preserve line endings and the trailing newline."""
    indent = re.search(rb"\n([ \t]{1,8})\"", raw)
    options = {"indent": indent[1].decode()} if indent else {}
    if not indent and b'": ' not in raw:
        options["separators"] = (",", ":")
    body = json.dumps(data, ensure_ascii=False, allow_nan=False, **options)
    if raw.endswith(b"\n"):
        body += "\n"
    if b"\r\n" in raw:
        body = body.replace("\n", "\r\n")
    return body.encode("utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8")


def propose_updates(inventory: dict, lock: bytes, plan: dict, *, lookup_release, lookup_findings,
                    node_version=None, libc=None):
    """Return candidate bytes and redacted evidence. Any blocked action cancels the batch."""
    before = hashlib.sha256(lock).hexdigest()
    evidence = {"schema_version": 1, "verification": "metadata_only", "archive_verified": False,
                "project_tests": "not_run", "status": "blocked", "reason": None, "before_sha256": before,
                "after_sha256": before, "actions": []}
    try:
        actions = plan["actions"]
        _check(isinstance(actions, list), "invalid_plan")
        if not actions:
            evidence["status"] = "no_changes"
            return lock, evidence
        data = _baseline(inventory, lock, before, node_version, libc)
        packages = data["packages"]
        reachable = _reachable(inventory["edges"])
        changes = {}
        for action in actions:
            summary = {"status": "blocked", "reason": None, "locations": []}
            evidence["actions"].append(summary)
            name, current, version = _candidate(action, summary)
            locations = _locations(action, inventory["instances"], reachable, name, current, packages)
            summary["locations"] = locations
            _check(not changes.keys() & set(locations), "duplicate_update")
            metadata = _lookup(lookup_release, name, version)
            patch = _release(metadata, name, version, locations, packages)
            findings = _lookup(lookup_findings, summary["target_purl"])
            _check(isinstance(findings, list), "advisory_lookup_unavailable")
            _check(not findings, "candidate_has_findings")
            for loc in locations:
                changes[loc] = patch
        # Recheck the whole incoming graph, including alternate parents and peers.
        projected = [{**row, **changes.get(row["location"], {})} for row in inventory["instances"]]
        issues = validate_lock({**inventory, "instances": projected}, node_version=node_version, libc=libc)
        if issues:
            raise _Blocked(issues[0]["reason"])
        for location, patch in changes.items():
            packages[location].update(patch)
        result = _encode(data, lock)
    except _Blocked as exc:
        evidence["reason"] = str(exc)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        evidence["reason"] = "invalid_update_input"
    else:
        evidence.update(status="proposed", after_sha256=hashlib.sha256(result).hexdigest())
        for summary in evidence["actions"]:
            summary["status"] = "proposed"
        return result, evidence
    for summary in evidence["actions"]:
        summary["reason"] = evidence["reason"]
    return lock, evidence
