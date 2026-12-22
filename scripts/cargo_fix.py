"""Propose one graph-preserving Cargo.lock edit from supplied bytes and sparse index rows.

No dependency resolver, registry client, build or hook runs here. An index
checksum is evidence about metadata only. The crate archive is never opened.
"""
import hashlib
import re

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib


_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
_NAME = r"[A-Za-z][A-Za-z0-9_-]{0,63}"
_NUMBER = r"(?:0|[1-9][0-9]{0,19})"
_VERSION = rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
_CHECKSUM = re.compile(r"[0-9a-f]{64}")
_COMPARATOR = re.compile(rf"(?:(<=|>=|=|<|>|\^|~) *)?({_NUMBER}(?:\.{_NUMBER}){{0,2}})(\.\*)?")
_HEADER = re.compile(rb"(?m)^[ \t]*\[\[[ \t]*package[ \t]*\]\][ \t]*(?:#[^\n]*)?\r?$")
_MAX_PACKAGES = 64  # includes the app, leaving one lookup for the candidate
_ROW_KEYS = {"name", "vers", "cksum", "yanked", "deps", "features", "features2",
             "links", "v", "rust_version", "pubtime"}
_DEP_KEYS = {"name", "req", "kind", "optional", "default_features", "features",
             "target", "registry", "package"}


class _Blocked(Exception):
    """Only fixed diagnostic codes may be returned in evidence."""


def _check(condition, reason):
    if not condition:
        raise _Blocked(reason)


def _name(value):
    _check(isinstance(value, str) and re.fullmatch(_NAME, value)
           and not re.fullmatch(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])", value, re.I), "invalid_crate_name")
    return value


def _numbers(value):
    parts = tuple(map(int, value.split(".")))
    _check(max(parts) < 2**64, "invalid_version")
    return parts


def _version(value):
    _check(isinstance(value, str) and re.fullmatch(_VERSION, value), "invalid_version")
    return _numbers(value)


def _matches(version, requirement):
    """Cargo stable release subset. Compare partial bounds at their written precision."""
    _check(isinstance(requirement, str) and 1 <= len(requirement) <= 256
           and requirement.count(",") < 8, "unsupported_dependency_range")
    for clause in requirement.split(","):
        match = _COMPARATOR.fullmatch(clause.strip(" "))
        _check(match, "unsupported_dependency_range")
        op, text, wildcard = match.groups()
        bound = _numbers(text)
        if wildcard:
            _check(not op and len(bound) < 3, "unsupported_dependency_range")
            op = "="
        prefix = version[:len(bound)]
        if op in ("=", "<", ">", "<=", ">="):
            valid = {"=": prefix == bound, "<": prefix < bound, ">": prefix > bound,
                     "<=": prefix <= bound, ">=": prefix >= bound}[op]
        else:
            # Default requirements are carets. Keep through the first nonzero
            # component, or all written components for a zero prefix such as ^0.0.
            width = (min(2, len(bound)) if op == "~" else
                     next((i + 1 for i, n in enumerate(bound) if n), len(bound)))
            valid = prefix >= bound and prefix[:width] == bound[:width]
        if not valid:
            return False
    return True


def _candidate(action):
    _check(isinstance(action, dict) and action.get("status") == "review_candidate", "no_verified_candidate")
    purl = action.get("purl")
    match = isinstance(purl, str) and re.fullmatch(rf"pkg:cargo/({_NAME})@({_VERSION})", purl)
    _check(match, "invalid_cargo_identity")
    name, current = _name(match[1]), match[2]
    target = action.get("candidate_version")
    new = _version(target)
    _check(new > _version(current) and target not in ("99.99.9", "88.88.8") and _matches(new, current),
           "incompatible_candidate")
    if "advisories" in action:
        entries = action["advisories"]
        _check(isinstance(entries, list) and 0 < len(entries) <= 512, "invalid_advisories")
        for item in entries:
            _check(isinstance(item, dict), "invalid_advisories")
            hints = item.keys() & {"osv_fix_versions", "vdb_fix_versions"}
            _check(len(hints) == 1 and item[hints.pop()] == [target], "conflicting_advisory_versions")
    return name, current, target


def _toml(raw, limit, reason):
    _check(isinstance(raw, bytes) and 0 < len(raw) <= limit, reason)
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError, OverflowError):
        raise _Blocked(reason) from None


def _manifest(raw):
    data = _toml(raw, 256 * 1024, "invalid_manifest")
    _check(data.keys() == {"package", "dependencies"}, "unsupported_manifest")
    app, deps = data["package"], data["dependencies"]
    _check(isinstance(app, dict) and isinstance(deps, dict) and 0 < len(deps) < _MAX_PACKAGES,
           "unsupported_manifest")
    _check("rust-version" not in app, "msrv_unsupported")
    _check(not app.keys() - {"name", "version", "edition", "description", "license", "authors"}
           and app.get("edition", "2015") in ("2015", "2018", "2021", "2024")
           and all(isinstance(app.get(key, ""), str) for key in ("description", "license"))
           and isinstance(app.get("authors", []), list)
           and all(isinstance(person, str) for person in app.get("authors", [])), "unsupported_manifest")
    root = _name(app.get("name"))
    _version(app.get("version"))
    requirements = {}
    for name, spec in deps.items():
        if isinstance(spec, dict):
            _check(not spec.keys() - {"version", "optional", "features", "default-features"}
                   and spec.get("optional", False) is False and spec.get("features", []) == []
                   and spec.get("default-features", True) is True, "unsupported_root_dependency")
            spec = spec.get("version")
        requirements[_name(name)] = spec
    return root, app["version"], requirements


def _packages(data, root, root_version):
    rows = data.get("package")
    _check(data.keys() == {"version", "package"} and type(data["version"]) is int
           and data["version"] in (3, 4), "unsupported_lockfile")
    _check(isinstance(rows, list) and 2 <= len(rows) <= _MAX_PACKAGES, "unsupported_package_count")
    packages, names, checksums = {}, set(), set()
    for row in rows:
        _check(isinstance(row, dict) and not row.keys() - {"name", "version", "source", "checksum", "dependencies"},
               "unsupported_lock_entry")
        name = _name(row.get("name"))
        _version(row.get("version"))
        normalized = name.lower().replace("_", "-")
        _check(normalized not in names, "duplicate_crate")
        names.add(normalized)
        if name == root:
            _check("source" not in row and "checksum" not in row
                   and row["version"] == root_version, "root_identity_mismatch")
        else:
            _check(row.get("source") == _REGISTRY, "unsupported_crate_source")
            checksum = row.get("checksum")
            _check(isinstance(checksum, str) and _CHECKSUM.fullmatch(checksum), "invalid_checksum")
            _check(checksum not in checksums, "duplicate_checksum")
            checksums.add(checksum)
        packages[name] = row
    _check(root in packages, "root_identity_mismatch")
    return packages


def _graph(packages, root):
    graph = {}
    for name, row in packages.items():
        refs = row.get("dependencies", [])
        # Cargo's compact references suffice for a graph with one version per
        # name. A qualified reference would itself require a second lock edit.
        _check(isinstance(refs, list) and len(refs) < _MAX_PACKAGES
               and all(isinstance(r, str) and r in packages and r != root for r in refs)
               and len(set(refs)) == len(refs), "invalid_dependency_reference")
        graph[name] = set(refs)
    seen, active = set(), set()

    def visit(name):
        _check(name not in active, "dependency_cycle")
        if name not in seen:
            active.add(name)
            for child in graph[name]:
                visit(child)
            active.remove(name)
            seen.add(name)

    visit(root)
    _check(seen == packages.keys(), "disconnected_package")
    return graph


def _check_instance(action, name, root, packages, graph):
    instances = action.get("instances", [])
    if instances == []:
        return
    _check(isinstance(instances, list) and len(instances) == 1 and isinstance(instances[0], dict),
           "installation_set_changed")
    instance = instances[0]
    # Match the inventory's registry-only, file-order component numbering.
    index = [item for item in packages if item != root].index(name) + 1
    relation = "direct" if name in graph[root] else "transitive"
    _check(instance.get("component_ref") == f"depreach:cargo:{index}"
           and instance.get("relationship", relation) == relation
           and instance.get("declaration_group", "dependencies") == "dependencies", "installation_set_changed")
    if "root_dependency" in instance:
        reaches = {name}
        while True:
            more = {parent for parent, refs in graph.items() if refs & reaches} - reaches
            if not more:
                break
            reaches.update(more)
        first = {name} if relation == "direct" else graph[root] & reaches
        _check(instance["root_dependency"] in [f"pkg:cargo/{n}@{packages[n]['version']}" for n in first],
               "installation_set_changed")


def _lookup(callback, *args):
    try:
        return callback(*args)
    except ValueError:
        # Infrastructure errors require a different CI exit code. Never copy
        # provider paths, tokens or response bodies into the new exception.
        raise ValueError("Cargo provider unavailable") from None
    except Exception:
        raise _Blocked("lookup_failed") from None


def _release(lookup, name, version):
    row = _lookup(lookup, name, version)
    _check(isinstance(row, dict), "missing_release_metadata")
    _check(row.get("name") == name and row.get("vers") == version, "release_identity_mismatch")
    _check(not row.keys() - _ROW_KEYS and type(row.get("v", 1)) is int and row.get("v", 1) in (1, 2)
           and ("features2" not in row or row.get("v") == 2)
           and row.get("links") is None, "unsupported_release_metadata")
    _check(row.get("yanked") is False, "yanked_release")
    _check(row.get("rust_version") is None, "msrv_unsupported")
    _check(row.get("features", {}) == {} and row.get("features2", {}) == {}, "features_unsupported")
    checksum = row.get("cksum")
    _check(isinstance(checksum, str) and _CHECKSUM.fullmatch(checksum), "invalid_checksum")
    deps = row.get("deps")
    _check(isinstance(deps, list) and len(deps) < _MAX_PACKAGES, "invalid_release_dependencies")
    requirements = {}
    for dep in deps:
        _check(isinstance(dep, dict) and not dep.keys() - _DEP_KEYS and dep.get("kind") in (None, "normal")
               and dep.get("optional", False) is False and dep.get("default_features", True) is True
               and dep.get("features", []) == [] and dep.get("target") is None
               and dep.get("registry") is None and dep.get("package") is None, "unsupported_release_dependency")
        child = _name(dep.get("name"))
        _check(child not in requirements, "duplicate_release_dependency")
        requirements[child] = dep.get("req")
    return checksum, requirements


def _constraints(owner, requirements, packages, graph, name, target):
    _check(requirements.keys() == graph[owner], "dependency_graph_mismatch")
    for child, spec in requirements.items():
        _check(_matches(_version(packages[child]["version"]), spec), "locked_range_mismatch")
        if child == name:
            _check(_matches(_version(target), spec), "dependency_range_mismatch")


def _rewrite(raw, data, index, version, checksum):
    headers = list(_HEADER.finditer(raw))
    _check(len(headers) == len(data["package"]), "unsupported_lock_layout")
    start = headers[index].end()
    stop = headers[index + 1].start() if index + 1 < len(headers) else len(raw)
    block = raw[start:stop]
    row = data["package"][index]
    for field, value in (("version", version), ("checksum", checksum)):
        pattern = (rb"(?m)^[ \t]*" + field.encode() + rb"""[ \t]*=[ \t]*(["'])([0-9a-f.]+)\1[ \t]*(?:#[^\n]*)?\r?$""")
        matches = list(re.finditer(pattern, block))
        _check(len(matches) == 1 and matches[0][2] == row[field].encode(), "unsupported_lock_layout")
        left, right = matches[0].span(2)
        block = block[:left] + value.encode() + block[right:]
    updated = raw[:start] + block + raw[stop:]
    # Verify both the intended coordinates and the entire remaining document.
    expected = list(data["package"])
    expected[index] = {**row, "version": version, "checksum": checksum}
    _check(_toml(updated, 1024 * 1024, "lock_rewrite_failed") == {**data, "package": expected},
           "lock_rewrite_failed")
    return updated


def propose_updates(raw: bytes, manifest: bytes, plan: dict, *, lookup_release, lookup_findings):
    """Return original bytes and a redacted reason whenever the proposal cannot be proved."""
    before = hashlib.sha256(raw).hexdigest() if isinstance(raw, bytes) else None
    evidence = {"schema_version": 1, "verification": "metadata_only", "archive_verified": False,
                "project_tests": "not_run", "status": "blocked", "reason": None, "actions": [],
                "before_sha256": before, "after_sha256": before}
    try:
        _check(isinstance(plan, dict) and isinstance(plan.get("actions"), list), "invalid_plan")
        if not plan["actions"]:
            evidence.update(status="not_applicable", reason="no_actions")
            return raw, evidence
        _check(len(plan["actions"]) == 1, "multiple_actions")
        action = plan["actions"][0]
        name, current, target = _candidate(action)
        root, root_version, direct = _manifest(manifest)
        evidence["manifest_sha256"] = hashlib.sha256(manifest).hexdigest()
        data = _toml(raw, 1024 * 1024, "invalid_lockfile")
        packages = _packages(data, root, root_version)
        _check(name != root and name in packages and packages[name]["version"] == current, "source_version_mismatch")
        graph = _graph(packages, root)
        _check_instance(action, name, root, packages, graph)
        _constraints(root, direct, packages, graph, name, target)
        original = {}
        for owner, row in packages.items():
            if owner == root:
                continue
            checksum, requirements = _release(lookup_release, owner, row["version"])
            _check(checksum == row["checksum"], "source_checksum_mismatch")
            _constraints(owner, requirements, packages, graph, name, target)
            if owner == name:
                original = requirements
        checksum, requirements = _release(lookup_release, name, target)
        _check(all(row.get("checksum") != checksum for row in packages.values()), "duplicate_checksum")
        _check(requirements == original, "candidate_dependencies_changed")
        target_purl = f"pkg:cargo/{name}@{target}"
        findings = _lookup(lookup_findings, target_purl)
        _check(isinstance(findings, list), "invalid_findings")
        _check(not findings, "candidate_has_findings")
        updated = _rewrite(raw, data, list(packages).index(name), target, checksum)
        proposed = {"status": "proposed", "purl": action["purl"], "target_purl": target_purl,
                    "candidate_version": target, "incoming_constraints": sum(name in refs for refs in graph.values())}
        evidence.update(status="proposed", actions=[proposed], after_sha256=hashlib.sha256(updated).hexdigest())
        return updated, evidence
    except _Blocked as exc:
        evidence["reason"] = str(exc)
        return raw, evidence
