"""Synthetic registry, hosted copies and nested children, without any installs."""
import copy
import hashlib
import json

import pytest

from scripts.npm_constraints import validate_lock
from scripts.npm_inventory import read_npm_inventory
from scripts.npm_stable import propose_updates
from scripts.remediation import build_plan
from tests.test_npm_fix import dist, leaf, plan, release, snapshot


OLD = "1.0.0"
NEW = "1.1.0"
OUTER = "node_modules/outer"
CHILD = "node_modules/child"
SHARED = "node_modules/@team/shared"
SECOND = "node_modules/second/" + OUTER
EXISTING = "node_modules/third/" + OUTER
DEPS = {"child": "^2", "@team/shared": "~3.1.0"}


def _record(name, version):
    return {**release(name, version), "dependencies": DEPS.copy(), "scripts": {"test": "never-run"},
            "devDependencies": {"test-helper": "1"}}


def _project(tmp_path, *, copies=False, extra=None, current=OLD, spec="*", nested_spec="^1", **options):
    root = {"dependencies": {"outer": spec}}
    entries = {OUTER: leaf("outer", current, dependencies=DEPS.copy()), CHILD: leaf("child", "2.0.0"),
               SHARED: leaf("@team/shared", "3.1.0")}
    if copies:
        root["dependencies"].update(second="1", third="1")
        entries.update({
            "node_modules/second": leaf("second", dependencies={"outer": nested_spec}),
            "node_modules/third": leaf("third", dependencies={"outer": "^1"}),
            SECOND: leaf("outer", current, dependencies=DEPS.copy()),
            SECOND + "/" + CHILD: leaf("child", "2.3.4"),
            EXISTING: leaf("outer", NEW, dependencies=DEPS.copy()),
        })
    for location, change in (extra or {}).items():
        entries.setdefault(location, {}).update(change)
    return snapshot(tmp_path, entries, root=root, **options)


def _run(inv, raw, selected=None, *, lookup_release=_record, lookup_findings=lambda _: [], **options):
    chosen = plan("outer") if selected is None else selected
    before = copy.deepcopy((inv, chosen))
    result, report = propose_updates(inv, raw, chosen, lookup_release=lookup_release,
                                     lookup_findings=lookup_findings, **options)
    assert (inv, chosen) == before
    assert report["strategy"] == "unchanged_npm_dependencies" and report["verification"] == "metadata_only"
    assert report["archive_verified"] is False and report["project_tests"] == "not_run"
    assert report["before_sha256"] == hashlib.sha256(raw).hexdigest()
    assert report["after_sha256"] == hashlib.sha256(result).hexdigest()
    assert all(value not in json.dumps(report) for value in ("secret", "https://", "sha512-", "never-run"))
    if report["status"] == "proposed":
        assert result != raw and report["reason"] is None
        assert len(report["actions"]) == 1 and report["actions"][0]["status"] == "proposed"
    else:
        assert report["status"] == "blocked" and report["reason"] and result == raw
        for action in report["actions"]:
            assert action["status"] == "blocked" and action["reasons"] == [report["reason"]]
    return result, report


def test_all_affected_copies_keep_their_own_children_and_existing_target(tmp_path):
    inv, raw = _project(tmp_path, copies=True)
    releases, lookups = [], []
    after, report = _run(inv, raw, plan("outer", [OUTER, SECOND]),
                         lookup_release=lambda n, v: releases.append((n, v)) or _record(n, v),
                         lookup_findings=lambda purl: lookups.append(purl) or [])
    assert releases == [("outer", OLD), ("outer", NEW)] and lookups == ["pkg:npm/outer@1.1.0"]
    action, = report["actions"]
    assert action["purl"] == "pkg:npm/outer@1.0.0" and action["target_purl"] == lookups[0]
    assert action["dependency_count"] == 2 and action["locations"] == [OUTER, SECOND]
    expected = json.loads(raw)
    for location in action["locations"]:
        expected["packages"][location].update(leaf("outer", NEW))
    assert after == (json.dumps(expected, indent=2) + "\n").replace("\n", "\r\n").encode()
    lock = tmp_path / "package-lock.json"
    assert lock.read_bytes() == raw
    lock.write_bytes(after)
    updated = read_npm_inventory(tmp_path)
    assert updated["tree_complete"] and not validate_lock(updated) and updated["edges"] == inv["edges"]
    assert {e["to"] for e in updated["edges"] if e["name"] == "child"} == {CHILD, SECOND + "/" + CHILD}


def test_scoped_dev_package_and_child_keep_names_conditions_and_paths(tmp_path):
    loc = "node_modules/@team/outer"
    options = {"engines": {"node": ">=20"}, "os": ["linux"], "license": "MIT"}
    inv, raw = snapshot(tmp_path, {loc: leaf("@team/outer", dev=True, dependencies=DEPS, **options),
                                   CHILD: leaf("child", "2.0.1", dev=True),
                                   SHARED: leaf("@team/shared", "3.1.3", dev=True)},
                        root={"devDependencies": {"@team/outer": "^1"}}, target_os="linux")
    result, report = _run(inv, raw, plan("%40team/outer", [loc]), node_version="24.22.3",
                          lookup_release=lambda n, v: {**_record(n, v), **options})
    assert report["actions"][0]["target_purl"] == "pkg:npm/%40team/outer@1.1.0"
    expected = json.loads(raw)
    expected["packages"][loc].update(leaf("@team/outer", NEW))
    assert json.loads(result) == expected


@pytest.mark.parametrize("location", [OUTER, SECOND, CHILD, SHARED, SECOND + "/" + CHILD])
def test_production_path_cannot_end_in_a_dev_install(tmp_path, location):
    _, report = _run(*_project(tmp_path, copies=True, extra={location: {"dev": True}}))
    assert report["reason"] == "ambiguous_dependency_scope"


@pytest.mark.parametrize("dev_only", [True, False])
def test_same_identity_can_be_both_production_and_development_by_location(tmp_path, dev_only):
    # A shared child is production. The nested copies have their own dev scope.
    root = {"dependencies": {"outer": "^1"}, "devDependencies": {"second": "^1"}}
    inv, raw = snapshot(tmp_path, {
        OUTER: leaf("outer", dependencies=DEPS), CHILD: leaf("child", "2.0.0"),
        SHARED: leaf("@team/shared", "3.1.1"),
        "node_modules/second": leaf("second", dev=True, dependencies={"outer": "^1"}),
        SECOND: leaf("outer", dependencies=DEPS, dev=dev_only),
        SECOND + "/" + CHILD: leaf("child", "2.0.0", dev=True),
    }, root=root)
    _, report = _run(inv, raw)
    if dev_only:
        assert report["status"] == "proposed" and report["actions"][0]["locations"] == [OUTER, SECOND]
    else:
        assert report["reason"] == "ambiguous_dependency_scope"


@pytest.mark.parametrize("change", [{"dependencies": {"@team/shared": "~3.1.0"}}, {"engines": {"node": ">=16"}}])
def test_equal_digests_cannot_hide_different_declarations_on_unrelated_copies(tmp_path, change):
    extra = {SECOND + "/" + CHILD: leaf("child", "2.0.0", **change)}
    _, report = _run(*_project(tmp_path, copies=True, extra=extra), node_version="24.22.3")
    assert report["reason"] == "installed_release_mismatch"


@pytest.mark.parametrize("old,new,allowed", [
    ("1.0.0", "1.10.0", True), ("1.0.0", "2.0.0", False), ("0.1.0", "0.1.2", True),
    ("0.1.0", "0.2.0", False), ("0.1.0", "0.10.0", False), ("0.0.1", "0.0.2", True),
    ("1.0.0-rc.1", "1.0.0", False), ("1.0.0", "1.1.0-beta.2", False), ("1.0.0", "1.0.0", False),
])
def test_release_line_is_restricted_even_under_a_wildcard(tmp_path, old, new, allowed):
    selected = build_plan([{"purl": f"pkg:npm/outer@{old}", "cve": "TEST-1", "vdb_fix_versions": [new]}])
    _, report = _run(*_project(tmp_path, current=old), selected)
    assert (report["status"] == "proposed") is allowed


@pytest.mark.parametrize("spec,nested", [("1.0.0", "^1"), ("^1", "~1.0.0")])
def test_one_blocking_incoming_range_cancels_the_batch(tmp_path, spec, nested):
    _, report = _run(*_project(tmp_path, copies=True, spec=spec, nested_spec=nested))
    assert report["reason"] == "dependency_range_mismatch"


@pytest.mark.parametrize("side", [OLD, NEW])
@pytest.mark.parametrize("change", [
    None, {"name": "other"}, {"version": "2.0.0"}, {"withdrawn": True}, {"deprecated": "secret"},
    {"dependencies": {}}, {"dependencies": {"child": "^2"}}, {"dependencies": {**DEPS, "child": "2"}},
    {"dependencies": {**DEPS, "new": "^2"}}, {"optionalDependencies": {"child": "^2"}},
    {"peerDependencies": {"child": "^2"}}, {"peerDependenciesMeta": {"child": {"optional": True}}},
    {"bundleDependencies": ["child"]}, {"hasInstallScript": True}, {"scripts": {"prepare": "secret"}},
    {"scripts": {"postinstall": "secret"}}, {"gypfile": True}, {"link": True}, {"bin": {"bin": "bin.js"}},
    {"peer": True}, {"optional": True}, {"hasShrinkwrap": True}, {"engines": {"node": ">=14"}},
    {"engines": None}, {"os": ["linux"]}, {"dist": None}, {"dist": dist("wrong", OLD)},
])
def test_both_release_records_must_match_the_locked_shape(tmp_path, side, change):
    def lookup(name, version):
        row = _record(name, version)
        if side != version:
            return row
        return None if change is None else {**row, **change}

    _, report = _run(*_project(tmp_path), lookup_release=lookup)
    assert report["status"] == "blocked"


@pytest.mark.parametrize("side", [OLD, NEW])
@pytest.mark.parametrize("field,value", [
    ("integrity", "sha1-secret"), ("integrity", "sha512-" + "A" * 85 + "B=="),
    ("integrity", None), ("tarball", "https://secret.invalid/package.tgz"),
    ("tarball", "https://registry.npmjs.org/outer/-/outer-1.0.0.tgz?secret=1"),
])
def test_both_exact_tarballs_require_canonical_registry_and_sha512(tmp_path, side, field, value):
    def lookup(name, version):
        row = _record(name, version)
        if side == version:
            row["dist"][field] = value
        return row

    _, report = _run(*_project(tmp_path), lookup_release=lookup)
    assert report["reason"] in {"registry_tarball_mismatch", "invalid_sha512_integrity"}


@pytest.mark.parametrize("side", [OLD, NEW])
def test_source_digest_matches_lock_and_target_digest_must_change(tmp_path, side):
    def lookup(name, version):
        row = _record(name, version)
        if side == version:
            row["dist"]["integrity"] = dist(name, NEW if version == OLD else OLD)["integrity"]
        return row

    _, report = _run(*_project(tmp_path), lookup_release=lookup)
    assert report["reason"] == ("installed_release_mismatch" if side == OLD else "unchanged_archive_integrity")


@pytest.mark.parametrize("location", [SECOND, EXISTING])
@pytest.mark.parametrize("change", [
    {"dependencies": {}}, {"dependencies": {"child": "2", "@team/shared": "~3.1.0"}},
    {"license": "stale"}, {"funding": "secret"}, {"directories": {"test": "./test"}},
    {"engines": {"node": ">=14"}}, {"os": ["linux"]}, {"cpu": ["x64"]}, {"libc": ["glibc"]},
    {"integrity": dist("unrelated", OLD)["integrity"]}, {"hasInstallScript": True},
])
def test_stale_copy_of_source_or_existing_target_is_not_overlooked(tmp_path, location, change):
    data = _project(tmp_path, copies=True, extra={location: change}, target_os="linux", target_cpu="x64")
    _, report = _run(*data, node_version="24.22.3", libc="glibc")
    assert report["status"] == "blocked"


def test_removed_dependencies_on_existing_target_produce_fixed_diagnostic(tmp_path):
    _, raw = _project(tmp_path, copies=True)
    data = json.loads(raw)
    del data["packages"][EXISTING]["dependencies"]
    raw = json.dumps(data).encode()
    (tmp_path / "package-lock.json").write_bytes(raw)
    _, report = _run(read_npm_inventory(tmp_path), raw)
    assert report["reason"] == "installed_release_mismatch"


@pytest.mark.parametrize("field,old,new", [
    ("license", "MIT", "ISC"), ("funding", "project-one", "project-two"),
    ("directories", {"test": "tests"}, {"test": "unit"}), ("directories", {"doc": "docs"}, None),
])
def test_never_preserve_stale_metadata_on_a_changed_copy(tmp_path, field, old, new):
    def lookup(name, version):
        record = _record(name, version)
        if version == OLD or new is not None:
            record[field] = old if version == OLD else new
        return record

    _, report = _run(*_project(tmp_path, extra={OUTER: {field: old}}), lookup_release=lookup)
    assert report["reason"] == "lock_metadata_changed"


@pytest.mark.parametrize("case", [
    "missing_edge", "duplicate_edge", "wrong_edge", "wrong_kind", "fake_optional", "unresolved", "hidden_child",
    "fake_version", "fake_purl", "fake_deps", "fake_conditions", "fake_source", "duplicate_copy", "stale_hash",
    "omitted", "selection", "incomplete", "old_lock", "orphan", "unknown_lock",
])
def test_forged_or_incomplete_inventory_stops_before_release_queries(tmp_path, case):
    extra = {"node_modules/spare": leaf("spare")} if case == "orphan" else None
    inv, raw = _project(tmp_path, extra=extra, lock_version=2 if case == "old_lock" else 3)
    child = next(i for i in inv["instances"] if i["location"] == CHILD)
    edge = next(e for e in inv["edges"] if e["to"] == CHILD)
    if case == "missing_edge":
        inv["edges"].remove(edge)
    elif case == "duplicate_edge":
        inv["edges"].append(edge.copy())
    elif case == "hidden_child":
        inv["instances"].remove(child)
    elif case == "duplicate_copy":
        inv["instances"].append(child.copy())
    elif case.startswith("fake_") and case != "fake_optional":
        child.update({"fake_version": {"version": "2.5.0"}, "fake_purl": {"purl": "pkg:npm/other@2.0.0"},
                      "fake_deps": {"declared_dependencies": {}}, "fake_conditions": {"conditions": {"os": []}},
                      "fake_source": {"resolved": "https://secret.invalid"}}[case])
    elif case in {"wrong_edge", "wrong_kind", "fake_optional", "unresolved"}:
        edge.update({"wrong_edge": {"to": SHARED}, "wrong_kind": {"kind": "devDependencies"},
                     "fake_optional": {"optional": True}, "unresolved": {"status": "missing"}}[case])
    elif case == "stale_hash":
        raw += b" "
    elif case == "omitted":
        inv["omitted"] = [{"location": "secret"}]
    elif case == "selection":
        inv["selection"]["node_version"] = "23.1.0"
    elif case == "incomplete":
        inv["tree_complete"] = False
    elif case == "unknown_lock":
        raw = b'{"bad":"secret","bad":2}'
        inv["lock_sha256"] = hashlib.sha256(raw).hexdigest()
    _, report = _run(inv, raw, lookup_release=lambda *_: pytest.fail("unexpected registry query"))
    assert report["status"] == "blocked"


@pytest.mark.parametrize("extra", [
    {OUTER: {"dependencies": {**DEPS, "child": "npm:child@^2"}}},
    {OUTER: {"dependencies": {**DEPS, "child": ""}}}, {OUTER: {"dependencies": {**DEPS, "child": "latest"}}},
    {OUTER: {"dependencies": {**DEPS, "new": "^1"}}}, {OUTER: {"peerDependencies": {"child": "2"}}},
    {OUTER: {"optionalDependencies": {"child": "2"}}}, {OUTER: {"devDependencies": {"other": "1"}}},
    {OUTER: {"dependencies": {**DEPS, "outer": "^1"}}}, {CHILD: {"optional": True}},
    {CHILD: {"hasInstallScript": True}}, {CHILD: {"integrity": "sha1-secret"}},
])
def test_only_ordinary_resolved_dependencies_are_supported(tmp_path, extra):
    _, report = _run(*_project(tmp_path, extra=extra), lookup_release=lambda *_: pytest.fail("unexpected query"))
    assert report["status"] == "blocked"


@pytest.mark.parametrize("case", ["empty", "two", "partial", "duplicate", "hint", "candidate", "conflict"])
def test_bad_plan_cannot_change_a_subset_of_copies(tmp_path, case):
    selected = plan("outer", [OUTER] if case == "partial" else [OUTER, SECOND])
    action, = selected["actions"]
    if case == "empty":
        selected["actions"].clear()
    elif case == "two":
        selected["actions"].append(action.copy())
    elif case == "duplicate":
        action["instances"].append(action["instances"][0])
    elif case == "hint":
        action["advisories"] = []
    elif case == "candidate":
        action["candidate_version"] = "1.1.1"
    elif case == "conflict":
        action["advisories"][0]["osv_fix_versions"].append("1.2.0")
    _, report = _run(*_project(tmp_path, copies=True), selected)
    assert report["status"] == "blocked"


@pytest.mark.parametrize("case,reason", [
    ("release", "lookup_failed"), ("advisory", "lookup_failed"),
    ("missing", "advisory_lookup_unavailable"), ("positive", "candidate_has_findings"),
])
def test_lookup_failures_and_positive_advisories_do_not_leak_details(tmp_path, case, reason):
    def fail(*unused):
        raise RuntimeError("secret")

    _, report = _run(*_project(tmp_path), lookup_release=fail if case == "release" else _record,
                     lookup_findings=fail if case == "advisory" else lambda _: None if case == "missing" else ["secret"])
    assert report["reason"] == reason
