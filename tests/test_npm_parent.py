"""Offline tests of the immediate-parent fallback across a complete npm v3 graph."""
import copy
import hashlib
import json

import pytest

from scripts.npm_constraints import validate_lock
from scripts.npm_inventory import read_npm_inventory
from scripts.npm_parent import propose_parent_update
from scripts.remediation import build_plan
from tests.test_npm_fix import leaf, plan, release, snapshot


OLD = "~1.0.0"
NEW = "^1.1.0"
PARENT = "node_modules/parent"
LEAF = "node_modules/leaf"


def parent(version="2.0.0", spec=OLD, name="parent", **extra):
    return {**release(name, version), "dependencies": {"leaf": spec, "unchanged": "4"}, **extra}


def project(tmp_path, *, root_range="^2", leaf_range=OLD, more=None, entries=None, **options):
    root = {"name": "app", "dependencies": {"parent": root_range, **(more or {})}}
    data = {PARENT: {**leaf("parent", "2.0.0"), "dependencies": parent(spec=leaf_range)["dependencies"]},
            LEAF: leaf(), "node_modules/unchanged": leaf("unchanged", "4.0.0"), **(entries or {})}
    return snapshot(tmp_path, data, root=root, **options)


def propose(tmp_path, inv, raw, candidates=(), *, records=None, selected=None, lookup=lambda _: [], **options):
    manifest = tmp_path / "package.json"
    original = manifest.read_bytes()
    before = (tmp_path / "package-lock.json").read_bytes()
    if records is None:
        records = [parent(), release("leaf", "1.1.0"), *candidates]
    original_inputs = copy.deepcopy((inv, records))
    after, evidence = propose_parent_update(inv, raw, plan() if selected is None else selected,
                                            release_records=records, lookup_findings=lookup, **options)
    assert (inv, records) == original_inputs
    assert manifest.read_bytes() == original and (tmp_path / "package-lock.json").read_bytes() == before
    assert evidence["strategy"] == "parent_upgrade" and evidence["archive_verified"] is False
    assert evidence["before_sha256"] == hashlib.sha256(raw).hexdigest()
    assert evidence["after_sha256"] == hashlib.sha256(after).hexdigest()
    assert "secret" not in json.dumps(evidence) and "https://" not in json.dumps(evidence)
    if evidence["status"] == "proposed":
        assert after != raw and evidence["reason"] is None
        assert all(a["status"] == "proposed" and a["target_purl"] for a in evidence["actions"])
        assert json.loads(after)["packages"][""] == json.loads(raw)["packages"][""]
    else:
        assert after == raw and evidence["status"] == "blocked" and evidence["reason"]
        assert all(a["status"] == "blocked" for a in evidence["actions"])
    return after, evidence


def test_smallest_stable_release_preserves_graph_and_other_ranges(tmp_path):
    inv, raw = project(tmp_path)
    checked = []
    after, report = propose(tmp_path, inv, raw, [
        parent("2.10.0", NEW), parent("2.1.0", OLD), parent("2.0.1-rc.1", NEW), parent("2.2.0", NEW)],
        lookup=lambda key: checked.append(key) or [])
    assert checked == ["pkg:npm/leaf@1.1.0", "pkg:npm/parent@2.2.0"]
    assert report["attempts"] == 2 and report["rejected"] == {"parent_leaf_range_mismatch": 1}
    assert {row["purl"]: row["target_purl"] for row in report["actions"]} == {
        "pkg:npm/leaf@1.0.0": "pkg:npm/leaf@1.1.0", "pkg:npm/parent@2.0.0": "pkg:npm/parent@2.2.0"}
    expected = json.loads(raw)
    expected["packages"][PARENT].update(leaf("parent", "2.2.0"))
    expected["packages"][PARENT]["dependencies"]["leaf"] = NEW
    expected["packages"][LEAF] = leaf(version="1.1.0")
    assert json.loads(after) == expected
    (tmp_path / "package-lock.json").write_bytes(after)
    updated = read_npm_inventory(tmp_path)
    assert updated["tree_complete"] and not validate_lock(updated)
    assert {(e["from"], e["to"]) for e in inv["edges"]} == {(e["from"], e["to"]) for e in updated["edges"]}


def test_parent_and_leaf_all_matching_copies_preserved_foreign_version(tmp_path):
    branch = "node_modules/branch"
    second_parent = branch + "/" + PARENT
    second_leaf = second_parent + "/" + LEAF
    inv, raw = project(tmp_path, more={"branch": "1"}, entries={
        branch: {**leaf("branch"), "dependencies": {"parent": "^2"}},
        second_parent: {**leaf("parent", "2.0.0"), "dependencies": parent()["dependencies"]},
        second_leaf: leaf(), branch + "/" + LEAF: leaf(version="1.0.5"),
    })
    after, report = propose(tmp_path, inv, raw, [parent("2.1.0", NEW)])
    assert report["status"] == "proposed"
    assert set(report["actions"][0]["locations"]) == {LEAF, second_leaf}
    assert set(report["actions"][1]["locations"]) == {PARENT, second_parent}
    packages = json.loads(after)["packages"]
    assert packages[branch + "/" + LEAF] == json.loads(raw)["packages"][branch + "/" + LEAF]
    for location in (PARENT, second_parent):
        assert packages[location]["version"] == "2.1.0"
        assert packages[location]["dependencies"]["leaf"] == NEW
    assert packages[LEAF] == packages[second_leaf] == leaf(version="1.1.0")


def test_parent_copy_with_distinct_leaf_version_must_still_satisfy_new_range(tmp_path):
    branch = "node_modules/branch"
    second_parent = branch + "/" + PARENT
    inv, raw = project(tmp_path, more={"branch": "1"}, entries={
        branch: {**leaf("branch"), "dependencies": {"parent": "^2"}},
        second_parent: {**leaf("parent", "2.0.0"), "dependencies": parent()["dependencies"]},
        branch + "/" + LEAF: leaf(version="1.0.5")})
    after, report = propose(tmp_path, inv, raw, [parent("2.1.0", NEW), parent("2.1.1", "^1")])
    assert report["rejected"] == {"parent_range_conflict": 1}
    assert report["actions"][1]["candidate_version"] == "2.1.1"
    assert json.loads(after)["packages"][branch + "/" + LEAF] == leaf(version="1.0.5")


@pytest.mark.parametrize("installed,allowed,outside", [
    ("2.0.0", "2.9.0", "3.0.0"),
    ("2.0.0", "2.9.0", "20.1.0"),
    ("0.1.0", "0.1.2", "0.2.0"),
    ("0.1.0", "0.1.2", "0.10.0"),
    ("0.0.1", "0.0.2", "1.0.0"),
])
def test_wildcard_root_cannot_expand_parent_release_line(tmp_path, installed, allowed, outside):
    inv, raw = project(tmp_path, root_range="*", entries={
        PARENT: {**leaf("parent", installed), "dependencies": parent()["dependencies"]},
    })
    records = [parent(installed), release("leaf", "1.1.0"), parent(outside, NEW)]
    checked = []
    _, blocked = propose(tmp_path, inv, raw, records=records, lookup=lambda key: checked.append(key) or [])
    assert checked == ["pkg:npm/leaf@1.1.0"]
    assert blocked["attempts"] == 0 and blocked["reason"] == "no_compatible_parent_release"
    after, report = propose(tmp_path, inv, raw, records=[*records, parent(allowed, NEW)])
    assert report["attempts"] == 1 and json.loads(after)["packages"][PARENT]["version"] == allowed


def test_two_parents_move_together_or_not_at_all(tmp_path):
    inv, raw = project(tmp_path, more={"right": "2", "accepts": "1"}, entries={
        "node_modules/right": {**leaf("right", "2.0.0"), "dependencies": parent()["dependencies"]},
        "node_modules/accepts": {**leaf("accepts"), "dependencies": {"leaf": "1.x"}}})
    first = [parent("2.1.0", NEW), parent(name="right")]
    _, blocked = propose(tmp_path, inv, raw, first)
    assert blocked["reason"] == "no_compatible_parent_release"
    after, report = propose(tmp_path, inv, raw, [*first, parent("2.3.0", NEW, name="right")])
    assert report["status"] == "proposed" and len(report["actions"]) == 3
    assert json.loads(after)["packages"]["node_modules/accepts"] == json.loads(raw)["packages"]["node_modules/accepts"]


@pytest.mark.parametrize("kind", ["dependencies", "peerDependencies", "optionalDependencies"])
def test_another_parent_forbids_the_candidate_parent_upgrade(tmp_path, kind):
    inv, raw = project(tmp_path, more={"other": "1"}, entries={
        "node_modules/other": {**leaf("other"), kind: {"parent": "~2.0.0"}}})
    _, report = propose(tmp_path, inv, raw, [parent("2.1.0", NEW)])
    assert report["reason"] == "no_compatible_parent_release"
    assert report["rejected"] == {"parent_range_conflict": 1}


def test_root_and_peer_leaf_blockers_remain_read_only(tmp_path):
    inv, raw = project(tmp_path, more={"leaf": OLD})
    assert propose(tmp_path, inv, raw, [parent("2.1.0", NEW)])[1]["reason"] == "root_range_blocks_update"
    inv, raw = project(tmp_path, more={"other": "1"}, entries={
        "node_modules/other": {**leaf("other"), "peerDependencies": {"leaf": OLD}}})
    assert propose(tmp_path, inv, raw, [parent("2.1.0", NEW)])[1]["reason"] == "unsupported_parent_edge"


@pytest.mark.parametrize("change", [
    {"dependencies": {"leaf": NEW, "unchanged": "4", "extra": "^1"}},
    {"dependencies": {"leaf": NEW}},
    {"dependencies": {"leaf": NEW, "unchanged": "^4"}},
    {"dependencies": {"leaf": "latest", "unchanged": "4"}},
    {"scripts": {"postinstall": "never-run-this"}},
    {"bin": {"tool": "tool.js"}}, {"hasInstallScript": True}, {"gypfile": True},
    {"peerDependencies": {"host": "^1"}}, {"optionalDependencies": {"other": "1"}},
    {"engines": {"node": ">=25"}}, {"deprecated": "avoid"},
    {"dist": {"tarball": "https://secret.invalid/package.tgz", "integrity": "sha512-test"}},
    {"dist": {**release("parent", "2.1.0")["dist"], "integrity": "sha512-unknown"}},
    {"dist": {**release("parent", "2.1.0")["dist"], "integrity": parent()["dist"]["integrity"]}},
])
def test_candidate_release_must_preserve_shape_and_provenance(tmp_path, change):
    inv, raw = project(tmp_path)
    _, report = propose(tmp_path, inv, raw, [{**parent("2.1.0", NEW), **change}])
    assert report["reason"] == "no_compatible_parent_release" and report["rejected"]


@pytest.mark.parametrize("source", [
    None, parent(spec="^1"), parent(scripts={"install": "never-execute"}),
    parent(dist={**parent()["dist"], "integrity": leaf("alien")["integrity"]}),
    parent(dist={**parent()["dist"], "tarball": "https://secret.invalid/src"}),
])
def test_source_parent_release_must_match_lock(tmp_path, source):
    inv, raw = project(tmp_path)
    records = [release("leaf", "1.1.0"), parent("2.1.0", NEW)] + ([source] if source else [])
    _, report = propose(tmp_path, inv, raw, records=records)
    assert report["status"] == "blocked" and report["attempts"] == 0


def test_skip_affected_parent_but_stop_on_provider_failure(tmp_path):
    inv, raw = project(tmp_path)
    choices = [parent("2.1.0", NEW), parent("2.2.0", NEW)]
    _, report = propose(tmp_path, inv, raw, choices, lookup=lambda p: ["TEST"] if p.endswith("2.1.0") else [])
    assert report["rejected"] == {"parent_has_findings": 1}
    assert report["actions"][1]["candidate_version"] == "2.2.0"

    def failing(purl):
        if "parent@" in purl:
            raise RuntimeError("secret")
        return []

    _, blocked = propose(tmp_path, inv, raw, choices, lookup=failing)
    assert blocked["reason"] == "lookup_failed" and blocked["attempts"] == 1
    assert propose(tmp_path, inv, raw, choices, lookup=lambda _: [{}])[1]["reason"] == "candidate_has_findings"


def test_fallback_requires_real_range_conflict_and_complete_evidence(tmp_path):
    inv, raw = project(tmp_path, leaf_range="^1")
    assert propose(tmp_path, inv, raw)[1]["reason"] == "direct_leaf_update_available"
    inv, raw = project(tmp_path, lock_version=2)
    assert propose(tmp_path, inv, raw)[1]["reason"] == "unsupported_lockfile_version"
    inv, raw = project(tmp_path)
    assert propose(tmp_path, inv, raw + b"\n")[1]["reason"] == "lock_changed"
    assert propose(tmp_path, inv, raw, records=[parent(), parent()])[1]["reason"] == "duplicate_release"
    assert propose(tmp_path, inv, raw, records=[parent()])[1]["reason"] == "missing_release_metadata"
    assert propose(tmp_path, inv, raw, selected={"actions": []})[1]["reason"] == "single_leaf_plan_required"
    inv["edges"].pop()
    assert propose(tmp_path, inv, raw)[1]["reason"] == "inventory_edges_changed"


def test_attempt_limit_is_not_a_compatibility_verdict(tmp_path):
    inv, raw = project(tmp_path)
    _, report = propose(tmp_path, inv, raw, [parent("2.0.1", OLD), parent("2.0.2", NEW)], max_attempts=1)
    assert report["reason"] == "parent_attempt_limit" and report["attempts"] == 1


def test_scoped_updates_match_independent_ci_rescan(tmp_path):
    from scripts.ci_proposals import _rescan
    from scripts.discovery import load_inventory

    parent_name, child = "@app/parent", "@app/child"
    inv, raw = snapshot(tmp_path, {
        "node_modules/@app/parent": {**leaf(parent_name), "dependencies": {child: OLD}},
        "node_modules/@app/child": leaf(child),
    }, root={"dependencies": {parent_name: "1"}})
    findings = [{"purl": "pkg:npm/%40app/child@1.0.0", "source": "osv",
                 "cve": "TEST-1", "osv_fix_versions": ["1.1.0"]}]
    records = [release(child, "1.1.0"),
               {**release(parent_name, "1.0.0"), "dependencies": {child: OLD}},
               {**release(parent_name, "1.0.1"), "dependencies": {child: NEW}}]
    after, evidence = propose(tmp_path, inv, raw, records=records, selected=build_plan(findings))
    assert evidence["status"] == "proposed"

    class EmptySnapshot:
        @staticmethod
        def checked(purl):
            assert purl in {"pkg:npm/%40app/parent@1.0.1", "pkg:npm/%40app/child@1.1.0"}
            return []

    lock = tmp_path / "package-lock.json"
    options = dict(include_dev=True, python_version="3.11.0")
    bom, _, _, _ = load_inventory(lock, **options)
    check = _rescan(lock, after, bom, evidence, options, EmptySnapshot(), tmp_path / "out", findings)
    assert check["status"] == "passed" and not check["remaining"] and check["instances"] == 2
    assert check["removed"] == [{"purl": findings[0]["purl"], "advisory": "TEST-1"}]
    assert lock.read_bytes() == raw
