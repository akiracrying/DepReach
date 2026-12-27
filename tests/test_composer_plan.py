"""Packagist hints can guide review but cannot establish a fix or verify a lock."""
from copy import deepcopy
import hashlib
import sys

import pytest

import depreach
from scripts import remediation
from tests.test_ci import read, write
from tests.test_composer_paths import _BRIDGE, _LEAF, _TESTER, _project, _record, _scan
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_PREFIX = "pkg:composer/example/leaf"
_ROOT = "depreach:root"
_FIRST = "depreach:composer:1"
_SECOND = "depreach:composer:2"


def _finding(*versions, purl=_LEAF, **extra):
    return {"purl": purl, "source": "osv", "cve": "TEST-LEAF", "osv_fix_versions": list(versions), **extra}


def _action(*rows):
    action, = remediation.build_plan(list(rows))["actions"]
    return action


def _step(parent, ref, purl):
    return {"from": parent, "to": ref, "purl": purl, "alternate_parents": [], "omitted_parent_count": 0}


def _linked():
    path = {"status": "resolved", "component_ref": _SECOND, "reasons": [],
            "steps": [_step(_ROOT, _FIRST, _BRIDGE), _step(_FIRST, _SECOND, _LEAF)]}
    return _finding("1.2.4", manifest="checkout/composer.lock", component_refs=[_SECOND], dependency_paths=[path])


def test_offline_scan_and_saved_plan_preserve_the_original_graph_and_status(tmp_path, monkeypatch):
    root = tmp_path / "checkout"
    _project(root)
    leaf = _record()
    leaf["affected"][0]["ranges"] = [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.4"}]}]
    out = _scan(root, [leaf, _record("bridge"), _record("tester")], "--fail-on", "any", expected=1)
    original = out / "findings.json"
    before = original.read_bytes()
    target = tmp_path / "plan.json"
    monkeypatch.setattr(sys, "argv", ["depreach", "fix", "--dry-run", "-i", str(original), "-o", str(target)])
    assert depreach.main() == 0
    saved = read(target)
    assert original.read_bytes() == before and saved.pop("report_sha256") == hashlib.sha256(before).hexdigest()
    assert saved == read(out / "project-0001/plan.json")
    assert saved["mode"] == "dry_run" and saved["candidate_source"] == "unverified_osv_fix_version"
    actions = {a["purl"]: a for a in saved["actions"]}
    assert actions.keys() == {_LEAF, _BRIDGE, _TESTER}
    for direct in (_BRIDGE, _TESTER):
        item = actions[direct]
        assert item["status"] == "no_version_evidence" and item["candidate_version"] is None
        context, = item["instances"]
        assert context["relationship"] == "direct" and context["root_dependency"] == direct
        assert context["partial"] and "declaration_group" not in context
    action = actions[_LEAF]
    assert action["status"] == "review_candidate" and action["candidate_version"] == "1.2.4"
    assert action["verification"] == "not_run" and "composer.json" in action["next_action"]
    assert action["instances"] == [{"relationship": "transitive", "root_dependency": _BRIDGE,
                                     "component_ref": _SECOND, "review_other_parents": False, "partial": True}]
    assert not read(out / "summary.json")["applied"]
    assert all(r["status"] == "open" for r in read(out / "project-0001/open-risks.json"))
    assert all(r["reachability"]["is_reachable"] is None for r in read(original))


@pytest.mark.parametrize("version", ["1.2.4", "v1.2.4", "1.2.10", "v1.2.999999999"])
def test_patch_version_hints_are_canonical_and_still_unverified(version):
    plain = version.removeprefix("v")
    assert remediation.version_hint(_LEAF, _PREFIX, version) == plain
    osv = _finding(version, plain)
    vdb = {"purl": _LEAF, "vdb_fix_versions": [plain], "cve": "TEST-ALIAS"}
    action = _action(osv, vdb)
    assert action["candidate_version"] == plain and action["verification"] == "not_run"
    assert action["advisories"] == [{"id": "TEST-LEAF", "osv_fix_versions": [plain]},
                                    {"id": "TEST-ALIAS", "vdb_fix_versions": [plain]}]


@pytest.mark.parametrize("hint", [
    "1.2.3", "v1.2.3", "0.2.4", "1.3.4", "2.2.4", "1.2.4.0", "1.2.04", "V1.2.4", "v1.02.4", "vv1.2.4",
    "1.2.4+local", "1.2.4-stable", "1.2.4-beta", "1.2.x-dev", "1.2.4 as 1.2.3", ">=1.2.4", "^1.2.4", "*",
    "1.2.1000000000", "1.2.4\n", " 1.2.4", "1.2.４", "1.2", None, [], {}, True, 123,
])
def test_unusable_version_is_never_an_update_candidate(hint):
    assert remediation.version_hint(_LEAF, _PREFIX, hint) is None
    item = _action(_finding(hint))
    assert item["status"] == "no_version_evidence" and item["candidate_version"] is None
    assert item["advisories"] == [{"id": "TEST-LEAF", "osv_fix_versions": []}]


@pytest.mark.parametrize("hint", ["v99.99.9", "88.88.8"])
def test_no_fix_sentinels_are_rejected_even_inside_the_installed_patch_line(hint):
    version = hint.removeprefix("v").rsplit(".", 1)[0] + ".0"
    assert remediation.version_hint(_PREFIX + "@" + version, _PREFIX, hint) is None


@pytest.mark.parametrize("prefix", [
    _LEAF, _PREFIX + "#src", _PREFIX + "?source=local", _PREFIX + "/", "pkg:composer/example/LEAF",
    "pkg:composer/Example/leaf", "pkg:composer/other/leaf", "pkg:composer/example/example/leaf",
    "pkg:composer/example/l%65af", "pkg:composer/leaf", "pkg:npm/example/leaf", None, [], {},
])
def test_identity_must_match_the_exact_queried_vendor_name_and_prefix(prefix):
    assert remediation.version_hint(_LEAF, prefix, "1.2.4") is None


@pytest.mark.parametrize("purl", [
    _LEAF + "?source=local", _LEAF + "#src", "pkg:composer/leaf@1.2.3", "pkg:composer/example/LEAF@1.2.3",
    "pkg:composer/Example/leaf@1.2.3", "pkg:composer/example/sub/leaf@1.2.3",
    "pkg:composer/example/l%65af@1.2.3", "pkg:composer/example/leaf--@1.2.3", _PREFIX + "@v1.2.3",
    _PREFIX + "@1.2.3.0", _PREFIX + "@1.2.03", _PREFIX + "@1.2.3-stable", _PREFIX + "@dev-main",
])
def test_noncanonical_installed_identity_cannot_supply_a_version_hint(purl):
    action = _action(_finding("1.2.4", purl=purl))
    assert action["status"] == "no_version_evidence" and action["candidate_version"] is None


@pytest.mark.parametrize("alias", [
    "1.2.4", "v1.2.4", "V1.2.4.0", "1.2.4.0", "1.2.4-stable", "1.2.4+other", "1.2.04", "1.2.4#src",
    "1.2.4?source=other", "1.2.4%40stable", "1.2.4.0%40dev", "1.2.4%20as%201.2.3",
])
def test_affected_native_alias_blocks_the_target_without_merging_findings(alias):
    rows = [_finding("1.2.4"), _finding(purl=_PREFIX + "@" + alias)]
    actions = {a["purl"]: a for a in remediation.build_plan(rows)["actions"]}
    source, target = actions[_LEAF], actions[rows[1]["purl"]]
    assert source["purl"] == _LEAF and source["status"] == "candidate_has_findings"
    assert source["candidate_version"] is None and target["purl"] == rows[1]["purl"]


def test_vendor_and_package_are_both_part_of_the_affected_identity():
    rows = [_finding("v1.2.4"), _finding(purl="pkg:composer/other/leaf@1.2.4")]
    source, _ = remediation.build_plan(rows)["actions"]
    assert source["candidate_version"] == "1.2.4"


@pytest.mark.parametrize("source", ["osv", "vdb", "other", None, []])
def test_mixed_provider_fields_cannot_supply_a_version_hint(source):
    row = _finding("1.2.4", source=source, vdb_fix_versions=["1.2.5"])
    assert _action(row)["status"] == "no_version_evidence"
    if source not in ("osv", "vdb"):
        del row["osv_fix_versions"]
        assert _action(row)["status"] == "no_version_evidence"


@pytest.mark.parametrize("other", ["1.2.5", "1.3.0", "1.2.3", "*", "v1.2.5", None])
def test_conflicting_or_incomplete_advice_cannot_select_an_update(other):
    first = _finding("1.2.4")
    assert _action(first, _finding(other))["candidate_version"] is None
    both = _action(_finding("1.2.4", other))
    assert both["status"] == "conflicting_versions" and both["candidate_version"] is None


def test_alias_cannot_lend_support_to_a_conflicting_canonical_finding():
    rows = [_finding("1.2.4"), _finding("1.2.5", purl="pkg:composer/example/LEAF@1.2.3")]
    actions = remediation.build_plan(rows)["actions"]
    assert {a["purl"] for a in actions} == {r["purl"] for r in rows}
    assert all(a["candidate_version"] is None for a in actions)


def test_other_parents_are_explicit_and_untrusted_inputs_remain_unchanged():
    row = _linked()
    row["dependency_paths"][0]["steps"][1]["alternate_parents"] = ["depreach:composer:3"]
    old = deepcopy(row)
    instance, = _action(row, deepcopy(row))["instances"]
    assert instance["relationship"] == "transitive" and instance["review_other_parents"]
    assert row == old


@pytest.mark.parametrize("damage", [
    "root", "manifest", "manifest_alias", "provider", "cycle", "self", "case", "owner", "version", "ordinal",
    "false_ordinal", "name_repeat", "alias", "duplicate_parent", "foreign_parent", "self_parent", "shorter",
    "too_many", "count", "negative", "flag", "inconsistent", "short", "missing", "ambiguous", "untrusted",
    "duplicate_ref", "wrong_manifest", "project_conflict", "path_conflict", "ref_conflict", "truncated",
])
def test_bad_path_never_borrows_a_sibling_route(damage):
    row = _linked()
    second = deepcopy(row)
    path, = second["dependency_paths"]
    first, last = path["steps"]
    if damage == "root":
        first["from"] = "unknown"
    elif damage == "manifest":
        second["manifest"] = "../composer.lock"
    elif damage == "manifest_alias":
        second["manifest"] = "checkout//composer.lock"
    elif damage == "provider":
        first["purl"] = "pkg:npm/bridge@1.0.0"
    elif damage == "cycle":
        first["to"] = last["from"] = _SECOND
    elif damage == "self":
        last["to"] = _FIRST
    elif damage == "case":
        first["purl"] = _BRIDGE.upper()
    elif damage == "owner":
        last["purl"] = "pkg:composer/other/leaf@1.2.3"
    elif damage == "version":
        last["purl"] = _PREFIX + "@1.2.4"
    elif damage == "ordinal":
        first["to"] = last["from"] = "depreach:composer:4097"
    elif damage == "false_ordinal":
        first["to"] = last["from"] = "depreach:composer:01"
    elif damage == "name_repeat":
        first["purl"] = _PREFIX + "@1.2.1"
    elif damage == "alias":
        first["purl"] += "#other"
    elif damage == "duplicate_parent":
        last["alternate_parents"] = ["depreach:composer:3"] * 2
    elif damage == "foreign_parent":
        last["alternate_parents"] = ["other"]
    elif damage == "self_parent":
        last["alternate_parents"] = [_SECOND]
    elif damage == "shorter":
        last["alternate_parents"] = [_ROOT]
    elif damage == "too_many":
        last["alternate_parents"] = ["depreach:composer:" + str(n) for n in range(10, 27)]
    elif damage == "count":
        last["omitted_parent_count"] = 1
    elif damage == "negative":
        last["omitted_parent_count"] = -1
    elif damage == "flag":
        last["omitted_parent_count"] = False
    elif damage == "inconsistent":
        path["reasons"] = ["no_dependency_path_from_root"]
    elif damage == "short":
        path["steps"].pop()
    elif damage == "missing":
        del second["dependency_paths"]
    elif damage == "ambiguous":
        second["dependency_paths"].append(path)
    elif damage == "untrusted":
        second["installation_paths"] = [path]
    elif damage == "duplicate_ref":
        second["component_refs"].append(_SECOND)
    elif damage == "wrong_manifest":
        second["manifest"] = "sbom.json"
    elif damage == "project_conflict":
        second["manifest"] = "other/composer.lock"
    elif damage == "path_conflict":
        first["purl"] = _TESTER
    elif damage == "ref_conflict":
        path["component_ref"] = last["to"] = "depreach:composer:3"
        second["component_refs"] = [last["to"]]
    else:
        path["truncated"] = True
    assert all(i["relationship"] == "unknown" for i in _action(row, second)["instances"])
