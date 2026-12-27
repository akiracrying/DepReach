"""Bind RubyGems review candidates to one recorded Bundler installation and its OSV evidence."""
from copy import deepcopy
import hashlib

import pytest

from scripts import remediation
from scripts.osv import OsvIndex
from tests.test_ci import advisory, read, run, write
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_watch import recheck


pytestmark = pytest.mark.usefixtures("offline")
_BASE = "pkg:gem/Test_Codec"
_INSTALLED = _BASE + "@1.2.3"
_BRIDGE = "pkg:gem/bridge@1.0.0"
_FIRST = "depreach:bundler:1"
_SECOND = "depreach:bundler:2"
_THIRD = "depreach:bundler:3"
_LOCK = """GEM
  remote: https://rubygems.org/
  specs:
    bridge (1.0.0)
      Test_Codec (~> 1.2)
    Test_Codec (1.2.3)
    second (1.0.0)
      Test_Codec (~> 1.2)

PLATFORMS
  ruby

DEPENDENCIES
  bridge
  second
"""


def _record(version="1.2.4", name="Test_Codec", identity="TEST-1"):
    return {**advisory("RubyGems", name, version), "id": identity, "aliases": []}


def _step(parent, ref, purl):
    return {"from": parent, "to": ref, "purl": purl, "alternate_parents": [], "omitted_parent_count": 0}


def _linked(version="1.2.4", *, identity="TEST-1"):
    findings, _ = OsvIndex([_record(version, identity=identity)]).lookup(_INSTALLED)
    row, = findings
    path = {"status": "resolved", "component_ref": _SECOND, "reasons": [],
            "steps": [_step("depreach:root", _FIRST, _BRIDGE), _step(_FIRST, _SECOND, _INSTALLED)]}
    return dict(row, manifest="checkout/Gemfile.lock", component_refs=[_SECOND], dependency_paths=[path])


def _action(*rows):
    action, = remediation.build_plan(list(rows))["actions"]
    return action


def test_offline_scan_recheck_and_saved_fix_plan_keep_the_same_paths(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "Gemfile.lock").write_bytes(_LOCK.encode())
    records = [_record(), _record("1.0.1", "bridge", "TEST-2")]
    write(tmp_path / "db.json", records)
    before = snapshot(root)
    code, out, summary = run(root, "--fail-on", "any")
    assert code == 1 and summary["coverage"] == "partial" and not summary["applied"]
    assert summary["projects"][0]["inventory_reasons"] == [
        "bundler_platform_selection_unknown", "version_ranges_not_validated"]
    assert snapshot(root) == before
    original = out / "findings.json"
    assert all(r["reachability"]["is_reachable"] is None for r in read(original))
    assert all(r["status"] == "open" for r in read(out / "project-0001/open-risks.json"))
    target = tmp_path / "plan.json"
    assert remediation.main(["--dry-run", "-i", str(original), "-o", str(target)]) == 0
    plan = read(target)
    assert plan.pop("report_sha256") == hashlib.sha256(original.read_bytes()).hexdigest()
    assert plan == read(out / "project-0001/plan.json") and plan["mode"] == "dry_run"
    actions = {a["purl"]: a for a in plan["actions"]}
    direct, nested = actions[_BRIDGE], actions[_INSTALLED]
    for action, expected in ((direct, "1.0.1"), (nested, "1.2.4")):
        assert action["status"] == "review_candidate" and action["candidate_version"] == expected
        assert action["verification"] == "not_run" and "Gemfile" in action["next_action"]
    assert direct["instances"] == [{"relationship": "direct", "root_dependency": _BRIDGE, "component_ref": _FIRST,
                                    "review_other_parents": False, "partial": True}]
    assert nested["instances"] == [{"relationship": "transitive", "root_dependency": _BRIDGE,
                                     "component_ref": _SECOND, "review_other_parents": True, "partial": True}]
    root.rename(tmp_path / "retired")
    refreshed, _ = recheck(out, records)
    assert read(refreshed / "project-0001/plan.json") == plan


@pytest.mark.parametrize("kind", ["missing", "ambiguous", "duplicate"])
def test_inventory_ambiguity_preserves_each_finding_without_granting_a_candidate(tmp_path, kind):
    root = tmp_path / "source"
    root.mkdir()
    locked = _LOCK
    if kind == "missing":
        locked = locked.replace("      Test_Codec (~> 1.2)\n", "")
    else:
        version = "1.2.3-x86_64-linux" if kind == "ambiguous" else "1.2.3"
        locked = locked.replace("    second (", f"    Test_Codec ({version})\n    second (")
    (root / "Gemfile.lock").write_bytes(locked.encode())
    write(tmp_path / "db.json", [_record()])
    code, out, summary = run(root)
    assert code == 0 and summary["coverage"] == "partial" and summary["findings"] == 1
    row, = read(out / "findings.json")
    action, = read(out / "project-0001/plan.json")["actions"]
    assert action["candidate_version"] is None and action["status"] == "no_version_evidence"
    assert len(action["instances"]) == len(row["component_refs"]) == (2 if kind == "duplicate" else 1)
    assert all(i["relationship"] == "unknown" for i in action["instances"])


@pytest.mark.parametrize("version", ["1.2.4", "1.2.10", "1.2.999999999"])
def test_same_line_patch_requires_explicit_fixed_evidence(version):
    assert remediation.version_hint(_INSTALLED, _BASE, version) == version
    row = _linked(version)
    old = deepcopy(row)
    action = _action(row, _linked(version, identity="TEST-2"))
    assert action["candidate_version"] == version and action["status"] == "review_candidate"
    assert len(action["advisories"]) == 2 and row == old


@pytest.mark.parametrize("hint", [
    "1.2.3", "1.2.3.0", "1.3.0", "1.2.04", "1.02.4", "1.2.4.0", "1.2.4.beta", "1.2.4-rc1",
    "v1.2.4", "V1.2.4", "1.2.4+local", "1.2.４", "1.2.4\n", " 1.2.4", "1.2.1000000000", "1.2",
    ">=1.2.4", "*", None, [], {}, True, 123,
])
def test_unusable_version_is_never_an_update_candidate(hint):
    assert remediation.version_hint(_INSTALLED, _BASE, hint) is None
    row = _linked()
    row["osv_fix_versions"] = [hint]
    row["source_records"][0]["ranges"][0]["events"][1]["fixed"] = hint
    assert _action(row)["candidate_version"] is None


@pytest.mark.parametrize("hint", ["99.99.9", "88.88.8"])
def test_unfixed_sentinels_are_rejected_even_inside_the_installed_patch_line(hint):
    version = hint.rsplit(".", 1)[0] + ".0"
    assert remediation.version_hint(_BASE + "@" + version, _BASE, hint) is None


@pytest.mark.parametrize("prefix", [
    _INSTALLED, _BASE + "#src", _BASE + "?source=local", _BASE + "/", "pkg:gem/test_codec",
    "pkg:gem/T%65st_Codec", "pkg:gem/owner/Test_Codec", "pkg:npm/Test_Codec", None, [], {},
])
def test_hint_requires_exact_name_and_unqualified_identity(prefix):
    assert remediation.version_hint(_INSTALLED, prefix, "1.2.4") is None


@pytest.mark.parametrize("installed", [
    _INSTALLED + "?source=local", _INSTALLED + "#lib", _INSTALLED + ".0", _BASE + "@1.2.03",
    _BASE + "@1.2.3.rc1", "pkg:gem/T%65st_Codec@1.2.3", "pkg:gem/owner/Test_Codec@1.2.3",
])
def test_noncanonical_installed_version_cannot_support_a_patch(installed):
    assert remediation.version_hint(installed, _BASE, "1.2.4") is None


@pytest.mark.parametrize("alias", ["1.2.4", "1.2.04", "1.2.4.0", "1.2.4#src", "1.2.4?platform=ruby"])
def test_known_affected_numeric_alias_blocks_candidate_without_merging_installed_identities(alias):
    rows = [_linked(), {"purl": _BASE + "@" + alias, "cve": "TEST-2"}]
    actions = {a["purl"]: a for a in remediation.build_plan(rows)["actions"]}
    assert actions[_INSTALLED]["status"] == "candidate_has_findings"
    assert actions[_INSTALLED]["candidate_version"] is None and rows[1]["purl"] in actions


def test_different_name_and_case_do_not_veto_the_target():
    actions = remediation.build_plan([_linked(), {"purl": "pkg:gem/test_codec@1.2.4", "cve": "TEST-2"}])["actions"]
    assert next(a for a in actions if a["purl"] == _INSTALLED)["candidate_version"] == "1.2.4"


def test_conflicting_patch_advisories_and_partial_rows_never_select_a_version():
    row = _linked()
    assert _action(row, _linked("1.2.5", identity="TEST-2"))["status"] == "conflicting_versions"
    assert _action(row, _linked("1.3.0", identity="TEST-2"))["candidate_version"] is None
    assert _action(row, deepcopy(row))["candidate_version"] is None
    alias = _linked(identity="TEST-2")
    alias["aliases"] = [row["cve"]]
    assert _action(row, alias)["candidate_version"] is None


@pytest.mark.parametrize("purl,ref", [(_BASE + "@1.2.2", _THIRD), ("pkg:gem/conflict@1.2.3", _SECOND)])
def test_sibling_finding_cannot_claim_a_conflicting_lock_slot(purl, ref):
    row = _linked()
    other = {"purl": purl, "cve": "TEST-2", "manifest": row["manifest"], "component_refs": [ref]}

    def candidate():
        actions = remediation.build_plan([row, other])["actions"]
        return next(a for a in actions if a["purl"] == _INSTALLED)["candidate_version"]

    assert candidate() is None
    other["manifest"] = "independent/Gemfile.lock"
    assert candidate() == "1.2.4"


@pytest.mark.parametrize("damage", [
    "root", "manifest", "provider", "cycle", "self", "case", "version", "ordinal", "name_repeat", "alias",
    "duplicate_parent", "foreign_parent", "shorter", "parent_count", "inconsistent", "short", "missing",
    "ambiguous", "untrusted", "duplicate_ref", "wrong_manifest", "project_conflict", "path_conflict", "truncated",
])
def test_bad_path_never_borrows_a_sibling_route(damage):
    row = _linked()
    second = _linked(identity="TEST-2")
    path, = second["dependency_paths"]
    first, last = path["steps"]
    if damage == "root":
        first["from"] = "unknown"
    elif damage == "manifest":
        second["manifest"] = "../Gemfile.lock"
    elif damage == "provider":
        first["purl"] = "pkg:npm/bridge@1.0.0"
    elif damage == "cycle":
        first["to"] = last["from"] = _SECOND
    elif damage == "self":
        last["to"] = _FIRST
    elif damage == "case":
        last["purl"] = _INSTALLED.lower()
    elif damage == "version":
        last["purl"] = _BASE + "@1.2.4"
    elif damage == "ordinal":
        first["to"] = last["from"] = "depreach:bundler:4097"
    elif damage == "name_repeat":
        first["purl"] = _BASE + "@1.2.1"
    elif damage == "alias":
        first["purl"] += "#other"
    elif damage == "duplicate_parent":
        last["alternate_parents"] = [_THIRD] * 2
    elif damage == "foreign_parent":
        last["alternate_parents"] = ["depreach:composer:3"]
    elif damage == "shorter":
        last["alternate_parents"] = ["depreach:root"]
    elif damage == "parent_count":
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
        second["manifest"] = "other/Gemfile.lock"
    elif damage == "path_conflict":
        first["purl"] = "pkg:gem/second@1.0.0"
    else:
        path["truncated"] = True
    action = _action(row, second)
    assert action["candidate_version"] is None and action["instances"][0]["relationship"] == "unknown"


@pytest.mark.parametrize("damage", [
    "source", "mixed", "name", "records", "duplicate_record", "wrong_id", "matched", "hint", "duplicate_hint",
    "mixed_hints", "unsupported_range", "inclusive", "limit", "missing_fix", "record_state", "versions", "modified",
])
def test_missing_or_contradictory_evidence_withholds_the_candidate(damage):
    row = _linked()
    source = row["source_records"][0]
    endpoint = source["ranges"][0]["events"]
    if damage == "source":
        row["source"] = "vdb"
    elif damage == "mixed":
        row["vdb_fix_versions"] = ["1.2.4"]
    elif damage == "name":
        row["package"] = "test_codec"
    elif damage == "records":
        del row["source_records"]
    elif damage == "duplicate_record":
        row["source_records"].append(source)
    elif damage == "wrong_id":
        source["id"] = "TEST-2"
    elif damage == "matched":
        source["matched"] = 1
    elif damage == "hint":
        row["osv_fix_versions"] = ["1.2.5"]
    elif damage == "duplicate_hint":
        row["osv_fix_versions"].append("1.2.4")
    elif damage == "mixed_hints":
        row["osv_fix_versions"].append("1.2.5")
    elif damage == "unsupported_range":
        source["ranges"].append({"type": "GIT", "events": []})
    elif damage == "inclusive":
        endpoint[1] = {"last_affected": "1.2.4"}
    elif damage == "limit":
        endpoint[1] = {"limit": "1.2.4"}
    elif damage == "missing_fix":
        endpoint.pop()
    elif damage == "versions":
        del source["versions"]
    elif damage == "modified":
        source["modified"] = []
    else:
        row["source_records"] = [None]
    assert _action(row)["candidate_version"] is None
