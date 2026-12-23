import copy
import json
from pathlib import Path

import pytest

from scripts.ci_diff import compare_runs, fingerprint


MANIFEST = "apps/payment/requirements.txt"
OLD, NEW = "pkg:pypi/demo@1.0", "pkg:pypi/demo@1.1"
OSV = {"source": "osv", "mode": "snapshot", "sha256": "a" * 64}
VDB = {"source": "vdb", "mode": "local", "snapshot_time": "2026-03-19T15:22:30+00:00"}


def _finding(purl=OLD, **fields):
    return {"manifest": MANIFEST, "purl": purl, "cve": "CVE-2026-1234", "aliases": ["GHSA-AAAA"],
            "component_refs": ["one", "two"], "severity": "HIGH", **fields}


def _run(packages, findings=(), *, source=OSV, path=MANIFEST):
    project = {"manifest": path, "provider": "pinned_requirements", "status": "scanned",
               "completeness": "partial", "inventory_reasons": ["transitive_closure_not_established"],
               "versions_checked": len(packages), "packages": sorted(packages), "lookup_issues": [],
               "findings": len(findings)}
    return {"summary": {"projects": [project], "coverage": "partial", "advisories": source.copy(),
                        "python_version": "3.11", "include_dev": True, "skipped": [], "errors": []},
            "findings": list(findings)}


def test_fingerprint_uses_identity_and_ignores_descriptions_and_instance_order():
    original = _finding()
    expected = fingerprint(original)
    assert len(expected) == 64
    assert expected == fingerprint(_finding(manifest=r"apps\payment\requirements.txt", cve="ghsa-aaaa",
                                            aliases=["CVE-2026-1234"], component_refs=["two", "one"],
                                            description="Updated", severity="CRITICAL"))
    assert fingerprint(_finding("pkg:pypi/demo.lib@1.0")) == fingerprint(_finding("pkg:pypi/demo_lib@1.0"))
    for changed in [_finding(NEW), _finding("pkg:npm/demo@1.0"), _finding(manifest="requirements.txt"),
                    _finding(cve="CVE-2026-9999"), _finding(OLD + "?repository_url=private")]:
        assert fingerprint(changed) != expected


@pytest.mark.parametrize("path", ["../private", "/tmp/file", "D:/checkout/project", "a/../lock", "\\project",
                                  "dir\nfile", "", ".", "//machine/share"])
def test_rejects_non_relative_manifest_path(path):
    with pytest.raises(ValueError):
        fingerprint(_finding(manifest=path))


@pytest.mark.parametrize("source", [OSV, VDB])
def test_resolved_only_in_comparable_scope_and_in_both_source_formats(source):
    base = _run([OLD], [_finding()], source=source)
    head = _run([NEW], source=source)
    original = copy.deepcopy((base, head))
    result = compare_runs(base, head)
    assert (base, head) == original
    assert result["comparable"] and result["same_source"] and result["coverage_regressions"] == []
    assert result["resolved"] == [{**_finding(), "fingerprint": fingerprint(_finding())}]
    assert result["new"] == result["uncertain"] == []
    inverted = compare_runs(head, base)
    assert inverted["new"] == result["resolved"]


def test_same_version_published_advisory_differs_from_new_dependency():
    base = _run([OLD])
    head = _run([OLD, NEW], [_finding(), _finding(NEW)], source={**OSV, "sha256": "b" * 64})
    result = compare_runs(base, head)
    assert not result["same_source"] and not result["comparable"]
    assert [r["purl"] for r in result["new"]] == [NEW]
    assert [r["purl"] for r in result["new_advisories"]] == [OLD]
    assert result["new_advisories"][0]["diff_reason"] == "new_advisory_for_existing_package"
    assert result["uncertain"] == []


@pytest.mark.parametrize("source", [
    {**OSV, "sha256": "not-a-hash"}, {**VDB, "snapshot_time": "2026-01-02T03:04:05"},
    {**VDB, "snapshot_time": "not-a-time"}, {**VDB, "snapshot_time": None},
    {"source": "osv", "mode": "network"}, {},
])
def test_missing_snapshot_is_not_evidence_of_resolution(source):
    result = compare_runs(_run([OLD], [_finding()], source=source), _run([NEW], source=source))
    assert result["resolved"] == [] and not result["comparable"]
    assert result["uncertain"][0]["diff_side"] == "base"
    assert result["uncertain"][0]["diff_reason"] == "advisory_snapshot_changed_or_unknown"


def test_shared_provider_can_compare_live_inputs_but_not_contradictory_snapshots():
    network = {"source": "osv", "mode": "network"}
    base = _run([OLD], [_finding()], source=network)
    head = _run([NEW], source=network)
    assert compare_runs(base, head, same_run=True)["resolved"]
    assert not compare_runs(base, _run([NEW], source=VDB), same_run=True)["comparable"]
    assert not compare_runs(_run([OLD]), _run([NEW], source={**OSV, "sha256": "b"*64}),
                            same_run=True)["comparable"]
    assert compare_runs(_run([OLD], source=VDB),
                        _run([NEW], source={**VDB, "snapshot_time": "2026-03-19T15:22:30Z"}))["comparable"]


@pytest.mark.parametrize("target,change,reason", [
    ("project", {"status": "failed"}, "head_project_not_scanned"),
    ("project", {"lookup_issues": ["osv_range_unresolved"]}, "head_lookup_incomplete"),
    ("project", {"inventory_reasons": ["unresolved"]}, "additional_inventory_gaps"),
    ("project", {"provider": "unknown"}, "inventory_provider_changed"),
    ("project", {"packages": []}, "head_package_inventory_missing"),
    ("project", {"versions_checked": 2}, "head_package_count_mismatch"),
    ("project", {"findings": 1}, "head_finding_count_mismatch"),
    ("summary", {"errors": [{"stage": "apply"}]}, "head_scan_error"),
    ("summary", {"skipped": [{"path": "app/uv.lock", "reason": "unreadable"}]}, "new_skipped_input"),
    ("summary", {"projects": []}, "project_missing"),
    ("summary", {"include_dev": False}, "scan_scope_changed"),
    ("summary", {"target_os": "linux"}, "scan_scope_changed"),
    ("summary", {"target_cpu": "x86"}, "scan_scope_changed"),
    ("summary", {"node_version": "22.0.0"}, "scan_scope_changed"),
    ("summary", {"libc": "musl"}, "scan_scope_changed"),
    ("summary", {"python_version": "3.13"}, "scan_scope_changed"),
])
def test_coverage_losses_cannot_mark_resolved(target, change, reason):
    base = _run([OLD], [_finding()])
    head = _run([NEW])
    location = head["summary"] if target == "summary" else head["summary"]["projects"][0]
    location.update(change)
    result = compare_runs(base, head)
    assert result["resolved"] == [] and result["uncertain"][0]["diff_reason"] == "coverage_incomplete"
    assert not result["comparable"]
    assert reason in {gap["reason"] for gap in result["coverage_regressions"]}


def test_matching_alias_after_version_change_still_has_risk():
    base = _run([OLD], [_finding(cve="GHSA-AAAA", aliases=[])])
    head = _run([NEW], [_finding(NEW)])
    result = compare_runs(base, head)
    assert not result["new"] and not result["resolved"]
    row, = result["unchanged"]
    assert row["purl"] == NEW and row["previous_purls"] == [OLD]
    assert row["diff_reason"] == "advisory_persists_after_version_change"
    assert row["fingerprint"] == fingerprint(_finding(NEW))


@pytest.mark.parametrize("old_count,new_count", [(2, 1), (1, 2), (2, 2)])
def test_ambiguous_version_transitions_never_pair_by_sorted_version(old_count, new_count):
    old = [f"pkg:pypi/demo@1.{i}" for i in range(old_count)]
    new = [f"pkg:pypi/demo@2.{i}" for i in range(new_count)]
    retained = "pkg:pypi/demo@3.0"
    base = _run([retained, *old], [_finding(p) for p in (retained, *old)])
    head = _run([retained, *new], [_finding(p) for p in (retained, *new)])
    result = compare_runs(base, head)
    assert not result["resolved"] and not result["new"]
    assert [r["purl"] for r in result["unchanged"]] == [retained]
    assert sorted(r["purl"] for r in result["uncertain"]) == sorted(old + new)
    for row in result["uncertain"]:
        assert row["diff_reason"] == "ambiguous_version_transition"
        assert row["diff_side"] == ("head" if row["purl"] in new else "base")
        assert "previous_purls" not in row


def test_disappearing_advisory_for_a_still_installed_package_is_not_an_upgrade():
    base = _run([OLD, NEW], [_finding()])
    head = _run([OLD, NEW], [_finding(NEW)], source={**OSV, "sha256": "b" * 64})
    result = compare_runs(base, head)
    assert not result["unchanged"] and not result["resolved"]
    assert len(result["uncertain"]) == 2
    assert all(row["diff_reason"] == "ambiguous_version_transition" for row in result["uncertain"])


def _npm(parents, manifest="client/package-lock.json"):
    purl = "pkg:npm/leaf@1.2.3"
    refs = [f"npm-instance:node_modules/{parent}/node_modules/leaf" for parent in parents]
    paths = [{"component_ref": ref, "status": "resolved", "steps": [
        {"purl": f"pkg:npm/{parent}@1.0.0"}, {"purl": purl},
    ]} for parent, ref in zip(parents, refs)]
    run = _run([purl], [_finding(purl, manifest=manifest, component_refs=refs, installation_paths=paths)], path=manifest)
    run["summary"]["projects"][0].update(provider="npm", completeness="complete", inventory_reasons=[])
    return run


@pytest.mark.parametrize("manifest", ["client/package-lock.json", "npm-shrinkwrap.json"])
def test_new_instance_preserves_path_without_duplicate_advisory(manifest):
    base, head = _npm(["left"], manifest), _npm(["right", "left"], manifest)
    base["findings"][0].update(cve="ghsa-aaaa", aliases=[])
    result = compare_runs(base, head)
    assert result["new"] == result["new_advisories"] == result["removed_instances"] == []
    current, = result["unchanged"]
    assert current["component_refs"] == head["findings"][0]["component_refs"]
    assert len(current["installation_paths"]) == 2
    new, = result["added_instances"]
    assert new["component_ref"] == "npm-instance:node_modules/right/node_modules/leaf"
    assert new["installation_path"] == current["installation_paths"][0]
    assert new["severity"] == "HIGH" and new["fingerprint"] == current["fingerprint"]
    assert len(new["instance_fingerprint"]) == 64 and new["fingerprint"] != new["instance_fingerprint"]
    reverse = compare_runs(head, base)
    assert not reverse["resolved"] and not reverse["added_instances"]
    assert reverse["removed_instances"] == [new]
    assert compare_runs(head, _npm(["left", "right"], manifest))["added_instances"] == []


@pytest.mark.parametrize("legacy", [{}, {"npm_gap_ids": None}, {"npm_gap_ids": ["invalid"]}])
def test_legacy_or_bounded_npm_gaps_require_identical_inputs(legacy):
    base, head = _npm(["left"]), _npm(["right"])
    for run in (base, head):
        run["summary"]["projects"][0].update(
            completeness="partial", inventory_reasons=["dependency_instance_unresolved"],
            input_sha256="a" * 64, **legacy,
        )
    assert compare_runs(base, head)["comparable"]
    head["summary"]["projects"][0]["input_sha256"] = "b" * 64
    result = compare_runs(base, head)
    assert not result["comparable"] and not result["removed_instances"]
    assert "additional_inventory_gaps" in json.dumps(result["coverage_regressions"])


def test_npm_gap_identity_is_order_independent_and_bounded():
    from scripts.ci_diff import _MAX_NPM_GAPS, npm_gap_ids

    issue = {"parent": "left", "spec": "file:private-location"}
    ids = npm_gap_ids([issue, dict(reversed(list(issue.items())))])
    assert len(ids) == 1 and len(ids[0]) == 64 and "private-location" not in ids[0]
    assert npm_gap_ids([issue]) == ids != npm_gap_ids([dict(issue, parent="right")])
    assert npm_gap_ids({"parent": i} for i in range(_MAX_NPM_GAPS + 1)) is None


def test_instance_movement_requires_known_baseline_and_cannot_prove_removal_across_gaps():
    base, head = _npm(["left"]), _npm(["right"])
    result = compare_runs(base, head)
    assert len(result["removed_instances"]) == len(result["added_instances"]) == 1
    assert result["removed_instances"][0]["instance_fingerprint"] != result["added_instances"][0]["instance_fingerprint"]
    head["summary"]["projects"][0].update(completeness="partial", inventory_reasons=["dependency_instance_unresolved"])
    assert not compare_runs(base, head)["removed_instances"]
    base["findings"][0].pop("component_refs")
    assert not compare_runs(base, head)["added_instances"]
    other = _npm(["left", "right"], "app.cdx.json")
    assert not compare_runs(_npm(["left"], "app.cdx.json"), other)["added_instances"]


def test_ci_new_only_sees_an_extra_vulnerable_copy_in_the_same_manifest(tmp_path):
    from scripts.ci import main

    corpus = Path(__file__).parent / "ci_corpus"
    fixtures = json.loads((corpus / "projects.json").read_bytes())
    base, head, output = tmp_path / "base", tmp_path / "head", tmp_path / "reports"
    for root, case in ((base, "npm-split"), (head, "npm-duplicate")):
        root.mkdir()
        for name, value in fixtures[case].items():
            (root / name).write_text(json.dumps(value), encoding="utf-8")
    code = main([str(head), "--base-root", str(base), "--offline", "--advisories", str(corpus / "advisories.json"),
                 "--new-only", "--fail-on", "any", "--output", str(output)])
    diff = json.loads((output / "diff.json").read_bytes())
    assert not diff["new"] and len(diff["unchanged"]) == 1
    extra, = diff["added_instances"]
    assert extra["installation_path"]["steps"][0]["declared_name"] == "left"
    assert code == 1
    summary = json.loads((output / "summary.json").read_bytes())
    assert summary["findings"] == 1 and summary["policy"]["triggered"] is True
    assert summary["comparison"]["new"] == 0 and summary["comparison"]["added_instances"] == 1
    reverse = tmp_path / "reverse"
    code = main([str(base), "--base-root", str(head), "--offline", "--advisories", str(corpus / "advisories.json"),
                 "--new-only", "--fail-on", "any", "--output", str(reverse)])
    summary = json.loads((reverse / "summary.json").read_bytes())
    assert code == 0 and summary["policy"]["triggered"] is False
    assert summary["findings"] == 1 and summary["comparison"]["removed_instances"] == 1
    assert summary["comparison"]["resolved"] == 0


def test_multiple_affected_versions_do_not_disappear_when_one_copy_is_removed():
    base = _run([OLD, NEW], [_finding(), _finding(NEW)])
    head = _run([NEW], [_finding(NEW)])
    result = compare_runs(base, head)
    assert not result["resolved"]
    assert result["unchanged"][0]["purl"] == NEW
    assert result["uncertain"][0]["purl"] == OLD
    assert result["uncertain"][0]["diff_reason"] == "advisory_still_present"
    assert compare_runs(head, base)["new"][0]["purl"] == OLD


def test_lookup_inconsistency_and_missing_identity_remain_uncertain():
    base, head = _run([OLD], [_finding()]), _run([OLD])
    for first, second in [(base, head), (head, base)]:
        result = compare_runs(first, second)
        assert not result["new"] and not result["resolved"]
        assert result["uncertain"][0]["diff_reason"] == "same_input_lookup_disagrees"
    result = compare_runs(head, _run([OLD], [_finding(cve=None, aliases=[])]))
    assert result["uncertain"][0]["diff_reason"] == "advisory_identity_missing"


def test_monorepo_loss_in_one_project_does_not_hide_new_dependency_in_another():
    lost = "other/requirements.txt"
    base = _run([OLD])
    other = _run([NEW], [_finding(NEW, manifest=lost)], path=lost)
    base["summary"]["projects"].extend(other["summary"]["projects"])
    base["findings"].extend(other["findings"])
    head = _run([OLD, NEW], [_finding(NEW)])
    result = compare_runs(base, head)
    assert not result["comparable"] and result["resolved"] == []
    assert result["uncertain"][0]["manifest"] == lost
    assert result["new"][0]["manifest"] == MANIFEST


def test_unchecked_baseline_and_newly_supported_input_are_not_new_code():
    base = _run([OLD])
    base["summary"]["projects"][0].pop("packages")
    head = _run([OLD, NEW], [_finding(NEW)])
    assert compare_runs(base, head)["uncertain"][0]["diff_side"] == "head"
    other = "other/requirements.txt"
    base = _run([OLD], path=other)
    base["summary"]["skipped"] = [{"path": "apps", "reason": "depth_limit"}]
    head["summary"]["projects"].append(base["summary"]["projects"][0])
    result = compare_runs(base, head)
    assert result["new"] == [] and result["uncertain"][0]["diff_reason"] == "coverage_incomplete"
