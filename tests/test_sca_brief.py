"""Exercise the advisory-only queue on real, offline scanner outputs."""
from hashlib import sha256

import pytest

from scripts import ci, sca_brief
from tests.test_ci import docker, npm, read, repo, run, write
from tests.test_ci_evidence_bundle import _cli, bundle, offline, project
from tests.test_ci_jvm_calls import _class, _ORIGIN, project as jvm


pytestmark = pytest.mark.usefixtures("offline")


def _brief(out):
    original = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    assert sca_brief.main([str(out)]) == 0
    assert all(p.read_bytes() == data for p, data in original.items())
    data = read(out / "sca-brief.json")
    assert data["summary_sha256"] == sha256(original[out / "summary.json"]).hexdigest()
    assert data["scan_exit_code"] == read(out / "summary.json")["exit_code"]
    return data, (out / "sca-brief.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("threshold,code", [("never", 0), ("high", 1)])
def test_advisory_only_inventory(repo, threshold, code):
    npm(repo)
    status, out, _ = run(repo, "--fail-on", threshold)
    assert status == code
    data, page = _brief(out)
    assert data["policy_triggered"] is bool(code)
    assert data["counts"]["inconclusive"] == 2
    assert data["counts"]["critical_with_path"] == 0
    assert {e["project_index"] for e in data["entries"]} == {1, 2}
    assert all(e["status"] == "unsupported" and e["is_reachable"] is None for e in data["entries"])
    assert "TEST-1" not in page and "CVE-" not in page and "leaf" not in page and "password" not in page


@pytest.mark.parametrize("attested", [False, True])
def test_reviewed_call_without_candidate_requires_follow_up(bundle, monkeypatch, tmp_path, attested):
    if bundle.ecosystem == "npm":
        pytest.importorskip("tree_sitter_javascript")
        # Only the direct copy is called. No other installation may borrow its witness.
        from tests.test_ci_node_coverage import _DIRECT
        (bundle.root / "main.cjs").write_text(_DIRECT, encoding="utf-8")
    record, = read(bundle.db)
    record["database_specific"] = {"severity": "CRITICAL"}
    record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    write(bundle.db, [record])
    out = tmp_path / "out"
    args = ["--fail-on", "critical", *bundle.review]
    if attested:
        purl = read(bundle.config.parent / "reviewed.json")["targets"][0]["purl"]
        control = {"purl": purl, "advisory": record["id"], "upstream": "no_fix_available",
                   "owner": "private-team", "review_by": "2099-01-01",
                   "reference": "https://example.com/record", "measures": ["Private containment note."]}
        args.extend(["--mitigations", str(write(tmp_path / "policy.json",
                                              {"schema_version": 1, "mitigations": [control]}))])
    assert _cli(monkeypatch, bundle.root, bundle.db, out, *args) == 1
    data, page = _brief(out)
    assert data["counts"]["critical_with_path"] == 1
    first = data["entries"][0]
    assert first["status"] == "reviewed_static_path" and first["is_reachable"] is None
    assert first["action"] == ("contain" if attested else "check_upstream")
    assert first["fix_status"] == ("no_fix_available" if attested else "unknown")
    assert "private-team" not in page and "containment note" not in page
    assert "runtime conditions" in page
    if bundle.ecosystem == "npm":
        other = data["entries"][1]
        assert first["component_ref"] != other["component_ref"]
        assert other["status"] == "unknown" and other["is_reachable"] is None


@pytest.mark.parametrize("field", ["artifacts", "findings", "risk", "summary", "page", "queue"])
def test_silent_refusal_on_inconsistent_or_existing_data(repo, field, capsys):
    _, out, summary = run(repo)
    if field == "artifacts":
        summary["projects"][0]["artifacts"] = "../outside"
        write(out / "summary.json", summary)
    elif field == "summary":
        summary["policy"]["triggered"] = True
        write(out / "summary.json", summary)
    elif field in ("risk", "findings"):
        name = "open-risks.json" if field == "risk" else "findings.json"
        write(out / "project-0001" / name, [])
    else:
        write(out / ("sca-brief.md" if field == "page" else "sca-brief.json"), "keep")
    previous = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    capsys.readouterr()
    assert sca_brief.main([str(out)]) == 4
    assert capsys.readouterr() == ("", "")
    assert previous == {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}


def test_inventory_with_no_findings(repo):
    write(repo.parent / "db.json", [])
    _, out, _ = run(repo)
    data, _ = _brief(out)
    assert data["entries"] == [] and data["omitted"] == 0
    assert data["counts"]["critical_with_path"] == 0


@pytest.mark.parametrize("severity,expected,code", [
    ("high", "HIGH", 0), ("CrITical", "CRITICAL", 1), ("NONE", "UNKNOWN", 0), (None, "UNKNOWN", 0),
])
def test_vdb_normalizes_only_the_queue_severity(repo, monkeypatch, severity, expected, code):
    from scripts import composition_analysis as vdb

    def lookup(purl, *, with_data):
        assert with_data and purl == "pkg:pypi/demo@1.2.0"
        cna = {"metrics": [{"cvssV3_1": {"baseSeverity": severity, "baseScore": "8.0"}}]}
        return [{"cve_id": "CVE-2000-0001", "source_data": {"containers": {"cna": cna}}}]

    monkeypatch.setattr(vdb, "search_by_any", lookup)
    monkeypatch.setattr(vdb, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr("scripts.update_db.snapshot_time", lambda: None)
    out = repo.parent / "vdb"
    assert ci.main([str(repo), "--offline", "--fail-on", "critical", "-o", str(out)]) == code
    data, _ = _brief(out)
    assert data["entries"][0]["severity"] == expected


@pytest.mark.parametrize("edit", ["false_absence", "wrong_version", "plan_only", "both", "expired", "unbound"])
def test_rehashed_risk_and_plan_still_require_independent_evidence(repo, edit):
    opts = []
    if edit in ("expired", "unbound"):
        control = {"purl": "pkg:pypi/demo@1.2.0", "advisory": "TEST-1", "upstream": "no_fix_available",
                   "owner": "example-team", "review_by": "2099-01-01",
                   "reference": "https://example.com/record", "measures": ["Verify the control."]}
        policy = write(repo.parent / "policy.json", {"schema_version": 1, "mitigations": [control]})
        opts = ["--mitigations", str(policy)]
    _, out, summary = run(repo, *opts)
    directory = out / "project-0001"
    risks_file = directory / "open-risks.json"
    plan_file = directory / "plan.json"
    risks, plan = read(risks_file), read(plan_file)
    risk, = risks
    assert risk["candidate_version"] == "1.3.0"
    if edit == "false_absence":
        risk.update(fix_status="no_fix_available", candidate_version=None)
    if edit in ("wrong_version", "both"):
        risk.update(candidate_version="2.2")
    if edit in ("plan_only", "both"):
        plan["actions"][0]["candidate_version"] = "2.2"
        write(plan_file, plan)
    if edit == "expired":
        for item in (risk["mitigation"], risk["next_action"]):
            item["review_by"] = "2001-01-01"
    if edit == "unbound":
        summary.pop("mitigations_sha256")
    raw = write(risks_file, risks).read_bytes()
    summary["projects"][0]["open_risks_sha256"] = sha256(raw).hexdigest()
    write(out / "summary.json", summary)
    assert sca_brief.main([str(out)]) == 4
    assert not list(out.glob("sca-brief.*"))


def test_limit_applies_after_priority_and_counts_all_instances(repo, monkeypatch):
    npm(repo)
    monkeypatch.setattr(sca_brief, "_LIMIT", 1)
    db = repo.parent / "db.json"
    records = read(db)
    records[0]["database_specific"]["severity"] = "CRITICAL"
    write(db, records)
    _, out, _ = run(repo)
    data, page = _brief(out)
    assert data["entries"][0]["severity"] == "CRITICAL"
    assert data["entries"][0]["project_index"] == 2
    assert data["counts"]["affected_instances"] == 2
    assert data["omitted"] == 1 and "Omitted entries · 1" in page


def test_missing_inventory_still_has_actionable_gap(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    status, out, _ = run(root)
    assert status == 3
    data, page = _brief(out)
    assert data["coverage"] == "partial" and "inventory gaps" in page


@pytest.mark.parametrize("linked", [True, False])
def test_jvm_positive_and_negative_evidence(jvm, tmp_path, linked):
    _, classes, _, _, _, scan = jvm
    if not linked:
        classes["entry"] = _class(_ORIGIN)
    scan(0)
    data, _ = _brief(tmp_path / "result")
    entry, = data["entries"]
    assert entry["status"] == ("reachable" if linked else "no_path_found")
    assert entry["is_reachable"] is linked and entry["runtime_proven"] is False


@pytest.mark.parametrize("ok", [True, False])
def test_trusted_automatic_draft_status(repo, monkeypatch, docker, ok):
    monkeypatch.setattr("scripts.github_pr.submit", lambda *args: {"status": "created"})
    if not ok:
        monkeypatch.setattr("scripts.isolated_tests.run_checks", lambda *a, **k: {"status": "failed"})
    out = repo.parent / "draft"
    code = ci.main([str(repo), "-o", str(out), "--advisories", str(repo.parent / "db.json"),
                    "--releases", str(repo.parent / "releases.json"), "--github-draft",
                    "--verify-image", "sha256:" + "a" * 64])
    assert code == (0 if ok else 3)
    data, page = _brief(out)
    assert data["delivery"] == ("created" if ok else None)
    assert data["verification"] == ("passed" if ok else "failed")
    assert ("Review the draft" if ok else "did not pass") in page
