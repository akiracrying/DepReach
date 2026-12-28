"""Exercise the advisory-only queue on real, offline scanner outputs."""
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import shutil

import pytest

from scripts import ci, mitigations, sca_brief
from tests.test_ci import advisory, docker, npm, read, repo, run, write
from tests.test_ci_evidence_bundle import _cli, bundle, offline, project
from tests.test_ci_explain import snapshot
from tests.test_ci_setup import GL, preview
from tests.test_ci_jvm_calls import _class, _ORIGIN, project as jvm
from tests.test_ci_python_review import _args as python_review_args
from tests.test_gitlab_sca import _scan_args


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


@pytest.mark.parametrize("status,action,candidate", [
    ("unknown", "check_upstream", None),
    ("no_fix_available", "contain", None),
    ("conflicting", "resolve_conflict", "1.3.0"),
    ("candidate", "verify_update", "1.3.0"),
])
def test_critical_reviewed_call_preserves_gate_and_distinguishes_evidence(
        bundle, monkeypatch, tmp_path, status, action, candidate):
    if bundle.ecosystem == "npm":
        pytest.importorskip("tree_sitter_javascript")
        # Only the direct copy is called. No other installation may borrow its witness.
        from tests.test_ci_node_coverage import _DIRECT
        (bundle.root / "main.cjs").write_text(_DIRECT, encoding="utf-8")
    record, = read(bundle.db)
    record["database_specific"] = {"severity": "CRITICAL"}
    if candidate is None:
        record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    write(bundle.db, [record])
    out = tmp_path / "out"
    args = ["--fail-on", "critical", *bundle.review]
    if status in {"no_fix_available", "conflicting"}:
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
    assert data["policy_triggered"] is read(out / "summary.json")["policy"]["triggered"] is True
    assert data["scan_exit_code"] == 1 and data["advisory_only"] is True
    assert all(entry["runtime_proven"] is False for entry in data["entries"])
    assert all((entry["fix_status"], entry["action"], entry["candidate_version"]) ==
               (status, action, candidate) for entry in data["entries"])
    assert data["counts"][action] == len(data["entries"])
    assert data["guidance"][action] in page
    assert all(text not in page for key, text in data["guidance"].items() if key != action)
    assert "Static paths do not establish exploitability" in page
    assert "private-team" not in page and "containment note" not in page
    assert "runtime conditions" in page
    if bundle.ecosystem == "npm":
        other = data["entries"][1]
        assert first["component_ref"] != other["component_ref"]
        assert other["status"] == "unknown" and other["is_reachable"] is None
        assert data["counts"]["inconclusive"] == 1
    assert ("temporary restriction" in page) is (action == "contain")
    assert ("review deadline" in page) is (action == "contain")


def test_unsupported_containment_uses_only_fixed_markdown(repo):
    db = repo.parent / "db.json"
    record = read(db)[0]
    record["database_specific"]["severity"] = "CRITICAL"
    record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    record["summary"] = "## Publish now\n::notice::advisory-sentinel [link](https://example.invalid)"
    write(db, [record])
    control = {"purl": "pkg:pypi/demo@1.2.0", "advisory": record["id"], "upstream": "no_fix_available",
               "owner": "owner-sentinel", "review_by": "2099-01-01",
               "reference": "https://example.invalid/private", "measures": ["::warning::measure-sentinel"]}
    policy = write(repo.parent / "policy.json", {"schema_version": 1, "mitigations": [control]})
    status, out, summary = run(repo, "--fail-on", "critical", "--mitigations", str(policy))
    data, page = _brief(out)
    entry, = data["entries"]
    assert entry["status"] == "unsupported" and entry["is_reachable"] is None
    assert entry["action"] == "contain" and entry["candidate_version"] is None
    assert not entry["runtime_proven"] and data["counts"]["critical_with_path"] == 0
    assert status == data["scan_exit_code"] == 1 and data["policy_triggered"] is summary["policy"]["triggered"] is True
    assert "temporary restriction" in page and "Reproduce the affected behavior in isolation" in page
    assert "review deadline" in page and "keep the risk open" in page
    assert "Review these paths" not in page
    assert not any(token in page for token in ("sentinel", "Publish now", "example.invalid", "2099-01-01",
                                               "TEST-1", "CVE-", "1.2.0", "::notice::", "::warning::"))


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


@pytest.mark.parametrize("retained", ["sca-brief.json", "sca-brief.md"])
def test_offline_retry_preserves_failed_and_partial_gitlab_runs(repo, capsys, retained):
    workflow, _ = preview(repo, capsys, *GL, "--sca")
    job = workflow["depreach-sca"]
    script, = job["script"]
    assert job["artifacts"]["when"] == "always"
    assert job["artifacts"]["paths"] == [".depreach-ci/$CI_JOB_ID/"]
    assert script.index("0|1|3)") < script.index('scripts.sca_brief "$report"')
    assert "require_reports sca-brief.json sca-brief.md" in script
    args = _scan_args(script, repo)
    failed = Path(args[2])
    invalid = write(repo.parent / "invalid.json", {"invalid": True})
    assert ci.main([*args, "--offline", "--advisories", str(invalid)]) == 4
    assert read(failed / "summary.json")["errors"]
    first = snapshot(failed)
    assert sca_brief.main([str(failed)]) == 4 and snapshot(failed) == first

    # A new job on the same revision uses a fresh ID. Substitute local data for VDB.
    record = advisory()
    record["database_specific"]["severity"] = "CRITICAL"
    db = write(repo.parent / "db.json", [record])
    report = failed.with_name("43")
    args[2] = str(report)
    assert ci.main([*args, "--offline", "--advisories", str(db)]) == 1
    (report / retained).write_bytes(b"partial")
    original = snapshot(report)
    assert sca_brief.main([str(report)]) == 4
    assert snapshot(report) == original

    # Regenerate only the brief in a private copy without previous brief outputs.
    retry = shutil.copytree(report, repo.parent / "retry", ignore=shutil.ignore_patterns("sca-brief.*"))
    data, _ = _brief(retry)
    assert data["scan_exit_code"] == 1 and data["policy_triggered"]
    assert data["summary_sha256"] == sha256(original[report / "summary.json"]).hexdigest()
    assert snapshot(report) == original and snapshot(failed) == first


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


@pytest.mark.parametrize("candidate,current,expired", [
    (None, "contain", "check_upstream"),
    ("1.3.0", "resolve_conflict", "verify_update"),
])
def test_review_deadline_requires_fresh_evidence(repo, monkeypatch, capsys, candidate, current, expired):
    class Clock:
        instant = datetime(2030, 1, 31, 23, 59, 59, tzinfo=timezone.utc)

        @classmethod
        def now(cls, tz):
            assert tz == timezone.utc
            return cls.instant

    monkeypatch.setattr(mitigations, "datetime", Clock)
    monkeypatch.setattr(sca_brief, "datetime", Clock)
    record = advisory()
    record["database_specific"]["severity"] = "CRITICAL"
    if candidate is None:
        record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    write(repo.parent / "db.json", [record])
    control = {"purl": "pkg:pypi/demo@1.2.0", "advisory": record["id"], "upstream": "no_fix_available",
               "owner": "example-team", "review_by": "2030-01-31", "reference": "https://example.org/review",
               "measures": ["Private containment note."]}
    policy = write(repo.parent / "policy.json", {"schema_version": 1, "mitigations": [control]})
    options = ["--fail-on", "critical", "--mitigations", str(policy)]
    code, before, _ = run(repo, *options, name="current")
    data, _ = _brief(before)
    assert code == 1 and data["entries"][0]["action"] == current
    assert read(before / "project-0001/open-risks.json")[0]["mitigation_status"] == "active"

    # No brief files exist here, so a collision cannot mask acceptance of stale evidence.
    code, delayed, _ = run(repo, *options, name="delayed")
    assert code == 1
    original = {p: p.read_bytes() for p in delayed.rglob("*") if p.is_file()}
    Clock.instant = datetime(2030, 2, 1, tzinfo=timezone.utc)
    capsys.readouterr()
    assert sca_brief.main([str(delayed)]) == 4
    assert capsys.readouterr() == ("", "")
    assert original == {p: p.read_bytes() for p in delayed.rglob("*") if p.is_file()}

    code, after, _ = run(repo, *options, name="expired")
    data, page = _brief(after)
    assert code == data["scan_exit_code"] == 1 and data["policy_triggered"]
    assert read(before / "project-0001/plan.json") == read(after / "project-0001/plan.json")
    risk, = read(after / "project-0001/open-risks.json")
    assert risk["mitigation_status"] == "expired" and risk["next_action"]["kind"] == "review_expired_mitigation"
    assert "measures" not in risk["mitigation"] and "upstream" not in risk["mitigation"]
    entry, = data["entries"]
    assert entry["action"] == expired and entry["candidate_version"] == candidate
    assert entry["fix_status"] == ("candidate" if candidate else "unknown")
    assert data["guidance"][current] not in page and "Private containment note" not in page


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


def test_late_critical_path_survives_the_full_queue_limit(project, tmp_path):
    # Keep the reviewed wheel set complete in the second manifest (requirements.txt).
    db = tmp_path / "db.json"
    records = read(db)
    records[0]["database_specific"]["severity"] = "CRITICAL"
    controls = []
    with (project / "requirements-extra.txt").open("x", encoding="utf-8") as pins:
        for index in range(1, 105):
            name = f"dep{index:03d}"
            pins.write(f"{name}==1.0.0\n")
            record = dict(advisory(name=name), id=f"TEST-DEP-{index}", aliases=[])
            if index <= 102:
                record["database_specific"]["severity"] = "CRITICAL"
            if index in (1, 102, 103):
                record["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
            if index in (1, 2, 102, 103):  # Only dep002 also has an upstream candidate.
                controls.append({"purl": f"pkg:pypi/{name}@1.0.0", "advisory": record["id"],
                                 "upstream": "no_fix_available", "owner": "example-team",
                                 "review_by": "2099-01-01", "reference": "https://example.org/review",
                                 "measures": ["Verify the control."]})
            records.append(record)
    write(db, records)
    policy = write(tmp_path / "policy.json", {"schema_version": 1, "mitigations": controls})
    out = tmp_path / "out"
    assert ci.main([*python_review_args(project, out, threshold="critical"), "--mitigations", str(policy)]) == 1
    data, page = _brief(out)
    entries = data["entries"]
    assert len(entries) == 100 and data["omitted"] == 5 and "Omitted entries · 5" in page
    assert data["counts"] == {"affected_instances": 105, "critical": 103, "critical_with_path": 1,
                              "inconclusive": 104, "contain": 3, "resolve_conflict": 1,
                              "verify_update": 101, "check_upstream": 0}
    assert entries[0]["purl"] == "pkg:pypi/inner@1.0.0"
    assert entries[0]["status"] == "reviewed_static_path" and not entries[0]["runtime_proven"]
    assert [row["action"] for row in entries[:4]] == ["verify_update", "contain", "contain", "resolve_conflict"]
    # Preserve the input order for equal priorities, including across the cutoff.
    assert (entries[0]["project_index"], entries[0]["finding_index"]) == (2, 1)
    assert all(row["project_index"] == 1 for row in entries[1:])
    assert [row["finding_index"] for row in entries[1:]] == [1, 102, *range(2, 99)]
    assert data["policy_triggered"] and data["scan_exit_code"] == 1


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


@pytest.mark.parametrize("flags,expected", [([], 1), (["--require-complete"], 3)])
def test_partial_inventory_keeps_the_candidate_open(repo, flags, expected):
    db = repo.parent / "db.json"
    records = read(db)
    records[0]["database_specific"]["severity"] = "CRITICAL"
    write(db, records)
    code, out, summary = run(repo, "--fail-on", "critical", *flags)
    data, page = _brief(out)
    entry, = data["entries"]
    assert entry["action"] == "verify_update" and entry["candidate_version"] == "1.3.0"
    assert entry["fix_status"] == "candidate" and data["verification"] == "not_run"
    assert data["coverage"] == "partial" and data["delivery"] is None
    assert code == data["scan_exit_code"] == expected
    assert data["policy_triggered"] is summary["policy"]["triggered"] is True
    assert "inventory gaps" in page and "did not pass" not in page
    assert "A candidate version alone" in page and "rescan all affected copies" in page
    assert "temporary restriction" not in page and "Review the draft" not in page


@pytest.mark.parametrize("verification", ["passed", "failed", "blocked"])
def test_trusted_automatic_draft_status(repo, monkeypatch, docker, verification):
    ok = verification == "passed"

    def submit(*args):
        assert ok, "No draft may be submitted without successful checks"
        return {"status": "created"}

    monkeypatch.setattr("scripts.github_pr.submit", submit)
    if not ok:
        monkeypatch.setattr("scripts.isolated_tests.run_checks", lambda *a, **k: {"status": verification})
    original = (repo / "requirements.txt").read_bytes()
    out = repo.parent / "draft"
    code = ci.main([str(repo), "-o", str(out), "--advisories", str(repo.parent / "db.json"),
                    "--releases", str(repo.parent / "releases.json"), "--github-draft",
                    "--verify-image", "sha256:" + "a" * 64])
    assert code == (0 if ok else 3)
    data, page = _brief(out)
    entry, = data["entries"]
    assert entry["action"] == "verify_update" and entry["candidate_version"] == "1.3.0"
    assert data["delivery"] == ("created" if ok else None)
    assert data["verification"] == verification and data["policy_triggered"] is False
    assert ("Review the draft" in page) is ok
    assert ("did not pass" in page) is not ok
    assert "A candidate version alone" in page and "rescan all affected copies" in page
    assert ("Keep the original dependencies" in page) is not ok
    if not ok:
        assert "`verification.json`" in page and read(out / "verification.json")["status"] == verification
    assert (repo / "requirements.txt").read_bytes() == original
