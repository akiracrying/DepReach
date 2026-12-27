"""Use authored, disconnected CI and watch reports as the only evidence."""
import hashlib
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import ci_diff, fleet_sources, watch
from scripts.fleet_sources import Budget, load_service
from scripts.mitigations import open_risks
from tests.test_ci_risk import _PRIMARY, _epss, _kev, _project, _scan, repo
from tests.test_watch import previous, read, recheck, write


_RISKS = "project-0001/open-risks.json"


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _edit(folder, filename, mutate):
    path = folder / filename
    data = read(path)
    mutate(data)
    write(path, data)
    if filename != "summary.json":
        summary = read(folder / "summary.json")
        if filename == _RISKS:
            summary["projects"][0]["open_risks_sha256"] = _sha(path)
        else:
            summary["findings_sha256"] = _sha(path)
        write(folder / "summary.json", summary)


def _blocked(folder, budget=None):
    with pytest.raises(ValueError, match="^Invalid service report$"):
        load_service(folder, "service", budget or Budget())


def test_exact_projection_and_one_read_per_file(repo):
    _project(repo, nested=True)
    folder, _ = _scan(repo, "--kev", _kev(repo.parent), "--epss", _epss(repo.parent),
                      "--fail-on", "any", expect=1)
    budget = Budget()
    service, rows = load_service(folder, "api", budget)
    assert service == {"name": "api", "status": "complete", "source": "ci", "exit_code": 1,
                       "projects": 1, "findings": 1, "unconfirmed": 0, "applied": False,
                       "verification": "not_run", "draft": "not_run",
                       "summary_sha256": _sha(folder / "summary.json"), "reasons": []}
    assert rows == [{"service": "api", "manifest": "package-lock.json", "purl": "pkg:npm/demo@1.0.0",
                     "advisory": _PRIMARY, "instances": 2, "state": "current", "severity": "LOW",
                     "kev": True, "epss": 0.61, "candidate_version": "1.1.0",
                     "fix_status": "candidate", "mitigation_status": "none"}]
    consumed = ["summary.json", "findings.json", "project-0001/sbom.json", _RISKS,
                "project-0001/proposal.json"]
    assert budget == Budget(sum((folder / f).stat().st_size for f in consumed), 1, 1)


def test_alias_may_locate_one_risk_but_must_not_rename_or_collapse_observations(previous):
    rows = read(previous / "findings.json")
    rows.append({**rows[0], "cve": "TEST-2"})
    for row in rows:
        row["source_records"] = [dict(row["source_records"][0], id=row["cve"])]
        row["aliases"] = ["CVE-2099-11111"]
        row["fingerprint"] = ci_diff.fingerprint(row)
    _edit(previous, "findings.json", lambda data: data.__setitem__(slice(None), rows))
    risks = open_risks(rows, {})
    assert len(risks) == 1 and risks[0]["advisory"] == "CVE-2099-11111"
    _edit(previous, _RISKS, lambda data: data.__setitem__(slice(None), risks))
    summary = read(previous / "summary.json")
    summary["findings"] = summary["projects"][0]["findings"] = 2
    summary["advisories"]["records"] = 2
    write(previous / "summary.json", summary)
    service, rows = load_service(previous, "backend", Budget())
    assert service["findings"] == 2 and service["status"] == "partial"
    assert [row["advisory"] for row in rows] == ["TEST-1", "TEST-2"]


def test_pending_without_severity_never_inherits_a_signal(previous):
    folder, _ = recheck(previous, [])
    summary = read(folder / "summary.json")
    pending, = summary["unconfirmed"]
    pending.pop("severity", None)
    pending["risk"] = {"kev": {"status": "listed"}, "epss": {"max_probability": 1.0}}
    write(folder / "summary.json", summary)
    service, rows = load_service(folder, "service", Budget())
    assert service["source"] == "watch" and service["unconfirmed"] == 1
    assert service["findings"] == 0 and "unconfirmed_findings" in service["reasons"]
    row, = rows
    assert row["state"] == "unconfirmed" and row["severity"] == "UNKNOWN"
    assert row["kev"] is False and row["epss"] is None and row["advisory"] == "TEST-1"
    _blocked(folder, Budget(occurrences=20_000))


def test_no_raw_diagnostics_on_incomplete_inventory(previous):
    from scripts import risk
    signals = risk.load(SimpleNamespace(kev=_kev(previous.parent, age=15), epss=_epss(previous.parent),
                                        risk_max_age_days=14))
    _edit(previous, "findings.json", signals.enrich)
    findings = read(previous / "findings.json")
    summary = read(previous / "summary.json")
    summary["policy"]["require_complete"] = True
    summary.update(status="incomplete", exit_code=3, applied=["private-file"], risk=signals.summarize(findings, findings),
                   skipped=[{"path": "private-file", "reason": "private-lookup-failure"}])
    summary["projects"][0].update(lookup_issues=["private-token"], inventory_reasons=["private-message"])
    write(previous / "summary.json", summary)
    service, rows = load_service(previous, "service", Budget())
    assert service["status"] == "partial" and service["applied"]
    assert service["reasons"] == ["applied_requires_rescan", "incomplete_run", "inventory_incomplete",
                                  "lookup_incomplete", "partial_coverage", "risk_coverage_partial", "skipped_inputs"]
    assert "private" not in json.dumps([service, rows])


@pytest.mark.parametrize("mutate", [
    lambda s: s.pop("findings_sha256"),
    lambda s: s["projects"][0].pop("open_risks_sha256"),
    lambda s: s["projects"][0].pop("sbom_sha256"),
    lambda s: s.update(exit_code=False),
    lambda s: s.update(exit_code=3),
    lambda s: s.update(findings=True),
    lambda s: s.update(status="error", exit_code=4),
    lambda s: s.update(inventory_reused=True),
    lambda s: s.update(applied="private-filename"),
    lambda s: s["projects"][0].update(instances=True),
    lambda s: s["projects"][0].update(artifacts="../other-report"),
    lambda s: s["projects"][0].update(manifest="https://private-url"),
])
def test_reject_incomplete_or_unsafe_summary(previous, mutate):
    _edit(previous, "summary.json", mutate)
    _blocked(previous)


@pytest.mark.parametrize("filename,fields", [
    (_RISKS, {"fix_status": "https://private"}),
    (_RISKS, {"candidate_version": "1.0", "fix_status": "candidate"}),
    (_RISKS, {"candidate_version": "https://private", "fix_status": "candidate"}),
    (_RISKS, {"candidate_version": None, "fix_status": "candidate"}),
    (_RISKS, {"mitigation_status": "private"}),
    (_RISKS, {"advisory": "TEST-2"}),
    (_RISKS, {"purl": "pkg:pypi/demo@1.1"}),
    ("findings.json", {"fingerprint": "0" * 64}),
    ("findings.json", {"component_refs": []}),
    ("findings.json", {"severity": "private"}),
])
def test_updated_hash_alone_cannot_validate_wrong_evidence(previous, filename, fields):
    _edit(previous, filename, lambda data: data[0].update(fields))
    _blocked(previous)


@pytest.mark.parametrize("probability", [True, 1.1, -0.5, None, "private"])
def test_invalid_scores_cannot_affect_priorities(previous, probability):
    _edit(previous, "summary.json", lambda data: data.update(risk={"coverage": "complete_for_findings"}))
    _edit(previous, "findings.json", lambda rows: rows[0].update(
        risk={"kev": {"status": "listed"}, "epss": {"status": "scored", "max_probability": probability}}))
    _blocked(previous)


@pytest.mark.parametrize("suffix", [b'"x":1,"x":1', b'"x":NaN', b'"x":Infinity', b'"x":1e999',
                                    b'"x":' + b"[" * 70 + b"]" * 70])
def test_strict_json_even_in_unprojected_metadata(previous, suffix):
    path = previous / "summary.json"
    path.write_bytes(path.read_bytes().rstrip()[:-1] + b"," + suffix + b"}")
    _blocked(previous)


def test_drift_during_join_discards_entire_service(previous, monkeypatch):
    original = watch._load

    def changed(*args, **kwargs):
        state = original(*args, **kwargs)
        path = previous / "project-0001/sbom.json"
        path.write_bytes(path.read_bytes() + b"\n")
        return state

    monkeypatch.setattr(watch, "_load", changed)
    budget = Budget()
    _blocked(previous, budget)
    assert budget.bytes_read and not budget.occurrences and not budget.projects


@pytest.mark.parametrize("name", ["summary.json", "findings.json", _RISKS, "project-0001/sbom.json"])
def test_reject_hardlinked_inputs(previous, name, monkeypatch):
    original = Path.lstat

    def linked(path, *args, **kwargs):
        if path == previous / name:
            return SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0, st_nlink=2)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", linked)
    _blocked(previous)


def test_reject_directory_redirect_before_open(previous, monkeypatch):
    original = Path.lstat

    def linked(path, *args, **kwargs):
        if path == previous / "project-0001":
            return SimpleNamespace(st_mode=stat.S_IFLNK, st_file_attributes=0)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", linked)
    _blocked(previous)


def test_limits_across_services_and_single_read(previous, monkeypatch):
    _blocked(previous, Budget(projects=5_000))
    _blocked(previous, Budget(occurrences=20_000))
    budget = Budget()
    load_service(previous, "first", budget)
    monkeypatch.setattr(fleet_sources, "_MAX_BYTES", budget.bytes_read * 2 - 1)
    _blocked(previous, budget)
    assert budget.occurrences == budget.projects == 1
    monkeypatch.setattr(fleet_sources, "_MAX_FILE", (previous / "summary.json").stat().st_size - 1)
    empty = Budget()
    _blocked(previous, empty)
    assert not empty.bytes_read
