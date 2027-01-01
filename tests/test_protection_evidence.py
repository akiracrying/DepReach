from datetime import datetime, timezone
from hashlib import sha256
import json

import pytest

from scripts import ci, temporary_protection as api, temporary_protection_demo as fixture
from tests.test_temporary_protection import RULE, SOURCE


def _write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _read(path):
    return json.loads(path.read_bytes())


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


def _example(tmp_path, upstream="no_fix_available", *, block=True):
    root = tmp_path / "app"
    for folder in ("web", "worker"):
        service = root / folder
        service.mkdir(parents=True)
        (service / "pyproject.toml").write_bytes(fixture.PROJECT)
        (service / "uv.lock").write_bytes(fixture._lock(fixture.OLD))
    (root / "web/audio.py").write_bytes(SOURCE)
    rule = _write(tmp_path / "rule.json", dict(RULE, source="web/audio.py", advisory=fixture.ADVISORY))
    db = tmp_path / "snapshot.json"
    db.write_bytes(fixture.SNAPSHOT)
    purl = "pkg:pypi/fictional-preview@1.0.0"
    policy = _write(tmp_path / "policy.json", {"schema_version": 1, "mitigations": [
        dict(purl=purl, advisory=fixture.ADVISORY, owner=RULE["owner"], review_by=RULE["review_by"],
             reference="https://example.org/demo", upstream=upstream, measures=["Review the byte limit."])]})
    report = tmp_path / "report"
    options = ["--fail-on", "any"] if block else []
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--mitigations", str(policy),
                    *options, "-o", str(report)]) == int(block)
    scope = _write(tmp_path / "scope.json", dict(
        scanned_on=datetime.now(timezone.utc).date().isoformat(), summary_sha256=_digest(report / "summary.json"),
        rule_sha256=_digest(rule), project="project-0001", manifest="web/uv.lock", purl=purl,
        component_ref="python:fictional-preview@1.0.0#1", advisory=fixture.ADVISORY))
    return [str(root), "--source", "web/audio.py", "--rule", str(rule), "--choice", "limit_bytes",
            "--risk-report", str(report), "--risk-scope", str(scope)]


@pytest.mark.parametrize("block", [False, True])
def test_preview_matches_one_of_two_real_offline_projects(tmp_path, capsys, block):
    args = _example(tmp_path, block=block)
    capsys.readouterr()
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert api.main(args[:-4]) == 0
    expected = capsys.readouterr().out
    assert api.main(args) == 0
    assert capsys.readouterr().out == expected
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert _read(tmp_path / "report/project-0001/open-risks.json")[0]["status"] == "open"


@pytest.mark.parametrize("upstream", ["unknown", "fix_available"])
def test_no_fix_must_be_explicit(tmp_path, capsys, upstream):
    args = _example(tmp_path, upstream)
    capsys.readouterr()
    assert api.main(args) == 1
    output = capsys.readouterr()
    assert not output.out
    assert ("unknown" in output.err) == (upstream == "unknown")


@pytest.mark.parametrize("change", [
    {"project": "project-0002"}, {"manifest": "worker/uv.lock"},
    {"project": "project-0002", "manifest": "worker/uv.lock"},
    {"component_ref": "python:fictional-preview@1.0.0#2"}, {"advisory": "DEMO-OTHER"},
    {"purl": "pkg:pypi/fictional-preview@1.1.0"}, {"summary_sha256": "0" * 64},
    {"rule_sha256": "0" * 64}, {"scanned_on": "2000-01-01"}, {"extra": "private"},
])
def test_host_scope_is_exact(tmp_path, capsys, change):
    args = _example(tmp_path)
    scope = tmp_path / "scope.json"
    _write(scope, {**_read(scope), **change})
    capsys.readouterr()
    assert api.main(args) == 1
    assert not capsys.readouterr().out


@pytest.mark.parametrize("issue", [
    "lock", "manifest", "source", "new_input", "partial", "tampered", "ambiguous", "expired",
    "wrong_owner", "wrong_version", "other_component", "unconfirmed", "fixed_hint", "pending_update",
])
def test_refuse_drift_or_inconsistent_evidence_even_with_new_digest(tmp_path, capsys, issue):
    args = _example(tmp_path)
    report = tmp_path / "report"
    summary_path = report / "summary.json"
    summary = _read(summary_path)
    project = summary["projects"][0]
    risk_file = report / "project-0001/open-risks.json"
    risks = _read(risk_file)
    scope = tmp_path / "scope.json"
    if issue == "lock":
        (tmp_path / "app/worker/uv.lock").write_bytes(fixture._lock(fixture.FIXED))
    elif issue == "manifest":
        (tmp_path / "app/web/pyproject.toml").write_bytes(fixture.PROJECT + b"\n")
    elif issue == "source":
        (tmp_path / "app/web/audio.py").write_bytes(SOURCE + b"\n")
    elif issue == "new_input":
        (tmp_path / "app/requirements.txt").write_text("extra==1.0.0")
    elif issue == "partial":
        summary["coverage"] = "partial"
    elif issue == "pending_update":
        summary["inventory_precedes_update"] = True
    elif issue == "unconfirmed":
        summary["unconfirmed"] = [{}]
    elif issue == "tampered":
        risk_file.write_text("[]")
    elif issue in ("fixed_hint", "wrong_version"):
        for path in (report / "findings.json", report / "project-0001/findings.json"):
            rows = _read(path)
            if issue == "fixed_hint":
                rows[0]["osv_fix_versions"] = ["1.1.0"]
            else:
                rows[0]["installed_version"] = "1.1.0"
            _write(path, rows)
        summary["findings_sha256"] = _digest(report / "findings.json")
    else:
        if issue == "ambiguous":
            risks.append(risks[0])
        elif issue == "expired":
            risks[0]["mitigation"]["review_by"] = "2001-01-01"
        elif issue == "other_component":
            risks[0]["component_refs"] = ["python:fictional-preview@1.0.0#2"]
        else:
            risks[0]["mitigation"]["owner"] = "another-team"
        project["open_risks_sha256"] = _digest(_write(risk_file, risks))
    _write(scope, dict(_read(scope), summary_sha256=_digest(_write(summary_path, summary))))
    capsys.readouterr()
    assert api.main(args) == 1
    assert not capsys.readouterr().out


def test_evidence_flags_are_paired_read_only_and_external(tmp_path, capsys):
    args = _example(tmp_path)
    capsys.readouterr()
    for command in [args[:-2], args[:-4] + args[-2:], args + args[-2:],
                    args + ["--inverse"], args + ["--candidate-dir", str(tmp_path / "export")]]:
        with pytest.raises(SystemExit) as exc:
            api.main(command)
        assert exc.value.code == 2
    assert not (tmp_path / "export").exists()
    inside = _write(tmp_path / "app/selection.json", _read(tmp_path / "scope.json"))
    assert api.main(args[:-1] + [str(inside)]) == 1
    assert not capsys.readouterr().out
