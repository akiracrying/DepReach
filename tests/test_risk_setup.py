"""Use offline fixtures and intercepted action steps for both risk feeds."""
import json
from datetime import datetime, timezone

import pytest
import yaml

from scripts import ci, ci_setup, risk, watch
from tests.test_action import runner, run_step
from tests.test_ci import advisory, write
from tests.test_ci_autofix import python_project
from tests.test_ci_setup import GH, GL


OPTIONS = ["--fetch-kev", "--fetch-epss", "--fail-on-kev", "--risk-max-age-days", "7"]


def test_generated_kev_gate_stays_out_of_draft_job(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("requests.Session.request", lambda *a, **k: pytest.fail("No network"))
    root = python_project(tmp_path)
    assert ci_setup.main([str(root), *GH, "--autofix", "--daily", "--new-only", *OPTIONS]) == 0
    scan, update = list(yaml.safe_load_all(capsys.readouterr().out))
    for step in scan["jobs"]["scan"]["steps"][-2:]:
        assert step["with"]["fail-on-kev"] == "true"
        assert step["with"]["fetch-kev"] == step["with"]["fetch-epss"] == "true"
        assert step["with"]["risk-max-age-days"] == "7"
    inputs = update["jobs"]["propose"]["steps"][-1]["with"]
    assert inputs["fetch-kev"] == inputs["fetch-epss"] == "true"
    assert inputs["risk-max-age-days"] == "7" and "fail-on-kev" not in inputs
    assert ci_setup.main([str(root), *GL, *OPTIONS]) == 0
    flow = yaml.safe_load(capsys.readouterr().out)
    assert flow["depreach-review"]["script"][0].endswith(" ".join(OPTIONS) + "\n")


@pytest.mark.parametrize("extra", [
    ["--fail-on-kev"], ["--risk-max-age-days", "-1"], ["--risk-max-age-days", "3651"],
    ["--risk-max-age-days", "$HOME"], ["--risk-max-age-days", "1.5"]
])
def test_bad_risk_options_rejected_before_generating_jobs(tmp_path, extra):
    for platform in (GH, GL):
        with pytest.raises(SystemExit) as exc:
            ci_setup.main([str(tmp_path), *platform, *extra, "--write"])
        assert exc.value.code == 2 and not list(tmp_path.iterdir())


@pytest.mark.parametrize("config", [
    {"FAIL_ON_KEV": "true"}, {"FETCH_KEV": "True"}, {"EPSS": "relative.csv"},
    {"EPSS": "@external", "FETCH_EPSS": "true"}, {"KEV": "@workspace"}, {"RISK_MAX_AGE_DAYS": "9999"},
    {"RISK_MAX_AGE_DAYS": "-1"}, {"KEV": "@external", "FETCH_KEV": "true"},
])
def test_action_rejects_conflicting_or_untrusted_inputs(runner, monkeypatch, config):
    paths = {"@external": str(runner.parent / "trusted"), "@workspace": str(runner / "file.json")}
    for key, value in config.items():
        monkeypatch.setenv(key, paths.get(value, value))
    with pytest.raises(SystemExit):
        run_step(monkeypatch)


def test_scanner_forwards_explicit_remote_risk_options_even_with_saved_advisories(runner, monkeypatch):
    for key in ("FETCH_KEV", "FETCH_EPSS", "FAIL_ON_KEV"):
        monkeypatch.setenv(key, "true")
    monkeypatch.setenv("ADVISORIES", str(runner.parent / "db.json"))
    monkeypatch.setenv("RISK_MAX_AGE_DAYS", "7")
    args, _ = run_step(monkeypatch)
    assert set(OPTIONS) <= set(args) and "--offline" not in args


def test_offline_action_kev_alias_blocks_apply_without_disclosing_feed_contents(runner, monkeypatch):
    now = datetime.now(timezone.utc).date().isoformat()
    (runner / "requirements.txt").write_bytes(b"demo==1.0\n")
    db = write(runner.parent / "db.json", [advisory()])
    kev = write(runner.parent / "known.json", {
        "catalogVersion": now.replace("-", "."), "dateReleased": now + "T12:00:00Z", "count": 1,
        "vulnerabilities": [
            {"cveID": "CVE-2000-0001", "dateAdded": now, "vendorProject": "local-private-data", "product": "Demo",
             "vulnerabilityName": "Offline", "shortDescription": "Synthetic", "requiredAction": "Update", "dueDate": now},
        ]})
    monkeypatch.setenv("ADVISORIES", str(db))
    monkeypatch.setenv("KEV", str(kev))
    monkeypatch.setenv("FAIL_ON_KEV", "true")
    monkeypatch.setattr("requests.Session.request", lambda *a, **k: pytest.fail("No network"))
    args, outputs = run_step(monkeypatch, real_scan=True)
    assert "--offline" in args and outputs["status"] == "1"
    with open(outputs["report"] + "/summary.json", encoding="utf-8") as file:
        summary = json.load(file)
    assert summary["risk"]["kev_findings"] == 1 and summary["risk"]["triggered"]
    assert not summary["policy"]["triggered"]
    assert "local-private-data" not in str(summary)
    assert "CISA KEV" in risk.markdown(summary)[3]


@pytest.mark.parametrize("command", [ci.main, watch.main])
@pytest.mark.parametrize("params", [
    ["--offline", "--fetch-kev"], ["--offline", "--fetch-epss"], ["--fetch-kev", "--kev", "local"],
    ["--fetch-epss", "--epss", "local"],
])
def test_offline_and_dual_sources_are_rejected(tmp_path, command, params):
    with pytest.raises(SystemExit) as exc:
        command([str(tmp_path), "-o", str(tmp_path / "out"), *params])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


def test_ties_keep_percentile_of_selected_cve_and_ignore_non_identifiers():
    first = "CVE-2025-0001"
    second = "CVE-2025-0002"
    scores = risk.Signals({}, {second: "2025-11-02"}, {first: (.5, .82), second: (.5, .99)}, 14)
    result = scores.evidence({"cve": second.lower(),
                              "aliases": [first, second, first, "GHSA-ex", first + "\n", "prefix" + second]})
    assert result["cves"] == [first, second]
    assert result["epss"] == {"status": "scored", "max_probability": 0.5, "percentile": .82,
                              "scored": 2, "cve": first}
    assert result["kev"]["matches"] == [{"cve": second, "date_added": "2025-11-02"}]
