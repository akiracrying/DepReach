"""Replay autopilot, doctor and the fleet action on an offline mixed repository."""
import json

import pytest

from scripts import ci
from tests.test_autopilot import _AUTO, _drafts, _monitor, _review, _write
from tests.test_ci import read, write
from tests.test_ci_profile import _npm, _python
from tests.test_ci_setup import ACTION, COMMIT
from tests.test_component_setup import MANUAL, UPDATE, _preview, _snapshot
from tests.test_doctor import _check
from tests.test_fleet import offline
from tests.test_fleet_action import _run as _collect, reports
from tests.test_fleet_setup import _expected, _overview
from tests.test_mixed_locks import services


_WATCH = "akiracrying/DepReach/watch@" + COMMIT
_API = "services/api"
_WEB = "services/web"
_PACKAGES = {
    "services/rust": ("crates.io", "demo"),
    "services/php": ("Packagist", "example/demo"),
    "services/ruby": ("RubyGems", "demo"),
    "services/net": ("NuGet", "Demo"),
}


@pytest.fixture
def checkout(tmp_path, monkeypatch, offline):
    root = tmp_path / "private-name"
    root.mkdir()
    monkeypatch.chdir(root)
    write(tmp_path / "alerts.json", [
        {"id": f"TEST-{index}", "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                                               "versions": ["1.2.3"]}]}
        for index, (ecosystem, name) in enumerate(_PACKAGES.values(), 1)
    ])
    return root


def _roster(update, profiles, scans, source):
    _drafts(update, profiles, inventories=scans)
    jobs = update["jobs"]
    expected = _expected(profiles.keys() | scans.keys())
    assert jobs.keys() == expected.keys() | {"overview"}
    gate = (f"({MANUAL} || github.event_name == 'schedule') && github.ref_type == 'branch' "
            "&& github.ref_name == github.event.repository.default_branch")
    _overview(jobs["overview"], expected, gate)
    for job_id, (path, _) in expected.items():
        job = jobs[job_id]
        assert job["if"] == gate and "needs" not in job
        assert job["outputs"] == {"artifact": "$" + "{{ steps.scan.outputs.artifact-name }}"}
        step = job["steps"][-1]
        assert step["id"] == "scan" and step["uses"] == ACTION
        assert step["with"].get("source") == source
        if path in scans:
            assert len(job["steps"]) == 2 and "env" not in job
            assert step["with"] == {"scan-directory": path, "fail-on": "never",
                                    **({"source": source} if source else {})}
        else:
            assert step["with"]["project-directory"] == path


@pytest.mark.parametrize("web,osv", [(False, False), (True, False), (True, True)])
def test_autopilot_and_doctor_agree_on_exact_mixed_service_scope(checkout, capsys, web, osv):
    scans = services(checkout)
    _python(checkout / _API)
    drafts = {_API: "unittest"}
    if web:
        _npm(checkout / _WEB)
        drafts[_WEB] = "node"
    before = _snapshot(checkout)
    report = _check(checkout, capsys)
    assert report["offline_scan_ready"]
    assert report["discovery"] == {"status": "ready", "inputs": len(drafts) + 4, "skipped": {}}
    expected = {"pinned_requirements", "cargo", "composer", "bundler", "nuget"}
    assert {p["provider"] for p in report["projects"]} == expected | ({"npm"} if web else set())
    assert report["autofix"] == {
        "profile": "components", "reason": "mixed_component_profiles", "checks": "not_run",
        "profiles": {"unittest": 1, **({"node:test": 1} if web else {})},
        "drafts": len(drafts), "read_only": 4,
    }
    assert _check(checkout, capsys, "--require-autofix", status=3) == {**report, "exit_code": 3}
    assert "services/" not in json.dumps(report) and _snapshot(checkout) == before

    args = [*_AUTO, *(["--source", "osv"] if osv else [])]
    docs, output = _preview(checkout, capsys, args)
    scan, monitor, update = docs
    assert f"{len(drafts)} eligible for drafts, 4 scan-only" in output.err
    assert ("api.osv.dev" in output.err) is osv
    if osv:
        default, _ = _preview(checkout, capsys, _AUTO)
        # The optional OSV setting changes the data source and the Go event list only.
        for workflow in default:
            for job in workflow["jobs"].values():
                for step in job["steps"]:
                    if step.get("uses") in {ACTION, _WATCH}:
                        step["with"]["source"] = "osv"
                        if step["uses"] == _WATCH:
                            step["with"]["fail-on-event"] += ",go_import_match"
        assert docs == default
    else:
        _review(scan, "high", node=web)
        _monitor(monitor, "high")
    _roster(update, drafts, scans, "osv" if osv else None)
    _write(checkout, capsys, args, docs)


@pytest.mark.parametrize("service", [*_PACKAGES, "ambiguous-project"])
def test_invalid_or_ambiguous_service_suppresses_every_draft_job(checkout, capsys, service):
    scans = services(checkout)
    _python(checkout / _API)
    _npm(checkout / _WEB)
    if service == "ambiguous-project":
        # A second .NET project beside one valid lock leaves inventory readable
        # but prevents proving which independent projects should get jobs.
        (checkout / "services/net/Second.fsproj").write_bytes(b"<Project />")
        report = _check(checkout, capsys, "--require-autofix", status=3)
        assert report["offline_scan_ready"] and report["discovery"]["inputs"] == 6
    else:
        (checkout / service / scans[service]).write_bytes(b"\xffprivate-secret")
        report = _check(checkout, capsys, "--require-autofix", status=4)
        assert not report["offline_scan_ready"]
    assert report["autofix"]["profile"] is None
    docs, output = _preview(checkout, capsys, _AUTO)
    review, watch = docs
    _review(review, "high")
    _monitor(watch, "high")
    assert "private-secret" not in output.out + output.err
    assert "github-draft" not in output.out and "scan-directory" not in output.out
    _write(checkout, capsys, _AUTO, docs)
    assert not (checkout / UPDATE).exists()


@pytest.mark.parametrize("missing", [None, "services/net"])
def test_generated_fleet_roster_uses_real_offline_lock_reports(checkout, capsys, reports, monkeypatch, missing):
    scans = services(checkout)
    _python(checkout / _API)
    _npm(checkout / _WEB)
    (_, _, update), _ = _preview(checkout, capsys, _AUTO)
    jobs = update["jobs"]
    labels = json.loads(jobs["overview"]["steps"][-1]["with"]["services"])
    before = _snapshot(checkout)
    # Recreate only the artifact handoff. No draft submission or tool installation.
    rows = {}
    for key, (path, label) in _expected([_API, _WEB, *scans]).items():
        inputs = jobs[key]["steps"][-1]["with"]
        assert inputs.get("scan-directory", inputs.get("project-directory")) == path
        if path == missing:
            continue
        out = reports / label
        assert ci.main([str(checkout / path), "--offline", "--advisories", str(checkout.parent / "alerts.json"),
                        "--fail-on", inputs["fail-on"], "-o", str(out)]) == 0
        summary = read(out / "summary.json")
        assert summary["findings"] == int(path in scans) and not summary["applied"]
        rows[label] = summary["findings"]
    data = _collect(reports, monkeypatch, labels, 4 if missing else 0)
    assert data["counts"]["services"] == 6 and data["counts"]["available"] == len(rows)
    assert data["counts"]["findings"] == sum(rows.values())
    assert {s["name"]: s["findings"] for s in data["services"] if s["status"] != "unavailable"} == rows
    if missing:
        unavailable, = [s for s in data["services"] if s["status"] == "unavailable"]
        assert unavailable["name"].startswith("net-") and unavailable["reasons"] == ["missing_service_report"]
    assert _snapshot(checkout) == before
