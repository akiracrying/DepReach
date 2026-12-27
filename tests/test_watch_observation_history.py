"""Replay old and new advisory observations without consulting a real database."""
import hashlib

import pytest

from scripts import ci, watch
from tests.test_fleet import offline
from tests.test_watch import advisory, previous, read, recheck, write


pytestmark = pytest.mark.usefixtures("offline")


def _deny_provider(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No provider may see unvalidated history")

    monkeypatch.setattr(watch, "Advisories", forbidden)


def test_partial_digest_removal_cannot_select_legacy_mode(previous, monkeypatch):
    summary = read(previous / "summary.json")
    del summary["findings_sha256"]
    write(previous / "summary.json", summary)
    _deny_provider(monkeypatch)
    _, state = recheck(previous, [], code=4)
    assert state["error"]["stage"] == "previous_report"


@pytest.mark.parametrize("mode", ["snapshot", "network", "local", None])
def test_vdb_relabeling_cannot_reuse_osv_evidence(previous, monkeypatch, mode):
    summary = read(previous / "summary.json")
    summary["advisories"] = {"source": "vdb", "mode": mode}
    row, = read(previous / "findings.json")
    row.update(source="vdb", severity="NONE", score="4.00")
    if mode != "local":
        row.pop("source_records")
        row.pop("osv_fix_versions")
    write(previous / "project-0001/findings.json", [row])
    top = write(previous / "findings.json", [row])
    summary["findings_sha256"] = hashlib.sha256(top.read_bytes()).hexdigest()
    write(previous / "summary.json", summary)
    _deny_provider(monkeypatch)
    _, state = recheck(previous, [], code=4)
    assert state["error"]["stage"] == "previous_report"


@pytest.mark.parametrize("invalid", ["HIGHER", "", None, 4, ["HIGH"], "low"])
def test_unconfirmed_observations_cannot_inject_invalid_priorities(previous, monkeypatch, invalid):
    report, _ = recheck(previous, [])
    summary = read(report / "summary.json")
    summary["unconfirmed"][0]["severity"] = invalid
    write(report / "summary.json", summary)
    _deny_provider(monkeypatch)
    _, state = recheck(report, [advisory()], "second", code=4)
    assert state["error"]["stage"] == "previous_report" and not state["events"]


def test_minimal_unconfirmed_risk_with_no_level_stays_open(previous):
    report, _ = recheck(previous, [])
    summary = read(report / "summary.json")
    del summary["unconfirmed"][0]["severity"]
    write(report / "summary.json", summary)
    current, state = recheck(report, [], "second")
    assert state["unconfirmed"] == 1 and not state["events"]
    pending, = read(current / "summary.json")["unconfirmed"]
    assert "severity" not in pending


def test_mixed_inventory_versions_in_one_run_do_not_represent_one_scan(previous, monkeypatch):
    report, _ = recheck(previous, [advisory(), advisory("TEST-extra")])
    summary = read(report / "summary.json")
    rows = read(report / "findings.json")
    assert len(rows) == 2
    rows[1]["reachability"]["analyzer_version"] = "python-static-v4.10"
    write(report / "project-0001/findings.json", rows)
    top = write(report / "findings.json", rows)
    summary["findings_sha256"] = hashlib.sha256(top.read_bytes()).hexdigest()
    write(report / "summary.json", summary)
    _deny_provider(monkeypatch)
    _, state = recheck(report, [], "second", code=4)
    assert state["error"]["stage"] == "previous_report"


@pytest.mark.parametrize("level,score", [
    (None, None), ("NONE", 0), ("medium", "4.3"), ("HIGH", 8.1),
    ("HIGH", "8.10"), ("MEDIUM", "4.00"), ("CRITICAL", "10.0000"),
])
def test_vdb_metrics_keep_their_own_shape_across_rechecks(tmp_path, monkeypatch, level, score):
    from scripts import composition_analysis as vdb
    from scripts.fleet_sources import Budget, load_service

    calls = []

    def records(purl, *, with_data):
        assert with_data
        calls.append(purl)
        cna = {"metrics": [{"cvssV3_1": {"baseSeverity": level, "baseScore": score}}],
               "references": [{"url": "http://example.invalid/a"}, {"url": "http://example.invalid/a"}]}
        return [{"cve_id": "CVE-2099-0112", "source_data": {"containers": {"cna": cna}}}]

    monkeypatch.setattr(vdb, "search_by_any", records)
    monkeypatch.setattr(vdb, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr("scripts.update_db.snapshot_time", lambda: None)
    source = tmp_path / "source"
    source.mkdir()
    (source / "requirements.txt").write_text("demo==1.0\n", encoding="utf-8")
    first = tmp_path / "first"
    assert ci.main([str(source), "--offline", "--source", "vdb", "-o", str(first)]) == 0
    current = tmp_path / "second"
    assert watch.main([str(first), "--offline", "--source", "vdb", "-o", str(current)]) == 0
    assert calls == ["pkg:pypi/demo@1.0"] * 2
    row, = read(current / "findings.json")
    assert (row["severity"], row["score"]) == (level, score)
    assert row["references"] == ["http://example.invalid/a"] * 2
    assert read(current / "watch.json")["events"] == []
    for folder in (first, current):
        _, occurrences = load_service(folder, "service", Budget())
        occurrence, = occurrences
        assert occurrence["severity"] == (level.upper() if level and level != "NONE" else "UNKNOWN")
    # A *fresh* observation can come from another provider.
    new, _ = recheck(current, [advisory("CVE-2099-0112")], "osv")
    assert watch._load(new)[0]["summary"]["advisories"]["source"] == "osv"
