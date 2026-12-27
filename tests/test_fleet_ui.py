"""Make local CI artifacts for the offline browser contract and service status checks."""
import sys
from pathlib import Path

import pytest

from scripts import fleet, watch
from scripts.fleet_sources import Budget, load_service
from tests.test_ci import read, write
from tests.test_ci_risk import _dist, _epss, _kev
from tests.test_fleet import _ci, _record, _withdraw


def fixture(root):
    reports = root / "reports"
    reports.mkdir(parents=True)
    _withdraw(reports)
    _ci(reports / "payments", [_record("HIGH")], nested=True,
        flags=["--kev", str(_kev(root)), "--epss", str(_epss(root))])
    _ci(reports / "search", [_record("LOW", "TEST-2")], multiple=True)
    _ci(reports / "inventory", [_record("CRITICAL")], version="1.0.1")
    (reports / "shipping").mkdir()
    assert fleet.main([str(reports), "--fail-on", "high", "-o", str(root / "output")]) == 4
    empty = root / "empty"
    empty.mkdir()
    _ci(empty / "billing", [])
    assert fleet.main([str(empty), "--require-complete", "-o", str(root / "clean")]) == 0


def test_service_statuses_do_not_hide_current_groups(tmp_path):
    fixture(tmp_path)
    report = read(tmp_path / "output/fleet.json")
    assert report["counts"] == {"services": 5, "available": 4, "partial": 1, "unavailable": 1,
                                "projects": 5, "findings": 4, "unconfirmed": 1,
                                "groups": 3, "kev": 1, "critical": 1}
    assert [g["severity"] for g in report["groups"]] == ["HIGH", "CRITICAL", "LOW"]
    assert report["policy"]["triggered"] is True
    assert read(tmp_path / "clean/fleet.json")["status"] == "scanned"


@pytest.mark.parametrize("strict", [False, True])
def test_repeated_watch_preserves_pre_change_inventory_warning(tmp_path, strict):
    reports = tmp_path / "runs"
    reports.mkdir()
    record = _record()
    record["affected"][0]["ranges"][0]["events"].append({"fixed": "1.1.0"})
    db = write(tmp_path / "known.json", [record])
    releases = write(tmp_path / "updates.json", [
        {"name": "demo", "version": "1.1.0", "dist": _dist("demo", "1.1.0")}])
    previous = _ci(reports / "initial", [record], flags=["--npm-releases", str(releases), "--apply"])
    flags = ["--require-complete"] if strict else []
    for name in ("first", "second"):
        run = reports / name
        code = watch.main([str(previous), "--offline", "--advisories", str(db), "-o", str(run), *flags])
        assert code == (3 if strict else 0)
        summary = read(run / "summary.json")
        assert summary["inventory_precedes_update"] and not summary["applied"]
        assert summary["coverage"] == "complete_for_inputs" and not summary["unconfirmed"]
        if strict:
            assert summary["event_policy"]["coverage_blocked"]
        for file in ("index.html", "summary.md"):
            assert "predates an applied change" in (run / file).read_text(encoding="utf-8")
        previous = run
    out = tmp_path / "out"
    assert fleet.main([str(reports), "-o", str(out), "--require-complete"]) == 3
    assert all("applied_requires_rescan" in s["reasons"] for s in read(out / "fleet.json")["services"])


def test_verification_and_draft_are_recorded_outcomes_not_new_permissions(tmp_path):
    root = tmp_path / "runs"
    root.mkdir()
    folder = _ci(root / "mail", [_record()])
    summary = read(folder / "summary.json")
    summary.update(verification="passed", delivery={"status": "created", "pull_request": 21,
                                                   "head_sha": "1" * 40, "base_sha": "2" * 40})
    write(folder / "summary.json", summary)
    captured = {}
    service, _ = load_service(folder, "mail", Budget(), capture=captured)
    assert (service["verification"], service["draft"]) == ("passed", "created")
    assert all(data == (folder / path).read_bytes() for path, data in captured.items())
    assert len(captured) == 4
    summary["verification"] = "failed"
    write(folder / "summary.json", summary)
    rejected = {}
    with pytest.raises(ValueError):
        load_service(folder, "mail", Budget(), capture=rejected)
    assert not rejected


@pytest.mark.parametrize("with_sibling", [True, False])
def test_missing_expected_service_even_when_no_directory_was_downloaded(tmp_path, with_sibling):
    root = tmp_path / "runs"
    root.mkdir()
    if with_sibling:
        _ci(root / "frontend", [_record()])
    out = tmp_path / "out"
    assert fleet.main([str(root), "--expect-service", "billing", "-o", str(out)]) == 4
    report = read(out / "fleet.json")
    assert report["counts"]["available"] == int(with_sibling)
    assert report["counts"]["findings"] == int(with_sibling)
    assert report["services"][-1]["reasons"] == ["missing_service_report"]
    assert report["services"][-1]["name"] == "billing"


@pytest.mark.parametrize("second", ("nul", "mail", "MAIL", "api/", "x.", "name\n", "../x"))
def test_invalid_expected_names_fail_before_writing(tmp_path, second):
    with pytest.raises(SystemExit) as stopped:
        fleet.main([str(tmp_path), "--expect-service", "mail", "--expect-service", second, "-o", "ignored"])
    assert stopped.value.code == 2


if __name__ == "__main__":
    fixture(Path(sys.argv[1]))
