"""Recheck the content of saved observations even when both copies agree."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, watch
from tests.test_ci import read, write
from tests.test_ci_opam_build import _prepare
from tests.test_fleet import offline
from tests.test_watch import previous


pytestmark = pytest.mark.usefixtures("offline")
_REFERENCE = "https://example.invalid/advisories/café"
_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.fixture
def opam(tmp_path):
    argv = _prepare(tmp_path)
    snapshot = Path(argv[3])
    records = read(snapshot)
    records[0].update(severity=[{"type": "CVSS_V3", "score": _VECTOR}],
                      references=[{"url": _REFERENCE}, {"url": _REFERENCE}])
    write(snapshot, records)
    assert ci.main(argv) == 1
    return Path(argv[-1])


def _replace_both(report, row):
    summary = read(report / "summary.json")
    project, = summary["projects"]
    findings = write(report / "findings.json", [row])
    write(report / project["artifacts"] / "findings.json", [row])
    summary["findings_sha256"] = hashlib.sha256(findings.read_bytes()).hexdigest()
    write(report / "summary.json", summary)


def _reject(report, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("A malformed observation must stop the recheck before opening any provider")

    monkeypatch.setattr(watch, "Advisories", forbidden)
    output = report.parent / "rejected"
    capsys.readouterr()
    code = watch.main([str(report), "--offline", "--advisories", str(report.parent / "snapshot.json"),
                       "-o", str(output)])
    result = read(output / "watch.json")
    assert code == result["exit_code"] == 4
    assert result["error"]["stage"] == "previous_report" and result["events"] == []
    assert not (output / "findings.json").exists()
    captured = capsys.readouterr()
    public = captured.out + captured.err + (output / "watch.json").read_text(encoding="utf-8")
    assert not any(token in public for token in ("HUGE", "ocaml", "private-observation", "TEST-opam"))


@pytest.mark.parametrize("key,value", [
    ("severity", "HUGE"), ("score", 12), ("references", [4]), ("analyzer_version", "ocaml"),
    ("analyzer_version", "python-static-v4.11-extra"), ("source", "vdb"),
    ("is_reachable", False), ("runtime_proven", True),
])
def test_consistent_invalid_opam_observation_blocks_lookup(opam, key, value, monkeypatch, capsys):
    row, = read(opam / "findings.json")
    fields = row["reachability"] if key in ("analyzer_version", "is_reachable", "runtime_proven") else row
    fields[key] = value
    _replace_both(opam, row)
    _reject(opam, monkeypatch, capsys)


def test_invalid_pypi_observation_blocks_lookup(previous, monkeypatch, capsys):
    row, = read(previous / "findings.json")
    row["severity"] = "private-observation"
    _replace_both(previous, row)
    _reject(previous, monkeypatch, capsys)


@pytest.mark.parametrize("historical", [None, "python-static-v4.11", "python-static-v4"])
def test_inventory_observations_survive_repeated_watch(opam, historical):
    row, = read(opam / "findings.json")
    assert row["reachability"] == {
        "status": "unsupported", "is_reachable": None, "paths": [], "reasons": ["inventory_only"],
        "analyzer_version": "inventory-only-v1",
    }
    assert row["severity"] == "CRITICAL" and row["score"] == 9.8 and row["references"] == [_REFERENCE]
    if historical:
        _replace_both(opam, dict(row, reachability=dict(row["reachability"], analyzer_version=historical)))
    current = opam
    for name in ("first", "second"):
        output = opam.parent / name
        assert watch.main([str(current), "--offline", "--advisories", str(opam.parent / "snapshot.json"),
                           "-o", str(output)]) == 0
        assert read(output / "watch.json")["events"] == []
        assert read(output / "findings.json") == [row]
        current = output
