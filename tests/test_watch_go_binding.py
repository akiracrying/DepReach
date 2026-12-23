"""Recompute the saved intersection before consulting the next advisory source."""
import hashlib

import pytest

from scripts import watch
from tests import test_ci_go_list as go
from tests.test_ci import read, write
from tests.test_ci_go_list import offline as offline
from tests.test_ci_go_scope import _KEY, _OTHER, _scoped
from tests.test_watch_go_scope import _start


def _replace(previous, row):
    findings = previous / "findings.json"
    write(findings, [row])
    summary = previous / "summary.json"
    data = read(summary)
    data["findings_sha256"] = hashlib.sha256(findings.read_bytes()).hexdigest()
    write(summary, data)


@pytest.mark.parametrize("change", [
    {"imported_refs": []}, {"status": "not_in_export"}, {"affected_packages": [_OTHER]},
    {"complete": 1}, {"runtime_proven": 0}, {"calls_evaluated": True}, {"extra": "value"},
    {"platform_restricted": "true"}, {"reasons": ["go_build_export_incomplete"], "complete": False},
    {"affected_packages": [go._CODEC, go._CODEC]}, {"affected_packages": [go._CODEC, "example.org/leaves"]},
    {"affected_packages": [go._CODEC, "example.org/leaf/unused.go"]},
    {"affected_packages": [go._CODEC] + [f"example.org/leaf/z{x:03d}" + "a" * 170 for x in range(100)]},
    {"affected_packages": [go._CODEC] + [f"example.org/leaf/z{x:03d}" for x in range(128)]},
])
def test_rehashed_but_inconsistent_import_evidence_stops_before_provider(tmp_path, monkeypatch, change):
    previous, row = _start(tmp_path, _scoped(go._CODEC))
    row[_KEY].update(change)
    _replace(previous, row)
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("contacted source"))
    out = tmp_path / "rejected"
    assert watch.main([str(previous), "--source", "osv", "-o", str(out)]) == 4
    state = read(out / "watch.json")
    assert state["error"]["stage"] == "previous_report" and not state["events"]


@pytest.mark.parametrize("mode", ["repeat", "change", "missing", "legacy"])
def test_use_checked_graph_and_scope_only_and_never_serialize_private_count(tmp_path, mode):
    previous, row = _start(tmp_path, _scoped(_OTHER if mode == "change" else go._CODEC))
    row["go_import_count"] = 1 if mode == "change" else 0
    row["dependency_paths"] = []
    if mode == "legacy":
        del row[_KEY]
    _replace(previous, row)
    assert "go_import_count" not in watch._load(previous)[0]["findings"][0]
    db = write(tmp_path / "next.json", [] if mode == "missing" else [_scoped(go._CODEC)])
    out = tmp_path / "out"
    assert watch.main([str(previous), "--offline", "--advisories", str(db), "--fail-on-event",
                       "go_import_match", "-o", str(out)]) == int(mode == "change")
    for artifact in out.rglob("*"):
        if artifact.is_file():
            assert b"go_import_count" not in artifact.read_bytes(), artifact
