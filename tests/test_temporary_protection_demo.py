from hashlib import sha256
import json
from pathlib import Path

import pytest

from scripts import temporary_protection_demo as demo


def _read(path):
    return json.loads(path.read_bytes())


def test_complete_offline_rehearsal(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls allowed")

    monkeypatch.setattr("requests.Session.request", forbidden)
    out = tmp_path / "report"
    assert demo.main(["--output", str(out)]) == 0
    assert "Risk open" in capsys.readouterr().out
    record = _read(out / "result.json")
    for name, digest in record["evidence_sha256"].items():
        assert sha256((out / name).read_bytes()).hexdigest() == digest
    assert "fixed/project-0002/sbom.json" in record["evidence_sha256"]
    assert record["owner"] and record["deadline"] and record["advisory"] == "DEMO-PREVIEW-1"
    assert record["original_sha256"] == record["restored_sha256"] == sha256(demo.ORIGINAL.encode()).hexdigest()
    assert record["protected_sha256"] == sha256(demo.PROTECTED.encode()).hexdigest()
    assert record["tests_sha256"] == sha256(demo.CHECKS.encode()).hexdigest()
    assert _read(out / "protection.json")["protected"] == record["protected"]
    for phase, count in (("before", 2), ("protected", 2), ("mixed", 1), ("fixed", 0)):
        summary = _read(out / phase / "summary.json")
        assert summary["findings"] == count and summary["projects_scanned"] == 2
        assert summary["coverage"] == "complete_for_inputs"
        assert summary["exit_code"] == record[phase]["exit_code"] == int(count > 0)
        assert [row["manifest"] for row in record[phase]["copies"]] == ["web/uv.lock", "worker/uv.lock"]
    for service in ("web", "worker"):
        assert record["before"]["checks"][service] == {"original": True, "regression": False}
        passed = {"original": True, "regression": True}
        assert record["protected"]["checks"][service] == record["fixed"]["checks_without_protection"][service] == passed
    assert record["protected"]["risk"] == "open"
    assert record["mixed"]["removal_allowed"] is False
    assert not demo._eligible(record["mixed"])
    assert "+    if len(document) > 1024:" in (out / "protect.diff").read_text()
    assert "-    if len(document) > 1024:" in (out / "remove.diff").read_text()
    assert demo.main(["--output", str(out)]) == 1
    assert _read(out / "result.json") == record


@pytest.mark.parametrize("extra", [
    {"limit": 1024.0}, {"limit": 5000}, {"restriction": "other"}, {"path": "preview.py"},
    {"command": "ignored"}, {"python": "pass"},
])
def test_recorded_choice_has_no_free_form_fields(extra):
    with pytest.raises(demo.Withheld):
        demo._select({**demo.CHOICE, **extra})


@pytest.mark.parametrize("problem", [
    "drift", "remaining", "missing", "partial", "tampered", "tests", "regression", "history",
])
def test_failed_removal_never_emits_diff(tmp_path, monkeypatch, problem):
    out = tmp_path / "report"
    original = demo.ci.main

    def scan(args):
        root = Path(args[0])
        phase = Path(args[args.index("-o") + 1])
        out = phase.parent
        if phase.name != "fixed":
            return original(args)
        if problem == "remaining":
            (root / "worker/uv.lock").write_bytes(demo._lock(demo.OLD))
        code = original(args)
        if problem == "drift":
            (root / "preview.py").write_text("raise SystemExit(99)")
        if problem == "history":
            (out / "protection.json").write_text("{}")
        if problem == "missing":
            (out / "fixed/project-0002/sbom.json").unlink()
        if problem == "partial":
            path = out / "fixed/summary.json"
            summary = _read(path)
            summary["coverage"] = "partial"
            path.write_text(json.dumps(summary))
        if problem == "tampered":
            (out / "fixed/project-0001/sbom.json").write_text("{}")
        return code

    monkeypatch.setattr(demo.ci, "main", scan)
    if problem == "tests":
        monkeypatch.setitem(demo.DOUBLES, demo.FIXED, "def render(data): return None\n")
    if problem == "regression":
        monkeypatch.setitem(demo.DOUBLES, demo.FIXED, demo.DOUBLES[demo.OLD])
    assert demo.main(["--output", str(out)]) == 1
    assert not out.exists()


def test_protected_sbom_changed_during_mixed_scan(tmp_path, monkeypatch):
    original = demo.ci.main
    changed = []

    def scan(args):
        code = original(args)
        phase = Path(args[args.index("-o") + 1])
        if phase.name == "mixed":
            path = phase.parent / "protected/project-0002/sbom.json"
            assert _read(path)["components"]
            path.write_text('{"components": []}')
            changed.append(path)
        return code

    monkeypatch.setattr(demo.ci, "main", scan)
    assert demo.main(["--output", str(tmp_path / "report")]) == 1
    assert changed and not list(tmp_path.iterdir())


def test_failed_removal_write_publishes_nothing(tmp_path, monkeypatch):
    original = Path.write_bytes
    attempted = []

    def write(path, data):
        if path.name == "remove.diff":
            attempted.append(path)
            raise OSError("injected removal write failure")
        return original(path, data)

    monkeypatch.setattr(Path, "write_bytes", write)
    assert demo.main(["--output", str(tmp_path / "report")]) == 1
    assert attempted and not list(tmp_path.iterdir())


def test_final_write_cannot_change_verified_scan(tmp_path, monkeypatch):
    original = Path.write_bytes

    def write(path, data):
        result = original(path, data)
        if path.name == "remove.diff":
            (path.parent / "fixed/summary.json").write_text("{}")
        return result

    monkeypatch.setattr(Path, "write_bytes", write)
    assert demo.main(["--output", str(tmp_path / "report")]) == 1
    assert not list(tmp_path.iterdir())


def test_empty_destination_created_during_publication_is_preserved(tmp_path, monkeypatch):
    original = demo._publish
    out = tmp_path / "report"

    def race(staged, destination):
        destination.mkdir()
        original(staged, destination)

    monkeypatch.setattr(demo, "_publish", race)
    assert demo.main(["--output", str(out)]) == 1
    assert list(tmp_path.iterdir()) == [out] and not list(out.iterdir())
