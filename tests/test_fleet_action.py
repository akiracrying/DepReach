"""Exercise the composite action offline with actual saved CI and watch reports."""
import json
import os
from pathlib import Path
import subprocess

import pytest
import yaml

from scripts import ci, fleet
from tests.test_ci import read, write
from tests.test_fleet import _ci, _record, _snapshot, _withdraw, offline


_ACTION = Path(__file__).resolve().parents[1] / "fleet" / "action.yml"
_SPEC = yaml.safe_load(_ACTION.read_text(encoding="utf-8"))
_SETUP, _FLEET, _UPLOAD, _FINISH = _SPEC["runs"]["steps"]


def test_fleet_action_exposes_only_the_combined_report():
    assert _SPEC["runs"]["using"] == "composite"
    assert set(_SPEC["inputs"]) == {"reports", "services"}
    assert all(value["required"] for value in _SPEC["inputs"].values())
    assert _SPEC["outputs"]["report-path"]["value"] == "${{ steps.fleet.outputs.report }}"
    assert _SPEC["outputs"]["exit-code"]["value"] == "${{ steps.fleet.outputs.status }}"
    assert _SETUP["uses"] == "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1"
    assert _SETUP["with"] == {"python-version": "3.11", "token": ""}
    assert _FLEET["id"] == "fleet"
    assert _FLEET["env"] == {"REPORTS": "${{ inputs.reports }}", "SERVICES": "${{ inputs.services }}"}
    for step in (_FLEET, _FINISH):
        assert step["working-directory"] == "${{ runner.temp }}" and step["shell"] == "python -I {0}"
        assert "${{" not in step["run"] and "GITHUB_WORKSPACE" not in step["run"]
    assert _UPLOAD["uses"] == "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"
    assert _UPLOAD["if"] == "always() && steps.fleet.outputs.report != ''"
    assert _UPLOAD["with"]["name"] == "${{ steps.fleet.outputs.artifact }}"
    assert _UPLOAD["with"]["if-no-files-found"] == "error"
    assert _UPLOAD["with"]["path"].splitlines() == [
        "${{ steps.fleet.outputs.report }}/" + file for file in ("fleet.json", "summary.md", "index.html")]
    assert _FINISH["if"] == "always() && steps.fleet.outputs.status != ''"
    assert _FINISH["env"] == {"FLEET_STATUS": "${{ steps.fleet.outputs.status }}"}


@pytest.fixture
def reports(tmp_path, monkeypatch, offline):
    temp = tmp_path / "runner temp"
    folder = temp / "depreach-services.1A2b3C4d"
    folder.mkdir(parents=True)
    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    for key, value in {
        "RUNNER_OS": "Linux", "RUNNER_TEMP": temp, "GITHUB_ACTION_PATH": _ACTION.parent,
        "GITHUB_OUTPUT": temp / "outputs", "GITHUB_STEP_SUMMARY": temp / "summary",
        "GITHUB_TOKEN": "private-token", "PYTHONPATH": folder, "PIP_INDEX_URL": "https://private.invalid",
        "REPORTS": folder, "SERVICES": '["api"]',
    }.items():
        monkeypatch.setenv(key, str(value))
    return folder


def _step(step):
    exec(compile(step["run"], "fleet/action.yml", "exec"), {})


def _run(reports, monkeypatch, services, code):
    before = _snapshot(reports)
    calls = []

    def invoke(command, *, cwd, env, **options):
        argv = list(map(str, command))
        assert cwd.parent == reports.parent and cwd.name.startswith("depreach-fleet-")
        assert Path(env["HOME"]) == cwd / "home" and env["PIP_CONFIG_FILE"] == os.devnull
        assert not any(key.startswith("GITHUB_") for key in env)
        assert not {"PIP_INDEX_URL", "PYTHONPATH", "REPORTS", "SERVICES"} & env.keys()
        assert "private-token" not in str(env) and not options.get("shell")
        assert argv[1:3] == ["-I", "-m"]
        calls.append(argv[3])
        if argv[3] == "venv":
            assert argv[4:] == [str(cwd / "venv")] and options["check"]
            return subprocess.CompletedProcess(command, 0)
        assert Path(argv[0]) == cwd / "venv" / "bin" / "python"
        if argv[3] == "pip":
            assert argv[4:] == ["--isolated", "install", str(_ACTION.parents[1])]
            assert env["SETUPTOOLS_SCM_PRETEND_VERSION_FOR_DEPREACH"] == "0.0.0" and options["check"]
            return subprocess.CompletedProcess(command, 0)
        assert argv[3:8] == ["depreach", "fleet", str(reports), "--output", str(cwd / "report")]
        assert argv[8:] == [arg for service in services for arg in ("--expect-service", service)]
        assert options["stdin"] == options["stdout"] == options["stderr"] == subprocess.DEVNULL
        assert "SETUPTOOLS_SCM_PRETEND_VERSION_FOR_DEPREACH" not in env
        return subprocess.CompletedProcess(command, fleet.main(argv[5:]))

    monkeypatch.setenv("SERVICES", json.dumps(services))
    monkeypatch.setattr(subprocess, "run", invoke)
    _step(_FLEET)
    assert calls == ["venv", "pip", "depreach"] and _snapshot(reports) == before
    fields = dict(line.split("=", 1) for line in (reports.parent / "outputs").read_text().splitlines())
    assert fields["status"] == str(code)
    report = Path(fields["report"])
    assert report.parent.parent == reports.parent and report.parent.name == fields["artifact"]
    assert {p.name for p in report.iterdir()} == {"summary.md", "index.html", "fleet.json"}
    summary = (reports.parent / "summary").read_text(encoding="utf-8")
    assert summary == (report / "summary.md").read_text(encoding="utf-8")
    assert summary.startswith("## DepReach fleet") and "private-" not in summary
    monkeypatch.setenv("FLEET_STATUS", fields["status"])
    with pytest.raises(SystemExit) as exc:
        _step(_FINISH)
    assert exc.value.code == code
    data = read(report / "fleet.json")
    assert data["exit_code"] == code and data["policy"]["require_complete"] is False
    return data


@pytest.mark.parametrize("missing", [False, True])
def test_preserves_current_service_when_another_is_missing(reports, monkeypatch, missing):
    api = _ci(reports / "api", [_record()])
    (api / "depreach.py").write_text("raise SystemExit('private-code')", encoding="utf-8")
    (api / "summary.md").write_text("private-input-summary", encoding="utf-8")
    names = ["api", "worker.2"] if missing else ["api"]
    data = _run(reports, monkeypatch, names, 4 if missing else 0)
    assert data["counts"]["available"] == data["counts"]["findings"] == 1
    if missing:
        assert data["services"][1]["reasons"] == ["missing_service_report"]
        assert data["services"][1]["status"] == "unavailable"


def test_all_missing_still_yields_the_expected_services(reports, monkeypatch):
    names = [f"service-{i}" for i in range(8)]
    data = _run(reports, monkeypatch, names, 4)
    assert data["counts"]["unavailable"] == len(names)
    assert [s["name"] for s in data["services"]] == names


def test_invalid_expected_service_never_contributes_its_summary(reports, monkeypatch):
    api = _ci(reports / "api", [_record()])
    (api / "findings.json").write_text("[]", encoding="utf-8")
    (api / "summary.md").write_text("private-input-summary", encoding="utf-8")
    result = _run(reports, monkeypatch, ["api"], 4)
    assert result["services"][0]["reasons"] == ["invalid_service_report"]
    assert result["counts"]["findings"] == 0


def test_partial_watch_report_preserves_the_unconfirmed_finding(reports, monkeypatch):
    _withdraw(reports)
    result = _run(reports, monkeypatch, ["rechecked"], 0)
    assert result["counts"]["partial"] == result["counts"]["unconfirmed"] == 1
    assert result["services"][0]["exit_code"] == 1


@pytest.mark.parametrize("missing", [False, True])
def test_partial_python_inventory_has_no_extra_gate_and_cannot_hide_missing_service(reports, monkeypatch, missing):
    source = reports.parent / "private-source"
    source.mkdir()
    (source / "requirements.txt").write_bytes(b"demo==1.0\n")
    db = write(reports.parent / "db.json", [])
    assert ci.main([str(source), "--offline", "--advisories", str(db), "-o", str(reports / "api")]) == 0
    _ci(reports / "web", [_record()])
    names = ["api", "web", "worker"] if missing else ["api", "web"]
    result = _run(reports, monkeypatch, names, 4 if missing else 0)
    assert result["counts"]["available"] == 2 and result["counts"]["unavailable"] == int(missing)
    assert result["counts"]["partial"] == 1 and result["coverage"] == "partial"
    api = result["services"][0]
    assert api["exit_code"] == 0 and api["status"] == "partial" and "partial_coverage" in api["reasons"]


def test_rejects_linked_report_directory_before_install(reports, monkeypatch):
    alias = reports.parent / "depreach-services.abcdefgh"
    try:
        alias.symlink_to(reports, target_is_directory=True)
    except OSError:
        if os.name == "nt":
            pytest.skip("Directory symlinks are unavailable")
        raise
    monkeypatch.setenv("REPORTS", str(alias))
    with pytest.raises(SystemExit, match="Expected a private"):
        _step(_FLEET)
    assert not (reports.parent / "outputs").exists()


@pytest.mark.parametrize("bad", [
    "invalid", "null", "[]", "{}", '"api"', "[true]", '["api", "API"]', '["../api"]', '["api."]',
    '["COM1.txt"]', '["api/x"]', '["api\\n::warning::"]', '["-o"]', '[".github"]',
    json.dumps(["s" * 64]), json.dumps(list("abcdefghi")), "[" * 5000,
])
def test_rejects_bad_service_names_before_install(reports, monkeypatch, bad):
    monkeypatch.setenv("SERVICES", bad)
    with pytest.raises(SystemExit, match="Expected a private"):
        _step(_FLEET)
    assert list(reports.parent.iterdir()) == [reports]


@pytest.mark.parametrize("issue", ["outside", "parent", "relative", "nested", "wrong_name", "extra", "file", "os"])
def test_rejects_unexpected_layout_before_install(reports, monkeypatch, issue):
    if issue == "extra":
        (reports / "other").mkdir()
    elif issue == "file":
        (reports / "depreach.py").write_text("private-data")
    elif issue == "os":
        monkeypatch.setenv("RUNNER_OS", "Windows")
    else:
        path = {"outside": reports.parent.parent / reports.name,
                "parent": reports / ".." / reports.name, "relative": Path(reports.name),
                "nested": reports / reports.name, "wrong_name": reports.parent / "depreach-services.1"}[issue]
        monkeypatch.setenv("REPORTS", str(path))
    with pytest.raises(SystemExit, match="Expected a private"):
        _step(_FLEET)
    assert list(reports.parent.iterdir()) == [reports]
