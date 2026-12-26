"""Replay the watch composite on synthetic reports without installing or uploading anything."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

from scripts import action_watch
from tests.test_ci import read, write
from tests.test_ci_risk import _epss, _kev
from tests.test_fleet import _ci, _record, _snapshot, offline


_ACTION = Path(__file__).resolve().parents[1] / "watch" / "action.yml"
_SPEC = yaml.safe_load(_ACTION.read_text(encoding="utf-8"))
_SETUP, _WATCH, _UPLOAD, _FINISH = _SPEC["runs"]["steps"]
_FLAGS = {"require-complete", "allow-pypi", "allow-npm", "allow-cargo", "fetch-kev", "fetch-epss"}
_INPUTS = _FLAGS | {"previous", "advisories", "mitigations", "kev", "epss", "source", "fail-on-event",
                    "risk-max-age-days"}
_SECRET = "private-runner-token"
_INJECTION = "private-input\n::warning::external\nartifact=unexpected"


def _key(name):
    return "WATCH_" + name.upper().replace("-", "_")


def _expression(value):
    return "$" + "{{ " + value + " }}"


def test_watch_exposes_only_fixed_counters_and_new_report_outputs():
    assert _SPEC["runs"]["using"] == "composite"
    assert set(_SPEC["inputs"]) == _INPUTS
    assert {key for key, entry in _SPEC["inputs"].items() if entry.get("required")} == {"previous"}
    assert _SPEC["inputs"]["source"]["default"] == "vdb"
    assert all(_SPEC["inputs"][key]["default"] == "false" for key in _FLAGS)
    outputs = {"exit-code": "status", "report-path": "report", "artifact-name": "artifact",
               "events": "events", "unconfirmed": "unconfirmed"}
    expected = {key: _expression("steps.watch.outputs." + field) for key, field in outputs.items()}
    expected["artifact-id"] = _expression("steps.upload.outputs.artifact-id")
    assert _UPLOAD["id"] == "upload"
    assert {name: item["value"] for name, item in _SPEC["outputs"].items()} == expected
    assert _SETUP["uses"] == "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1"
    assert _SETUP["with"] == {"python-version": "3.11", "token": ""}
    assert _WATCH["id"] == "watch"
    assert _WATCH["env"] == {_key(name): _expression("inputs." + name) for name in _INPUTS}
    for step in (_WATCH, _FINISH):
        assert step["working-directory"] == _expression("runner.temp") and step["shell"] == "python -I {0}"
        assert "$" + "{{" not in step["run"] and "GITHUB_WORKSPACE" not in step["run"]
    assert _UPLOAD["uses"] == "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"
    assert _UPLOAD["if"] == "always() && steps.watch.outputs.report != ''"
    assert _UPLOAD["with"]["name"] == _expression("steps.watch.outputs.artifact")
    assert _UPLOAD["with"]["path"] == _expression("steps.watch.outputs.report")
    assert _UPLOAD["with"]["if-no-files-found"] == "error"
    assert _FINISH["if"] == "always() && steps.watch.outputs.status != ''"
    assert _FINISH["env"] == {"WATCH_STATUS": _expression("steps.watch.outputs.status")}


@pytest.fixture
def runner(tmp_path, monkeypatch, offline):
    temp = tmp_path / "runner temp"
    temp.mkdir()
    previous = _ci(temp / "original", [], nested=True)
    (previous / "summary.md").write_text(_INJECTION, encoding="utf-8")
    (previous / "depreach.py").write_text("raise AssertionError('private-input')", encoding="utf-8")
    write(temp / "alerts.json", [_record()])
    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    for name, value in {
        "RUNNER_OS": "Linux", "RUNNER_TEMP": temp, "GITHUB_ACTION_PATH": _ACTION.parent,
        "GITHUB_TOKEN": _SECRET, "DEPREACH_GITHUB_TOKEN": _SECRET, "PYTHONPATH": previous,
        "PIP_INDEX_URL": "https://private.invalid", "OPENAI_API_KEY": _SECRET,
    }.items():
        monkeypatch.setenv(name, str(value))
    return temp


def _step(step):
    exec(compile(step["run"], "watch/action.yml", "exec"), {})


def _adapter(monkeypatch, args, data, cwd, env):
    # Simulate the installed Python process, keeping stdin and stdout byte-oriented.
    output = io.BytesIO()
    writer = io.TextIOWrapper(output, encoding="utf-8", write_through=True)
    with monkeypatch.context() as child:
        child.chdir(cwd)
        child.setattr(os, "environ", dict(env))
        child.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding="utf-8"))
        child.setattr(sys, "stdout", writer)
        child.setattr(sys, "stderr", io.StringIO())
        status = action_watch.main(args)
        assert _SECRET not in sys.stderr.getvalue() and "private-input" not in sys.stderr.getvalue()
    return status, output.getvalue()


def _replay(runner, monkeypatch, *, previous=None, code=0, events=0, unconfirmed=0, bad_reply=None, **overrides):
    previous = previous or runner / "original"
    before = _snapshot(previous)
    values = {name: item.get("default", "") for name, item in _SPEC["inputs"].items()}
    values.update(previous=str(previous), advisories=str(runner / "alerts.json"))
    values.update({key.replace("_", "-"): str(value) for key, value in overrides.items()})
    for key, value in values.items():
        monkeypatch.setenv(_key(key), value)
    outputs, summary = runner / "outputs", runner / "summary"
    for field, path in (("GITHUB_OUTPUT", outputs), ("GITHUB_STEP_SUMMARY", summary)):
        path.write_bytes(b"")
        monkeypatch.setenv(field, str(path))
    calls = []

    def invoke(command, *, cwd, env, **options):
        argv = list(map(str, command))
        assert cwd.parent == runner and cwd.name.startswith("depreach-watch-")
        assert argv[1:3] == ["-I", "-m"] and not options.get("shell")
        assert Path(env["HOME"]) == cwd / "home" and env["PIP_CONFIG_FILE"] == os.devnull
        assert not any(key.startswith(("GITHUB_", "WATCH_")) for key in env)
        assert not {"PIP_INDEX_URL", "PYTHONPATH", "OPENAI_API_KEY", "DEPREACH_GITHUB_TOKEN"} & env.keys()
        assert _SECRET not in str(env) + str(argv) and "private-input" not in str(argv)
        calls.append(argv[3])
        if argv[3] == "venv":
            assert argv[4:] == [str(cwd / "venv")] and options["check"]
            return subprocess.CompletedProcess(command, 0)
        assert Path(argv[0]) == cwd / "venv/bin/python"
        if argv[3] == "pip":
            assert argv[4:] == ["--isolated", "install", str(_ACTION.parents[1])]
            assert env["SETUPTOOLS_SCM_PRETEND_VERSION_FOR_DEPREACH"] == "0.0.0" and options["check"]
            return subprocess.CompletedProcess(command, 0)
        assert argv[3:] == ["scripts.action_watch", str(runner), str(cwd / "report")]
        assert "SETUPTOOLS_SCM_PRETEND_VERSION_FOR_DEPREACH" not in env
        assert options["stdout"] == subprocess.PIPE and options["stderr"] == subprocess.DEVNULL
        data = options["input"]
        assert type(data) is bytes and json.loads(data.decode("utf-8")) == values and _SECRET.encode() not in data
        result, raw = _adapter(monkeypatch, argv[4:], data, cwd, env)
        if bad_reply is not None:
            # Even a complete dashboard needs valid counters and a reported
            # status consistent with the process exit code.
            assert result == 0 and json.loads(raw)["events"] == 1 and (cwd / "report/summary.md").is_file()
            return subprocess.CompletedProcess(command, result, stdout=bad_reply)
        assert result == code and json.loads(raw) == {"status": code, "events": events, "unconfirmed": unconfirmed}
        return subprocess.CompletedProcess(command, result, stdout=raw)

    monkeypatch.setattr(subprocess, "run", invoke)
    _step(_WATCH)
    assert calls == ["venv", "pip", "scripts.action_watch"] and _snapshot(previous) == before
    lines = outputs.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5
    fields = dict(line.split("=", 1) for line in lines)
    assert set(fields) == {"status", "events", "unconfirmed", "report", "artifact"}
    assert (fields["status"], fields["events"], fields["unconfirmed"]) == tuple(map(str, (code, events, unconfirmed)))
    content = summary.read_text(encoding="utf-8")
    for text in (content, "\n".join(lines)):
        assert _SECRET not in text and "private-input" not in text and "::warning::" not in text
    monkeypatch.setenv("WATCH_STATUS", fields["status"])
    with pytest.raises(SystemExit) as exc:
        _step(_FINISH)
    assert exc.value.code == code
    if code in (2, 4):
        assert fields["report"] == fields["artifact"] == ""
        return None

    report = Path(fields["report"])
    assert report.parent.parent == runner and fields["artifact"] == report.parent.name
    assert content.rstrip() == (report / "summary.md").read_text(encoding="utf-8").rstrip()
    assert "Saved SBOM recheck" in content and "private-" not in content
    state = read(report / "watch.json")
    assert state["exit_code"] == code and len(state["events"]) == events and state["unconfirmed"] == unconfirmed
    saved = read(report / "summary.json")
    assert saved["exit_code"] == code and saved["inventory_reused"] and not saved["applied"]
    assert (report / "index.html").is_file() and (report / "results.sarif").is_file()
    for path in report.rglob("*"):
        if path.is_file():
            assert _SECRET.encode() not in path.read_bytes() and b"private-input" not in path.read_bytes()
    return report


def test_alert_upload_remains_reusable_without_checkout_or_repeat_event(runner, monkeypatch):
    options = dict(fail_on_event="new_advisory,severity_changed", require_complete="true")
    alert = _replay(runner, monkeypatch, code=1, events=1, **options)
    change, = read(alert / "watch.json")["events"]
    assert change["kind"] == "new_advisory"
    row, = read(alert / "findings.json")
    assert len(row["component_refs"]) == 2
    repeat = _replay(runner, monkeypatch, previous=alert, **options)
    assert alert != repeat and read(repeat / "findings.json") == [row]
    assert read(repeat / "watch.json")["event_policy"]["matched"] == {}
    write(runner / "alerts.json", [])
    lost = _replay(runner, monkeypatch, previous=repeat, fail_on_event="any", require_complete="true",
                   code=3, events=1, unconfirmed=1)
    assert read(lost / "watch.json")["events"][0]["kind"] == "advisory_unconfirmed"
    outstanding, = read(lost / "summary.json")["unconfirmed"]
    assert outstanding["purl"] == row["purl"]
    assert not read(lost / "diff.json")["resolved"]


def test_local_risk_files_cross_only_the_json_boundary(runner, monkeypatch):
    report = _replay(runner, monkeypatch, kev=_kev(runner), epss=_epss(runner), events=1)
    stats = read(report / "summary.json")["risk"]
    assert stats["kev_findings"] == stats["epss_findings"] == 1


def test_tampered_prior_inventory_is_never_uploaded(runner, monkeypatch):
    path = runner / "original/project-0001/sbom.json"
    path.write_bytes(path.read_bytes() + b"\n")
    _replay(runner, monkeypatch, code=4)


@pytest.mark.parametrize("key,value", [
    ("fail_on_event", _INJECTION), ("fail_on_event", "new_advisory,--allow-pypi"),
    ("source", "osv"), ("require_complete", "true\n" + _INJECTION), ("allow_npm", "1"),
    ("risk_max_age_days", "3651"), ("advisories", "../outside.json"),
])
def test_untrusted_option_strings_never_become_commands_or_output_fields(runner, monkeypatch, key, value):
    _replay(runner, monkeypatch, code=2, **{key: value})


@pytest.mark.parametrize("where", ["outside", "overlap"])
def test_trusted_advisories_must_be_separate_from_the_previous_report_and_under_temp(runner, monkeypatch, where):
    directory = runner.parent if where == "outside" else runner / "original"
    path = write(directory / "saved.json", [_record()])
    _replay(runner, monkeypatch, advisories=path, code=2)


@pytest.mark.parametrize("reply", [
    b"private-input\n::warning::external",
    b'{"status":1,"events":1,"unconfirmed":0}',
    b'{"status":0,"events":true,"unconfirmed":0}',
    b'{"status":0,"events":1,"unconfirmed":-1}',
    b'{"status":0,"events":1,"unconfirmed":0,"artifact":"private-input"}',
])
def test_invalid_adapter_reply_withholds_the_existing_report(runner, monkeypatch, reply):
    _replay(runner, monkeypatch, code=4, bad_reply=reply)


@pytest.mark.parametrize("issue", ["wrong_os", "input_as_action", "relative_temp"])
def test_runner_and_install_location_are_checked_before_setup(runner, monkeypatch, issue):
    if issue == "wrong_os":
        monkeypatch.setenv("RUNNER_OS", "Windows")
    elif issue == "input_as_action":
        monkeypatch.setenv("GITHUB_ACTION_PATH", str(runner / "original/watch"))
    else:
        monkeypatch.setenv("RUNNER_TEMP", "relative")
    before = _snapshot(runner)
    with pytest.raises(SystemExit):
        _step(_WATCH)
    assert _snapshot(runner) == before
