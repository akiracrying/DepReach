"""Replay the history composite in memory with an offline GitHub metadata double."""
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

from tests.history_example import _selector
from tests.test_ci_setup import offline


_ACTION = Path(__file__).resolve().parents[1] / "history" / "action.yml"
_SPEC = yaml.safe_load(_ACTION.read_text(encoding="utf-8"))
_SETUP, _STEP = _SPEC["runs"]["steps"]
_SHA = "1b" * 20
_TOKEN = "private-test-history-token"
_REF = "owner/repo/.github/workflows/depreach-watch.yml@refs/heads/main"
_SCAN = "mode=scan\nrun-id=\nartifact-id=\n"
_WATCH = "mode=watch\nrun-id=23\nartifact-id=72\n"
_CONTEXT = {
    "GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_API_URL": "https://api.github.com",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": "owner/repo", "GITHUB_REPOSITORY_ID": "18",
    "GITHUB_RUN_ID": "24", "GITHUB_RUN_NUMBER": "12", "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_WORKFLOW_REF": _REF, "GITHUB_WORKFLOW_SHA": _SHA, "GITHUB_SHA": _SHA,
    "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "main", "GITHUB_REF": "refs/heads/main",
    "DEPREACH_DEFAULT_BRANCH": "main", "DEPREACH_HISTORY_TOKEN": _TOKEN,
}


def _expression(value):
    return "$" + "{{ " + value + " }}"


def test_history_action_contract():
    assert _SPEC["runs"]["using"] == "composite"
    assert {key: obj["default"] for key, obj in _SPEC["inputs"].items()} == {"github-token": "", "fresh": "false"}
    assert {key: obj["value"] for key, obj in _SPEC["outputs"].items()} == {
        key: _expression("steps.history.outputs." + key) for key in ("mode", "run-id", "artifact-id")
    }
    assert _SETUP["uses"] == "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1"
    assert _SETUP["with"] == {"python-version": "3.11", "token": ""}
    assert _STEP["id"] == "history" and _STEP["shell"] == "python -I {0}"
    assert _STEP["working-directory"] == _expression("runner.temp")
    assert _STEP["env"]["DEPREACH_DEFAULT_BRANCH"] == _expression("github.event.repository.default_branch")
    assert _STEP["env"]["DEPREACH_FRESH"] == _expression("inputs.fresh")
    guard = _STEP["env"]["DEPREACH_HISTORY_TOKEN"]
    assert "inputs.fresh == 'false'" in guard and "&& inputs.github-token || ''" in guard
    assert "github.ref_name == github.event.repository.default_branch" in guard
    assert "$" + "{{" not in _STEP["run"] and "GITHUB_WORKSPACE" not in _STEP["run"]


@pytest.fixture
def runner(tmp_path, monkeypatch, offline):
    temp = tmp_path / "runner temp"
    temp.mkdir()
    output = tmp_path / "public outputs"
    output.touch()
    for name, value in {
        **_CONTEXT, "RUNNER_OS": "Linux", "RUNNER_TEMP": temp, "GITHUB_OUTPUT": output,
        "DEPREACH_FRESH": "false", "GITHUB_ACTION_PATH": _ACTION.parent,
        "GITHUB_WORKSPACE": tmp_path, "PYTHONPATH": tmp_path, "GITHUB_TOKEN": "private-ambient",
        "OPENAI_API_KEY": "private-ambient", "HTTPS_PROXY": "https://private.invalid",
    }.items():
        monkeypatch.setenv(name, str(value))
    monkeypatch.chdir(temp)
    return output


def _step():
    exec(compile(_STEP["run"], "history/action.yml", "exec"), {})


def _rejected(runner, capsys):
    with pytest.raises(SystemExit) as exc:
        _step()
    assert "Cannot select a trusted inventory" in str(exc.value)
    assert runner.read_bytes() == b""
    output = capsys.readouterr()
    for private in (_TOKEN, "private-ambient", str(runner.parent), "injected"):
        assert private not in str(exc.value) + output.out + output.err


def test_fresh_manual_scan_works_without_token_or_selector_process(runner, monkeypatch):
    monkeypatch.setenv("DEPREACH_FRESH", "true")
    monkeypatch.delenv("DEPREACH_HISTORY_TOKEN")
    _step()
    assert runner.read_text(encoding="utf-8") == _SCAN
    assert not list(Path.cwd().iterdir())


@pytest.mark.parametrize("changes", [
    {"DEPREACH_FRESH": "true", "GITHUB_EVENT_NAME": "schedule"},
    {"DEPREACH_FRESH": "true", "GITHUB_SHA": "0" * 40, "GITHUB_WORKFLOW_SHA": "0" * 40},
    {"DEPREACH_FRESH": "true", "GITHUB_REF_NAME": "topic", "GITHUB_REF": "refs/heads/topic",
     "GITHUB_WORKFLOW_REF": _REF.removesuffix("main") + "topic"},
    {"DEPREACH_FRESH": "TRUE"}, {"DEPREACH_FRESH": "false\ninjected=1"},
    {"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_EVENT_NAME": "push"}, {"GITHUB_REF_TYPE": "tag"},
    {"GITHUB_REF_NAME": "topic"}, {"GITHUB_REF": "refs/heads/topic"}, {"GITHUB_ACTIONS": "false"},
    {"GITHUB_WORKFLOW_SHA": "c" * 40}, {"GITHUB_WORKFLOW_REF": _REF.replace("depreach-watch", "other")},
    {"GITHUB_SERVER_URL": "https://private.invalid"}, {"GITHUB_API_URL": "https://private.invalid"},
    {"DEPREACH_HISTORY_TOKEN": ""}, {"GITHUB_RUN_ATTEMPT": ""}, {"RUNNER_OS": "Windows"},
    {"GITHUB_ACTION_PATH": "relative/history"}, {"RUNNER_TEMP": ".."},
])
def test_bad_runner_context_fails_before_selector(runner, monkeypatch, capsys, changes):
    for key, value in changes.items():
        monkeypatch.setenv(key, value)
    _rejected(runner, capsys)


def _github(ctx, token, history):
    assert token == _TOKEN and ctx.repository == "owner/repo"
    repo = {"id": 18, "full_name": "owner/repo"}
    current = {
        "id": 24, "run_number": 12, "run_attempt": 1, "workflow_id": 37,
        "path": ".github/workflows/depreach-watch.yml", "event": ctx.event, "status": "in_progress",
        "conclusion": None, "head_branch": "main", "head_sha": _SHA, "repository": repo, "head_repository": repo,
    }
    rows = [current]
    if history != "first":
        rows.append(dict(current, id=23, run_number=11, status="completed", conclusion="failure"))
    asset = {
        "id": 72, "name": "depreach-watch-12345678", "size_in_bytes": 2048, "expired": history == "expired",
        "digest": "sha256:" + "7a" * 32,
        "workflow_run": {"id": 23, "repository_id": 18, "head_repository_id": 18,
                         "head_branch": "main", "head_sha": _SHA},
    }
    if history == "other_revision":
        asset["workflow_run"]["head_sha"] = "b" * 40
    return {
        "/actions/runs/24": current,
        f"/actions/workflows/37/runs?branch=main&head_sha={_SHA}&per_page=100": {
            "total_count": len(rows), "workflow_runs": rows,
        },
        "/actions/runs/23/artifacts?per_page=100": {"total_count": 1, "artifacts": [asset]},
    }.__getitem__


@pytest.mark.parametrize("event,history,expected", [
    ("schedule", "saved", _WATCH), ("workflow_dispatch", "first", _SCAN),
    ("schedule", "expired", _SCAN), ("schedule", "other_revision", None),
])
def test_isolated_selector_forwards_only_validated_history(runner, monkeypatch, capsys, event, history, expected):
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    selector = _selector()
    monkeypatch.setattr(selector, "github", lambda ctx, token: _github(ctx, token, history))
    statuses = []

    def invoke(args, *, env, cwd, stdin, stdout, stderr, timeout):
        assert args == [sys.executable, "-I", "-S", _ACTION.parent / "select_report.py"]
        assert stdin == stdout == stderr == subprocess.DEVNULL and 0 < timeout <= 90
        assert set(env) == set(_CONTEXT) | {"GITHUB_OUTPUT", "HOME", "LANG", "PATH", "LD_LIBRARY_PATH"}
        assert all(env[key] == os.environ[key] for key in _CONTEXT)
        private = Path(cwd)
        assert private.parent == Path.cwd() and Path(env["HOME"]) == private
        assert env["PATH"] == "/usr/bin:/bin" and Path(env["LD_LIBRARY_PATH"]) == Path(sys.base_prefix) / "lib"
        target = Path(env["GITHUB_OUTPUT"])
        assert target.parent == private and target.read_bytes() == b"" and target != runner
        with monkeypatch.context() as child:
            child.chdir(cwd)
            child.setattr(os, "environ", dict(env))
            status = selector.main()
        statuses.append(status)
        assert runner.read_bytes() == b""
        return subprocess.CompletedProcess(args, status)

    monkeypatch.setattr(subprocess, "run", invoke)
    if expected is None:
        _rejected(runner, capsys)
        assert statuses == [4]
    else:
        _step()
        assert statuses == [0]
        assert runner.read_text(encoding="utf-8") == expected
        result = capsys.readouterr()
        assert not result.out and not result.err
    assert not list(Path.cwd().iterdir())


@pytest.mark.parametrize("payload,status", [
    (_WATCH, 4), ("", 0), (_WATCH.replace("=23", "=24"), 0), (_SCAN.replace("run-id=", "run-id=23"), 0),
    (_WATCH.replace("=72", "="), 0), (_WATCH.replace("=72", "=0"), 0), (_WATCH.replace("=72", f"={2**53}"), 0),
    (_WATCH.replace("=23", "=023"), 0), (_WATCH + "injected=1\n", 0),
    (_WATCH.replace("artifact-id=72", "run-id=42"), 0), (_WATCH.replace("watch", "injected"), 0),
    (_WATCH.replace("=72", "=injected" * 20), 0),
])
def test_private_selector_failures_do_not_publish_or_trigger_fresh_scan(runner, monkeypatch, capsys, payload, status):
    def invoke(args, *, env, **kwargs):
        Path(env["GITHUB_OUTPUT"]).write_bytes(payload.encode())
        return subprocess.CompletedProcess(args, status)

    monkeypatch.setattr(subprocess, "run", invoke)
    _rejected(runner, capsys)
    assert not list(Path.cwd().iterdir())
