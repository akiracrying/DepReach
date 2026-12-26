"""Exercise the actual Composite Action scripts with no network, Docker or GitHub operations."""
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import action_autofix, ci
from tests.test_action import DRAFT_CONTEXT, PREPARE, SCAN, SPEC, runner
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_profile import _PYTEST, _npm, _python
from tests.test_fleet import offline
from tests.test_pnpm_profile import _project as _pnpm


_TOKEN = "private-test-token"
_SETUPS = {
    "unittest": _python,
    "pytest": lambda p: _python(p, "demo==1.0\npytest==8.3.2\n", "test_contract.py", _PYTEST),
    "npm": _npm,
    "pnpm": _pnpm,
    "multiple": lambda p: (_python(p / "service"), _npm(p / "client")),
    "unsupported": lambda p: _python(p, source="def skipped(): pass\n"),
}


def _env(monkeypatch, **params):
    for name, value in params.items():
        monkeypatch.setenv(name, value)


def _output():
    return dict(line.split("=", 1) for line in Path(os.environ["GITHUB_OUTPUT"]).read_text().splitlines())


def _exercise(runner, monkeypatch, *, mode=None, failure=None, supply_token=True):
    db = write(runner.parent / "advisories.json", [])
    _env(monkeypatch, AUTOFIX="true", ADVISORIES=str(db))
    before = snapshot(runner)
    calls = []

    def invoke(command, *, cwd, env, **kwargs):
        args = list(map(str, command))
        assert not kwargs.get("shell") and args[1:3] == ["-I", "-m"]
        assert cwd.parent == Path(os.environ["RUNNER_TEMP"])
        assert "GITHUB_TOKEN" not in env and "PYTHONPATH" not in env and _TOKEN not in str(args)
        calls.append(args[3])
        if args[3] == "depreach" and mode:
            assert DRAFT_CONTEXT <= env.keys() and env["DEPREACH_GITHUB_TOKEN"] == _TOKEN
            assert "--github-draft" in args and "--offline" not in args
            assert args[args.index("--autofix-profile") + 1] == mode
        else:
            assert not DRAFT_CONTEXT.intersection(env.keys())
            assert "DEPREACH_GITHUB_TOKEN" not in env and _TOKEN not in str(env)
        if args[3] == "scripts.action_autofix":
            assert "DRAFT_TOKEN" not in os.environ and kwargs["check"]
            assert args[4:] == [str(runner), "--pull"]
            assert kwargs["timeout"] > 120 and kwargs["stderr"] == subprocess.DEVNULL
            if failure == "pull":
                raise subprocess.CalledProcessError(4, command)
            reply = action_autofix.select(runner)
            if failure == "malformed":
                reply["profile"] = "untrusted\nextra=true"
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps(reply).encode())
        if args[3] == "depreach":
            if not mode:
                assert "--offline" in args and "--github-draft" not in args
                assert not any(a.startswith(("--verify-", "--allow-", "--download-")) for a in args)
            assert args[4:6] == ["ci", str(runner)]
            return subprocess.CompletedProcess(command, ci.main(args[5:]))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", invoke)
    exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
    outputs = _output()
    assert _TOKEN not in str(outputs)
    assert (outputs.get("autofix-ready") == "true") is bool(mode)
    _env(monkeypatch, SCAN_OPTIONS=outputs["options"], DRAFT_TOKEN=_TOKEN if supply_token and mode else "")
    exec(compile(SCAN["run"], "action.yml:scan", "exec"), {})
    outputs = _output()
    assert snapshot(runner) == before and _TOKEN not in str(outputs)
    out = Path(outputs["report"])
    assert outputs["status"] == "0", read(out / "summary.json")
    assert _TOKEN.encode() not in b"".join(snapshot(out).values())
    assert not (out / "delivery.json").exists()
    assert calls[:2] == ["venv", "pip"] and calls[-1] == "depreach"
    return outputs["autofix-profile"], calls, read(out / "summary.json")


def test_token_is_selected_only_for_a_ready_trusted_run():
    assert SPEC["inputs"]["autofix"]["default"] == "false"
    assert SPEC["outputs"]["autofix-profile"]["value"] == "$" + "{{ steps.prepare.outputs.autofix-profile }}"
    assert "github-token" not in str(PREPARE)
    token = SCAN["env"]["DRAFT_TOKEN"]
    assert "(inputs.autofix == 'true' && steps.prepare.outputs.autofix-ready == 'true')" in token
    assert "github.ref_name == github.event.repository.default_branch" in token
    assert "github.server_url == 'https://github.com'" in token


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
@pytest.mark.parametrize("profile", ["unittest", "pytest", "npm", "pnpm"])
def test_scans_with_the_exact_selected_checker_without_registry_or_draft_for_clean_input(
        runner, monkeypatch, profile, event):
    _SETUPS[profile](runner)
    _env(monkeypatch, GITHUB_EVENT_NAME=event)
    selected, calls, report = _exercise(runner, monkeypatch, mode=profile)
    assert selected == report["autofix_profile"] == profile
    assert calls[2:-1] == ["scripts.action_autofix"] and not report["findings"]
    assert report["releases"]["pypi"]["mode"] == ("network" if profile in ("unittest", "pytest") else "disabled")
    assert report["releases"]["npm"]["mode"] == ("network" if profile in ("npm", "pnpm") else "disabled")


@pytest.mark.parametrize("event,extra", [
    ("pull_request", {}), ("pull_request_target", {}), ("push", {}), ("merge_group", {}),
    ("workflow_dispatch", {"GITHUB_REF_NAME": "feature"}), ("workflow_dispatch", {"GITHUB_REF_TYPE": "tag"}),
    ("schedule", {"GITHUB_ACTIONS": "false"}), ("schedule", {"GITHUB_SERVER_URL": "https://example.invalid"}),
    ("schedule", {"DEFAULT_BRANCH": ""}),
])
def test_other_events_never_request_selection_image_or_token(runner, monkeypatch, event, extra):
    _python(runner)
    _env(monkeypatch, GITHUB_EVENT_NAME=event, **extra)
    selected, calls, report = _exercise(runner, monkeypatch)
    assert selected == "read_only_event" and "scripts.action_autofix" not in calls
    assert "autofix_profile" not in report and not report["applied"]


@pytest.mark.parametrize("setup", ["unsupported", "multiple"])
def test_unsupported_layout_scans_the_entire_checkout(runner, monkeypatch, setup):
    _SETUPS[setup](runner)
    _env(monkeypatch, GITHUB_EVENT_NAME="schedule")
    selected, calls, report = _exercise(runner, monkeypatch)
    assert selected == "unsupported_project" and "scripts.action_autofix" in calls
    assert report["projects_scanned"] == (2 if setup == "multiple" else 1)
    assert "No supported root profile" in Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text()


@pytest.mark.parametrize("case", ["missing_token", "pull", "malformed"])
def test_failed_preparation_cannot_become_a_successful_scan(runner, monkeypatch, case):
    _python(runner)
    _env(monkeypatch, GITHUB_EVENT_NAME="workflow_dispatch")
    with pytest.raises(SystemExit):
        _exercise(runner, monkeypatch, mode="unittest", failure=case, supply_token=case != "missing_token")
    assert "Blocked" in Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text()


@pytest.mark.parametrize("name,value", [
    ("AUTOFIX", "yes"), ("VERIFY_PYTHON", "pytest"), ("VERIFY_NODE", "true"), ("ALLOW_PYPI", "true"),
    ("ALLOW_NPM", "true"), ("ALLOW_CARGO", "true"), ("REQUEST_DRAFT", "true"), ("PROJECT_DIRECTORY", "app"),
    ("SCAN_DIRECTORY", "app"), ("VERIFY_IMAGE", "any"), ("OMIT_DEV", "true"), ("BASE_ROOT", "/base"),
    ("SEARCH_ALTERNATIVES", "true"), ("NODE_VERSION", "24.22.3"), ("PYTHON_VERSION", "3.11"),
])
def test_ambiguous_request_fails_before_installing_the_action(runner, monkeypatch, name, value):
    _env(monkeypatch, AUTOFIX="true", GITHUB_EVENT_NAME="schedule")
    monkeypatch.setenv(name, value)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unexpected child"))
    with pytest.raises(SystemExit):
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
