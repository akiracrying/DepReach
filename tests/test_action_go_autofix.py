"""Replay Go AutoFix through both trusted Action steps without Docker or external services."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess

import pytest

from scripts import action_autofix, ci, github_pr, go_download, isolated_tests
from tests.test_action import DRAFT_CONTEXT, PREPARE, SCAN, SPEC, runner
from tests.test_autofix_action import _TOKEN, _env, _output
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_go_fix import case, offline
from tests.test_ci_profile import _npm, _python
from tests.test_go_profile import add_test


_FORK = "$" + "{{ github.event.repository.fork }}"
_GO = ["--autofix-profile", "go", "--github-draft", "--verify-image", isolated_tests.GO_IMAGE,
       "--allow-go", "--verify-go"]


@pytest.fixture
def workspace(case, runner, monkeypatch):
    for path in case.root.iterdir():
        (runner / path.name).write_bytes(path.read_bytes())
    add_test(runner)
    _env(monkeypatch, ADVISORIES=str(write(case.db, [])), AUTOFIX="true", ALLOW_GO="true",
         GITHUB_EVENT_NAME="schedule", DEPREACH_FORK="false")
    return runner


def _step(step):
    exec(compile(step["run"], "action.yml:" + step["id"], "exec"), {})


def _replay(workspace, monkeypatch, *, expected, selector, token=True):
    before = snapshot(workspace)
    calls, pulls = [], []
    ready = expected == "go"

    def forbid(*args, **kwargs):
        pytest.fail("No download, test container or draft on a clean advisory snapshot")

    def invoke(command, *, cwd, env, **kwargs):
        args = list(map(str, command))
        assert not kwargs.get("shell") and args[1:3] == ["-I", "-m"]
        assert cwd.parent == Path(os.environ["RUNNER_TEMP"])
        assert "GITHUB_TOKEN" not in env and "PYTHONPATH" not in env and _TOKEN not in str(args)
        stage = args[3]
        calls.append(stage)
        if stage != "depreach" or not ready:
            assert not DRAFT_CONTEXT.intersection(env.keys())
            assert "DEPREACH_GITHUB_TOKEN" not in env and _TOKEN not in str(env)
        if stage in ("venv", "pip"):
            return subprocess.CompletedProcess(command, 0)
        if stage == "scripts.action_autofix":
            assert "DRAFT_TOKEN" not in os.environ and kwargs["check"]
            assert args[4:] == [str(workspace), "--pull", *(["--allow-go"] if selector == "go" else [])]
            assert kwargs["stderr"] == subprocess.DEVNULL and kwargs["timeout"] > 120
            output = io.StringIO()
            with redirect_stdout(output):
                assert action_autofix.main(args[4:]) == 0
            return subprocess.CompletedProcess(command, 0, stdout=output.getvalue().encode())
        assert stage == "depreach" and args[4:6] == ["ci", str(workspace)]
        if ready:
            assert DRAFT_CONTEXT <= env.keys() and env["DEPREACH_GITHUB_TOKEN"] == _TOKEN
            assert args[-len(_GO):] == _GO
            assert not {"--offline", "--apply", "--search-alternatives", "--allow-pypi", "--allow-npm"} & set(args)
        else:
            assert "--offline" in args
            assert not any(a.startswith(("--verify-", "--github-", "--allow-", "--autofix-", "--apply")) for a in args)
        return subprocess.CompletedProcess(command, ci.main(args[5:]))

    monkeypatch.setattr(action_autofix, "_pull", lambda root, image: pulls.append((root, image)))
    monkeypatch.setattr(go_download, "fetch", forbid)
    monkeypatch.setattr(isolated_tests, "_docker", forbid)
    monkeypatch.setattr(github_pr, "submit", forbid)
    monkeypatch.setattr(subprocess, "run", invoke)
    _step(PREPARE)
    fields = _output()
    assert _TOKEN not in str(fields)
    assert fields["autofix-profile"] == expected
    assert (fields.get("autofix-ready") == "true") is ready
    assert calls == ["venv", "pip", *(["scripts.action_autofix"] if selector else [])]
    assert pulls == ([(workspace, isolated_tests.GO_IMAGE)] if ready else [])
    _env(monkeypatch, SCAN_OPTIONS=fields["options"], DRAFT_TOKEN=_TOKEN if ready and token else "")
    if ready and not token:
        with pytest.raises(SystemExit):
            _step(SCAN)
        assert "depreach" not in calls and "report" not in _output()
        assert "Blocked" in Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
        return
    _step(SCAN)
    fields = _output()
    assert fields["status"] == "0" and calls[-1] == "depreach"
    assert _TOKEN not in str(fields) and snapshot(workspace) == before
    report = Path(fields["report"])
    data = read(report / "summary.json")
    assert data.get("autofix_profile") == ("go" if ready else None)
    assert not data["findings"] and not data["applied"] and not (report / "delivery.json").exists()
    assert _TOKEN.encode() not in b"".join(snapshot(report).values())


def test_go_downloads_require_explicit_input_and_fork_guard_before_token_selection():
    assert SPEC["inputs"]["allow-go"]["default"] == "false"
    assert PREPARE["env"]["ALLOW_GO"] == "$" + "{{ inputs.allow-go }}"
    assert PREPARE["env"]["DEPREACH_FORK"] == _FORK and "github-token" not in str(PREPARE)
    token = SCAN["env"]["DRAFT_TOKEN"]
    assert "(inputs.allow-go != 'true' || github.event.repository.fork == false)" in token
    assert "inputs.autofix == 'true' && steps.prepare.outputs.autofix-ready == 'true'" in token
    assert "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'" in token
    assert "github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch" in token


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
def test_go_only_selection_provisions_pinned_image_and_scans_before_any_module_request(workspace, monkeypatch, event):
    _env(monkeypatch, GITHUB_EVENT_NAME=event)
    _replay(workspace, monkeypatch, expected="go", selector="go")


@pytest.mark.parametrize("event,extra", [
    ("pull_request", {}), ("pull_request_target", {}), ("push", {}), ("merge_group", {}),
    ("workflow_dispatch", {"GITHUB_REF_NAME": "feature"}), ("workflow_dispatch", {"GITHUB_REF_TYPE": "tag"}),
    ("schedule", {"GITHUB_SERVER_URL": "https://example.invalid"}), ("schedule", {"DEPREACH_FORK": "true"}),
    ("workflow_dispatch", {"DEPREACH_FORK": "true"}), ("schedule", {"DEPREACH_FORK": ""}),
])
def test_untrusted_event_never_invokes_selector_or_forwards_credentials(workspace, monkeypatch, event, extra):
    _env(monkeypatch, GITHUB_EVENT_NAME=event, **extra)
    _replay(workspace, monkeypatch, expected="read_only_event", selector=None)


@pytest.mark.parametrize("kind", ["no_permission", "no_tests", "python", "npm"])
def test_no_cross_ecosystem_or_implicit_download_authority(workspace, monkeypatch, kind):
    if kind == "no_permission":
        _env(monkeypatch, ALLOW_GO="false")
    elif kind == "no_tests":
        (workspace / "app_test.go").unlink()
    else:
        for name in ("go.mod", "go.sum", "app.go", "app_test.go"):
            (workspace / name).unlink()
        (_python if kind == "python" else _npm)(workspace)
    _replay(workspace, monkeypatch, expected="unsupported_project",
            selector="default" if kind == "no_permission" else "go")


def test_missing_token_stops_before_invoking_cli(workspace, monkeypatch):
    _replay(workspace, monkeypatch, expected="go", selector="go", token=False)


@pytest.mark.parametrize("mismatch", ["other_profile", "no_opt_in", "no_verification", "no_download"])
def test_selector_reply_must_match_the_authorized_mode_before_token_release(workspace, monkeypatch, mismatch):
    selected = action_autofix.select(workspace, go=True)
    if mismatch == "other_profile":
        sibling = workspace.parent / "other"
        _npm(sibling)
        selected = action_autofix.select(sibling)
        assert selected["profile"] == "npm"
    elif mismatch == "no_opt_in":
        _env(monkeypatch, ALLOW_GO="false")
    else:
        selected["args"].remove("--verify-go" if mismatch == "no_verification" else "--allow-go")
    calls = []

    def invoke(command, *, env, **kwargs):
        assert "DRAFT_TOKEN" not in os.environ and not DRAFT_CONTEXT.intersection(env.keys())
        assert command[3] in ("venv", "pip", "scripts.action_autofix")
        calls.append(command[3])
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(selected).encode())

    monkeypatch.setattr(subprocess, "run", invoke)
    with pytest.raises(SystemExit):
        _step(PREPARE)
    assert calls == ["venv", "pip", "scripts.action_autofix"]
    assert not Path(os.environ["GITHUB_OUTPUT"]).exists()


@pytest.mark.parametrize("key,value", [
    ("AUTOFIX", "false"), ("ALLOW_GO", "1"), ("ALLOW_PYPI", "true"), ("ALLOW_NPM", "true"),
    ("ALLOW_CARGO", "true"), ("REQUEST_DRAFT", "true"), ("VERIFY_NODE", "true"), ("VERIFY_IMAGE", "custom"),
])
def test_ambiguous_or_incomplete_inputs_stop_before_install(workspace, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unexpected child"))
    with pytest.raises(SystemExit):
        _step(PREPARE)
    assert not Path(os.environ["GITHUB_OUTPUT"]).exists()
