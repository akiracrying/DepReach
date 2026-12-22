"""Run the trusted wrapper with an intercepted process. No live API or shell."""
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from scripts import ci_setup
from tests.test_action import EXPLAIN, FINISH, PREPARE, SCAN, SPEC, UPLOAD, run_step, runner
from tests.test_ci import advisory, write
from tests.test_ci_profile import _python
from tests.test_ci_setup import ACTION, GH, GL


_KEY = "credential-never-forwarded-to-scanner"


def test_explanation_inputs_are_local_to_a_nonblocking_post_scan_step():
    assert SPEC["inputs"]["ai-mode"]["default"] == "off" and SPEC["inputs"]["ai-key"]["default"] == ""
    assert SPEC["outputs"]["ai-status"]["value"] == "$" + "{{ steps.explain.outputs.status }}"
    assert SPEC["outputs"]["exit-code"]["value"] == "$" + "{{ steps.scan.outputs.status }}"
    assert EXPLAIN["continue-on-error"] is True and "inputs.ai-mode != 'off'" in EXPLAIN["if"]
    assert all(f"steps.scan.outputs.status == '{i}'" in EXPLAIN["if"] for i in [0, 1, 3])
    assert "steps.explain" not in str([PREPARE, SCAN, UPLOAD, FINISH])
    expression = EXPLAIN["env"]["DEPREACH_AI_KEY"]
    assert all(value in expression for value in ("inputs.ai-mode == 'review'", "github.event_name == 'schedule'",
                                                 "github.event_name == 'workflow_dispatch'",
                                                 "github.ref_type == 'branch'", "github.ref_name ==",
                                                 "github.event.repository.default_branch", "inputs.ai-key || ''"))
    assert "inputs.github-token" not in str(EXPLAIN)


@pytest.mark.parametrize("event,mode,branch,key,outcome,status", [
    ("pull_request", "preview", "feature", _KEY, 0, "preview"),
    ("schedule", "review", "main", _KEY, 0, "completed"),
    ("workflow_dispatch", "review", "main", _KEY, 3, "partial"),
    ("workflow_dispatch", "review", "main", _KEY, 4, "blocked"),
    ("workflow_dispatch", "review", "main", _KEY, "timeout", "unavailable"),
    ("schedule", "review", "main", _KEY, "error", "unavailable"),
    ("push", "review", "main", _KEY, None, "blocked"),
    ("pull_request", "review", "main", _KEY, None, "blocked"),
    ("pull_request_target", "review", "main", _KEY, None, "blocked"),
    ("workflow_dispatch", "review", "other", _KEY, None, "blocked"),
    ("schedule", "review", "main", "", None, "blocked"),
    ("schedule", "other", "main", _KEY, None, "blocked"),
])
def test_review_failure_cannot_change_a_policy_exit(runner, monkeypatch, capsys, event, mode, branch, key, outcome, status):
    _python(runner, pins="demo==1.2.0\n")
    db = write(runner.parent / "db.json", [advisory()])
    monkeypatch.setenv("ADVISORIES", str(db))
    monkeypatch.setenv("FAIL_ON", "any")
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("GITHUB_REF_NAME", branch)
    _, outputs = run_step(monkeypatch, real_scan=True)
    assert outputs["status"] == "1"
    report = Path(outputs["report"])
    before = {p: p.read_bytes() for p in report.rglob("*") if p.is_file()}
    monkeypatch.setenv("DEPREACH_AI_MODE", mode)
    monkeypatch.setenv("DEPREACH_AI_SCOPE", "updates")
    monkeypatch.setenv("DEPREACH_AI_PROVIDER", "openai")
    monkeypatch.setenv("DEPREACH_AI_MODEL", "offline-model")
    monkeypatch.setenv("DEPREACH_DEFAULT_BRANCH", "main")
    monkeypatch.setenv("DEPREACH_AI_KEY", key)
    monkeypatch.setenv("DRAFT_TOKEN", "irrelevant-token")
    monkeypatch.setenv("OPENAI_API_KEY", "another-token")
    output = runner.parent / "review-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    calls = []

    def invoke(command, cwd, env, **kwargs):
        calls.append(command)
        assert cwd == report.parent and Path(command[0]) == cwd / "venv/bin/python"
        assert list(map(str, command[1:])) == ["-I", "-B", "-m", "scripts.action_explain", str(report)]
        assert key not in str(command) and not kwargs.get("shell") and kwargs["timeout"] == 110
        for stream in ("stdin", "stdout", "stderr"):
            assert kwargs[stream] == subprocess.DEVNULL
        assert not env.keys() & {"GITHUB_TOKEN", "DEPREACH_GITHUB_TOKEN", "DRAFT_TOKEN", "OPENAI_API_KEY",
                                 "GITHUB_WORKSPACE", "PYTHONPATH", "GITHUB_OUTPUT"}
        assert env.get("DEPREACH_AI_KEY") == (key if mode == "review" else None)
        assert env["DEPREACH_AI_MODE"] == mode and env["DEPREACH_AI_SCOPE"] == "updates"
        if outcome == "timeout":
            raise subprocess.TimeoutExpired("sensitive-command", 110)
        if outcome == "error":
            raise OSError(_KEY)
        return subprocess.CompletedProcess(command, outcome)

    monkeypatch.setattr(subprocess, "run", invoke)
    exec(compile(EXPLAIN["run"], "action.yml:explain", "exec"), {})
    assert bool(calls) is (outcome is not None)
    assert output.read_text(encoding="utf-8").strip() == "status=" + status
    summary = Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert status in summary and "policy_failed" in summary
    logs = capsys.readouterr()
    assert _KEY not in summary + logs.out + logs.err
    assert {p: p.read_bytes() for p in report.rglob("*") if p.is_file()} == before
    monkeypatch.setenv("SCAN_STATUS", outputs["status"])
    with pytest.raises(SystemExit) as exc:
        exec(compile(FINISH["run"], "action.yml:finish", "exec"), {})
    assert exc.value.code == 1 and json.loads((report / "summary.json").read_bytes())["exit_code"] == 1


@pytest.mark.parametrize("supply", [True, False])
def test_generator_never_adds_live_credentials(tmp_path, capsys, supply):
    _python(tmp_path)
    flags = ["--fail-on-supply-chain"] if supply else []
    assert ci_setup.main([str(tmp_path), *GH, "--new-only", "--daily", "--autofix", "--ai-preview", *flags]) == 0
    text = capsys.readouterr().out
    assert "ai-key" not in text and "secrets." not in text
    scan, update = yaml.safe_load_all(text)
    pr, manual = [step["with"] for step in scan["jobs"]["scan"]["steps"] if step.get("uses") == ACTION]
    draft = update["jobs"]["propose"]["steps"][-1]["with"]
    assert all(inputs["ai-mode"] == "preview" for inputs in (pr, manual, draft))
    assert pr.get("ai-scope", "updates") == ("supply-chain" if supply else "updates")
    assert "ai-scope" not in manual and "ai-scope" not in draft
    with pytest.raises(SystemExit):
        ci_setup.main([str(tmp_path), *GL, "--ai-preview"])
