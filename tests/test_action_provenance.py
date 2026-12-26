"""Replay the read-only Action steps with approved and inconsistent evidence identities."""
import os
from pathlib import Path
import subprocess

import pytest

from tests.test_action import PREPARE, SCAN, SPEC, run_step, runner


@pytest.fixture
def approved(runner, monkeypatch):
    settings = {
        "REACHABILITY_DIR": str(runner.parent / "review folder"),
        "EVIDENCE_SHA256": "9d" * 32,
        "EVIDENCE_RUN_ID": "9012345678901234",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REPOSITORY": "example-org/Example.Project_1",
        "GITHUB_SHA": "a1" * 20,
    }
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    return settings


@pytest.mark.parametrize("event", ["push", "workflow_dispatch", "schedule"])
def test_review_pins_the_approved_build_to_the_current_repository_and_revision(approved, monkeypatch, event):
    for name in ("evidence-sha256", "evidence-run-id"):
        assert SPEC["inputs"][name]["default"] == ""
    assert {"evidence-repository", "evidence-revision"}.isdisjoint(SPEC["inputs"])
    assert "inputs.reachability-dir == ''" in SCAN["env"]["DRAFT_TOKEN"]
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    command, _ = run_step(monkeypatch)
    assert command[8:] == [
        "--fail-on", "never", "--reachability-dir", approved["REACHABILITY_DIR"],
        "--evidence-sha256", approved["EVIDENCE_SHA256"], "--evidence-run-id", approved["EVIDENCE_RUN_ID"],
        "--evidence-repository", approved["GITHUB_REPOSITORY"], "--evidence-revision", approved["GITHUB_SHA"],
        "--source", "vdb",
    ]


def test_explicit_target_is_available_for_comparison_with_the_seal(approved, monkeypatch):
    monkeypatch.setenv("NODE_VERSION", "22.14.0")
    command, _ = run_step(monkeypatch)
    assert command[command.index("--node-version") + 1] == "22.14.0"
    assert "--evidence-revision" in command


def test_invalid_seal_does_not_recommend_an_unverified_fallback(approved, monkeypatch, capsys):
    monkeypatch.setattr("scripts.ci.main", lambda argv: 2)
    _, outputs = run_step(monkeypatch, real_scan=True)
    assert outputs["status"] == "2"
    message = capsys.readouterr().out
    assert "Rebuild stale evidence" in message and "reviewed-evidence" not in message
    assert approved["EVIDENCE_SHA256"] not in message


@pytest.mark.parametrize("key,values", [
    ("REACHABILITY_DIR", [""]),
    ("EVIDENCE_RUN_ID", ["", "0", "01", "-1", "1,2", "123\n", "9" * 17, "１２"]),
    ("EVIDENCE_SHA256", ["", "0" * 63, "1" * 65, "A" * 64, "z" * 64, "f" * 64 + "\n"]),
    ("GITHUB_EVENT_NAME", ["", "pull_request", "pull_request_target", "workflow_run", "merge_group"]),
    ("GITHUB_ACTIONS", ["", "false"]),
    ("GITHUB_SERVER_URL", ["", "https://github.com.invalid"]),
    ("GITHUB_SHA", ["", "0" * 40, "a" * 39, "A" * 40, "b" * 40 + "\n", "main"]),
    ("GITHUB_REPOSITORY", ["", "a", "org/.", "org/..", "org/test/app", "org/secret\n", "-org/project",
                           "a" * 40 + "/project", "org/" + "a" * 101]),
    ("REQUEST_DRAFT", ["true"]),
    ("AUTOFIX", ["true"]),
    ("REVIEWED_EVIDENCE", ["descriptor.json"]),
])
def test_action_rejects_bad_identity_before_installation(approved, monkeypatch, key, values):
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("Installation started"))
    for value in values:
        monkeypatch.setenv(key, value)
        with pytest.raises(SystemExit, match="reachability-dir|Evidence verification"):
            exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
    summary = Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert "org/secret" not in summary and approved["EVIDENCE_SHA256"] not in summary


def test_action_cannot_attach_provenance_to_a_legacy_descriptor(approved, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("Installation started"))
    monkeypatch.setenv("REACHABILITY_DIR", "")
    monkeypatch.setenv("REVIEWED_EVIDENCE", str(Path(approved["REACHABILITY_DIR"]) / "bundle.json"))
    with pytest.raises(SystemExit, match="reachability-dir"):
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
