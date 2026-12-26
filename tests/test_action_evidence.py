"""Replay both isolated Python steps on external review fixtures."""
from pathlib import Path
import shutil
import subprocess

import pytest

from tests.test_action import PREPARE, SCAN, SPEC, run_step, runner
from tests.test_ci import read
from tests.test_ci_evidence_bundle import bundle, project
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline


def test_read_only_action_with_test_evidence(runner, bundle, monkeypatch, offline):
    assert SPEC["inputs"]["reviewed-evidence"]["default"] == ""
    assert "inputs.reviewed-evidence == ''" in SCAN["env"]["DRAFT_TOKEN"]
    original = snapshot(bundle.root), snapshot(bundle.config.parent)
    for name, value in {
        "GITHUB_WORKSPACE": bundle.root, "ADVISORIES": bundle.db, "FAIL_ON": "any",
        "REVIEWED_EVIDENCE": bundle.config,
    }.items():
        monkeypatch.setenv(name, str(value))
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert "--offline" in command
    assert command[command.index("--reviewed-evidence") + 1] == str(bundle.config)
    assert not set(command) & {"--github-draft", "--verify-image", "--apply", "--allow-pypi", "--allow-npm"}
    report = Path(outputs["report"])
    assert outputs["status"] == "1"
    row, = read(report / "findings.json")
    assert row["test_evidence"]["status"] == bundle.observed
    assert row["reviewed_static_evidence"]["status"] == "reviewed_static_path"
    assert row["reachability"]["is_reachable"] is None
    assert original == (snapshot(bundle.root), snapshot(bundle.config.parent))


@pytest.mark.parametrize("case", [
    "relative", "internal", "suffix", "parent", "control", "AUTOFIX", "ALLOW_PYPI", "ALLOW_NPM", "ALLOW_CARGO",
    "BASE_ROOT", "REQUEST_DRAFT", "VERIFY_PYTHON", "VERIFY_IMAGE", "OMIT_DEV", "PROJECT_DIRECTORY", "SCAN_DIRECTORY",
])
def test_evidence_mode_refuses_other_operations_or_unsafe_paths_before_installation(runner, case, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Installation or scanning started before checking the request")
    monkeypatch.setattr(subprocess, "run", forbidden)
    path = runner.parent / "review.json"
    variants = {"relative": "review.json", "internal": runner / "review.json", "suffix": path.with_suffix(".txt"),
                "parent": runner / ".." / "review.json", "control": runner.parent / "review\nx.json"}
    monkeypatch.setenv("REVIEWED_EVIDENCE", str(variants.get(case, path)))
    if case not in variants:
        monkeypatch.setenv(case, "true")
    with pytest.raises(SystemExit, match="reviewed-evidence"):
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})


def test_action_infers_one_entry_without_enabling_writes(runner, bundle, monkeypatch, offline):
    assert SPEC["inputs"]["reachability-dir"]["default"] == ""
    assert "inputs.reachability-dir == ''" in SCAN["env"]["DRAFT_TOKEN"]
    for key, value in {
        "GITHUB_WORKSPACE": bundle.root, "ADVISORIES": bundle.db, "FAIL_ON": "any",
        "REACHABILITY_DIR": bundle.config.parent,
    }.items():
        monkeypatch.setenv(key, str(value))
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert command[command.index("--reachability-dir") + 1] == str(bundle.config.parent)
    assert "--offline" in command and "--reviewed-evidence" not in command
    assert outputs["status"] == "1"
    row, = read(Path(outputs["report"]) / "findings.json")
    assert row["test_evidence"]["status"] == bundle.observed
    assert row["reviewed_static_evidence"]["status"] == "reviewed_static_path"
    assert row["reachability"]["is_reachable"] is None


@pytest.mark.parametrize("case", ["workspace", "relative", "REQUEST_DRAFT", "AUTOFIX", "REVIEWED_EVIDENCE"])
def test_action_refuses_unsafe_combinations_before_install(runner, monkeypatch, case):
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("Started installing"))
    variants = {"workspace": runner / "dir", "relative": "dir"}
    monkeypatch.setenv("REACHABILITY_DIR", str(variants.get(case, runner.parent / "review")))
    if case not in variants:
        monkeypatch.setenv(case, "true")
    with pytest.raises(SystemExit, match="reachability-dir"):
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_relocated_v8_capture_does_not_match_by_suffix(bundle, monkeypatch, offline):
    from tests.test_ci_evidence_bundle import _scan
    destination = bundle.root.parent / "depreach-reviewed"
    shutil.copytree(bundle.config.parent, destination)
    _, row, _, _ = _scan(bundle, monkeypatch, "relocated", "--reachability-dir", str(destination))
    assert row["test_evidence"]["status"] == "unknown"
    assert row["test_evidence"]["is_reachable"] is None
    assert row["reviewed_static_evidence"]["witnesses"]
    summary = (bundle.root.parent / "relocated" / "summary.md").read_text(encoding="utf-8")
    assert "Automatic entry point discovery" in summary and "Test evidence · **incomplete**" in summary
