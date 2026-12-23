"""Replay both isolated Python steps on external review fixtures."""
from pathlib import Path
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
