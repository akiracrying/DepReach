"""Check the profile's contract across pipeline generation, action and CLI."""
from pathlib import Path

import pytest
import yaml

from scripts import ci, ci_setup, isolated_tests
from tests.test_action import runner, run_step
from tests.test_ci_npm import read, repo, scan, write


IMAGE = isolated_tests.NODE_IMAGE
REVISION = ["--action-sha", "f" * 40]
ARGS = ["--verify-node", "--allow-npm", "--download-npm-archives"]


def test_node_draft_generator_pins_image_and_restricts_credentials(tmp_path, capsys):
    assert ci_setup.main([str(tmp_path), *REVISION, "--node-draft"]) == 0
    flow = yaml.safe_load(capsys.readouterr().out)
    assert flow["on"] == {"workflow_dispatch": {}}
    job = flow["jobs"]["propose"]
    assert "default_branch" in job["if"] and job["env"]["CHECK_IMAGE"] == IMAGE
    assert IMAGE in (Path(__file__).parents[1] / ".github/workflows/tests.yml").read_text(encoding="utf-8")
    inputs = job["steps"][-1]["with"]
    assert all(inputs[key] == "true" for key in ["verify-node", "allow-npm", "download-npm-archives", "github-draft"])
    assert "allow-pypi" not in inputs
    assert inputs["github-token"] == "$" + "{{ github.token }}"


@pytest.mark.parametrize("event", ["pull_request", "workflow_dispatch", "push", "pull_request_target", "schedule"])
def test_profile_is_limited_to_trusted_default_branch_jobs(runner, monkeypatch, event):
    for key, value in {"GITHUB_EVENT_NAME": event, "VERIFY_IMAGE": IMAGE, "VERIFY_NODE": "true",
                       "DOWNLOAD_NPM_ARCHIVES": "true", "ALLOW_NPM": "true"}.items():
        monkeypatch.setenv(key, value)
    if event not in {"workflow_dispatch", "schedule"}:
        with pytest.raises(SystemExit):
            run_step(monkeypatch)
        return
    command, _ = run_step(monkeypatch)
    assert set(ARGS) <= set(command)
    assert command[command.index("--verify-image") + 1] == IMAGE


@pytest.mark.parametrize("key,value", [
    ("NODE_VERSION", "22.14.0"), ("TARGET_OS", "win32"), ("TARGET_CPU", "arm64"),
    ("LIBC", "musl"), ("OMIT_DEV", "true"),
])
def test_deployment_disagreement_blocks_before_installation(runner, key, value, monkeypatch):
    for field, setting in {"GITHUB_EVENT_NAME": "workflow_dispatch", "VERIFY_IMAGE": IMAGE,
                           "VERIFY_NODE": "true", "DOWNLOAD_NPM_ARCHIVES": "true",
                           "ALLOW_NPM": "true", key: value}.items():
        monkeypatch.setenv(field, setting)
    with pytest.raises(SystemExit, match="Linux x64 glibc"):
        run_step(monkeypatch)


@pytest.mark.parametrize("args", [
    ["--download-npm-archives"], ["--verify-node"], ["--verify-node", "--npm-archive-cache", "assets"],
    [*ARGS, "--omit-dev"], [*ARGS, "--verify-python", "pytest"], [*ARGS, "--target-os", "win32"],
    [*ARGS, "--node-version", "24.0.0"], [*ARGS, "--libc", "musl"], [*ARGS, "--target-cpu", "arm64"],
    [*ARGS, "--npm-archive-cache", "../wheels"], [*ARGS, "--offline"],
    ["--verify-node", "--download-npm-archives", "--npm-releases", "npm.json"],
    ["--verify-node", "--allow-npm", "--npm-archive-cache", "./cache"],
])
def test_unsupported_node_verification_inputs_fail_before_work(args):
    with pytest.raises(SystemExit) as exc:
        ci.main(args)
    assert exc.value.code == 2


@pytest.mark.parametrize("workflow", [[], ["--new-only"], ["--draft-image", IMAGE]])
def test_custom_node_target_reaches_action_and_scanner(runner, monkeypatch, capsys, workflow):
    args = ["--node-version", "22.14.0", "--target-os", "linux", "--target-cpu", "x64", "--libc", "glibc"]
    assert ci_setup.main([str(runner), *REVISION, *workflow, *args]) == 0
    flow = yaml.safe_load(capsys.readouterr().out)
    job = next(iter(flow["jobs"].values()))
    steps = [s for s in job["steps"] if s.get("uses", "").startswith("akiracrying/")]
    assert len(steps) == (2 if "--new-only" in workflow else 1)
    for option, value in zip(args[::2], args[1::2]):
        key = option[2:]
        assert all(step["with"][key] == value for step in steps)
        monkeypatch.setenv(key.replace("-", "_").upper(), value)
    command, _ = run_step(monkeypatch)
    for option, value in zip(args[::2], args[1::2]):
        assert command[command.index(option) + 1] == value


@pytest.mark.parametrize("key,value", [
    ("node-version", "22"), ("node-version", "24.22.3\n--apply"), ("target-cpu", "--apply"),
    ("target-os", "x\n"), ("libc", "other"),
])
def test_invalid_profile_options_are_rejected(runner, monkeypatch, key, value):
    with pytest.raises(SystemExit):
        ci_setup.main([str(runner), *REVISION, "--" + key, value])
    monkeypatch.setenv(key.upper().replace("-", "_"), value)
    with pytest.raises(SystemExit):
        run_step(monkeypatch)


@pytest.mark.parametrize("target,expected", [(None, False), ("16.0.0", False), ("22.14.0", True)])
def test_node_engine_constraint_needs_a_matching_target(repo, target, expected):
    manifest = read(repo / "package.json")
    lock = read(repo / "package-lock.json")
    manifest["engines"] = lock["packages"][""]["engines"] = {"node": ">=18"}
    write(repo / "package.json", manifest)
    write(repo / "package-lock.json", lock)
    extra = ["--node-version", target] if target else []
    output, summary = scan(repo, "--apply", *extra)
    assert bool(summary["applied"]) == expected
    assert summary["node_version"] == target
    assert bool(read(output / "project-0001/inventory.json")["reasons"]) != expected


@pytest.mark.parametrize("profile", [True, False])
def test_blocking_policy_never_claims_an_unrun_verification_is_eligible(repo, profile):
    verification = (["--verify-node", "--npm-archive-cache", str(repo.parent / "cache")]
                    if profile else ["--verify-image", IMAGE])
    output, report = scan(repo, "--apply", "--fail-on", "any", *verification)
    assert report["exit_code"] == 1 and not report["applied"]
    proposal = read(output / "project-0001/proposal.json")
    assert proposal["project_tests"] == "not_run" and proposal["apply_eligible"] is False
