"""Exercise the composite action offline, substituting installation and upload."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts import ci
from scripts.inventory import target_environment


ACTION = Path(__file__).resolve().parents[1] / "action.yml"
SPEC = yaml.safe_load(ACTION.read_text(encoding="utf-8"))
SETUP, PREPARE, SCAN, BRIEF, EXPLAIN, UPLOAD, FINISH = SPEC["runs"]["steps"]
IMAGE = "sha256:" + "a" * 64
DRAFT_CONTEXT = {
    "GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_REF_TYPE", "GITHUB_SERVER_URL",
    "GITHUB_REPOSITORY", "GITHUB_REF_NAME", "GITHUB_RUN_ID", "GITHUB_WORKSPACE", "GITHUB_SHA",
}


def test_composite_action_contract():
    assert SPEC["runs"]["using"] == "composite"
    assert SETUP["uses"] == "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1"
    assert SETUP["with"]["token"] == ""
    assert UPLOAD["uses"] == "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"
    assert UPLOAD["continue-on-error"] is True
    assert UPLOAD["id"] == "upload" and SPEC["outputs"]["artifact-id"]["value"] == "${{ steps.upload.outputs.artifact-id }}"
    assert UPLOAD["with"]["name"] == SPEC["outputs"]["artifact-name"]["value"] == "${{ steps.scan.outputs.artifact }}"
    assert UPLOAD["with"]["path"] == "${{ steps.scan.outputs.report }}"
    assert UPLOAD["if"] == "always() && steps.scan.outputs.report != ''"
    assert FINISH["if"] == "always() && steps.scan.outputs.status != ''"
    assert FINISH["env"]["SCAN_STATUS"] == "${{ steps.scan.outputs.status }}"
    for step in (PREPARE, SCAN, BRIEF, EXPLAIN, FINISH):
        assert step["working-directory"] == "${{ runner.temp }}"
        assert step["shell"] == "python -I {0}"
        assert "${{" not in step["run"]
    assert PREPARE["env"]["DEFAULT_BRANCH"] == "${{ github.event.repository.default_branch }}"
    assert PREPARE["env"]["REQUEST_DRAFT"] == "${{ inputs.github-draft }}"
    assert BRIEF["env"] == {"SCAN_OPTIONS": "${{ steps.prepare.outputs.options }}"}
    assert "inputs.sca-brief == 'true'" in BRIEF["if"]
    for key in SPEC["inputs"].keys() - {"github-draft", "github-token", "sca-brief"}:
        if key.startswith("ai-"):
            assert "inputs." + key not in str([SETUP, PREPARE, SCAN, UPLOAD, FINISH])
            assert "inputs." + key in EXPLAIN["env"]["DEPREACH_" + key.replace("-", "_").upper()]
        else:
            assert PREPARE["env"][key.replace("-", "_").upper()] == "${{ inputs." + key + " }}"
    assert SPEC["inputs"]["github-token"]["default"] == ""
    assert "github-token" not in str(PREPARE)
    token = SCAN["env"]["DRAFT_TOKEN"]
    assert "inputs.github-draft == 'true'" in token and "inputs.github-token || ''" in token
    assert "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'" in token
    assert "github.ref_name == github.event.repository.default_branch" in token


def _direct_action_examples():
    guide = (ACTION.parent / "docs/CI.md").read_text(encoding="utf-8")
    section = guide.split("\n## GitHub Actions\n", 1)[1].split("\n## ", 1)[0]
    blocks = re.findall(r"^```yaml\n(.*?)^```", section, re.M | re.S)
    workflow, comparison = [yaml.load(block, Loader=yaml.BaseLoader) for block in blocks]
    return section, workflow, comparison


def test_direct_pr_workflow_matches_the_root_action():
    section, workflow, comparison = _direct_action_examples()
    assert workflow["on"] == ["pull_request"]
    assert workflow["permissions"] == {"contents": "read"}
    assert set(workflow["jobs"]) == {"scan"}
    job = workflow["jobs"]["scan"]
    assert job["runs-on"] == "ubuntu-latest" and set(job) == {"runs-on", "steps"}
    checkout, scan = job["steps"]
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", checkout["uses"])
    assert checkout["with"] == {"persist-credentials": "false"}
    commit = "ac3418805724166463a55cc0d6ede94fb480ab30"
    assert scan["uses"] == comparison[-1]["uses"] == f"akiracrying/DepReach@{commit}"
    assert f"[v0.3.5 commit](https://github.com/akiracrying/DepReach/commit/{commit})" in section
    assert scan["id"] == "depreach" and scan["with"] == {"fail-on": "critical"}
    assert set(scan) == {"id", "uses", "with"}
    outputs = set(re.findall(r"steps\.depreach\.outputs\.([a-z-]+)", section))
    assert outputs == {"exit-code", "report-path", "artifact-name", "artifact-id"}
    assert outputs <= SPEC["outputs"].keys()
    assert SPEC["outputs"]["exit-code"]["value"] == "${{ steps.scan.outputs.status }}"
    assert SPEC["outputs"]["report-path"]["value"] == "${{ steps.scan.outputs.report }}"


def test_documented_action_examples_use_declared_inputs_and_separate_write_permissions():
    docs = ACTION.parent / "docs"
    examples = []
    for guide in ("CI.md", "AUTOFIX.md"):
        for block in re.findall(r"^```yaml\n(.*?)^```", (docs / guide).read_text(encoding="utf-8"), re.M | re.S):
            if "uses: akiracrying/DepReach@" not in block:
                continue
            workflow = yaml.load(block, Loader=yaml.BaseLoader)
            jobs = workflow["jobs"].values() if isinstance(workflow, dict) else [{"steps": workflow}]
            for job in jobs:
                for step in job["steps"]:
                    if not step.get("uses", "").startswith("akiracrying/DepReach@"):
                        continue
                    inputs = step.get("with", {})
                    assert inputs.keys() <= SPEC["inputs"].keys()
                    if inputs.get("autofix") == "true":
                        assert set(workflow["on"]) <= {"workflow_dispatch", "schedule"}
                        assert "github.event.repository.default_branch" in job["if"]
                        assert workflow["permissions"] == {"contents": "read"}
                        assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
                        assert set(inputs) == {"autofix", "github-token"}
                    elif inputs.get("github-draft") == "true":
                        assert set(workflow["on"]) <= {"workflow_dispatch", "schedule"}
                        assert "github.event.repository.default_branch" in job["if"]
                        assert workflow["permissions"] == {"contents": "write", "pull-requests": "write"}
                        assert {"verify-image", "github-token"} <= inputs.keys()
                    else:
                        assert "github-token" not in inputs
                    examples.append(inputs)
    assert any("base-root" in example for example in examples)
    assert any("github-draft" in example for example in examples)


@pytest.fixture
def runner(tmp_path, monkeypatch):
    workspace = tmp_path / "checkout $(untrusted)"
    workspace.mkdir()
    temp = tmp_path / "runner temp"
    temp.mkdir()
    for key, value in {
        "RUNNER_OS": "Linux", "RUNNER_TEMP": temp, "GITHUB_WORKSPACE": workspace,
        "GITHUB_ACTION_PATH": ACTION.parent, "GITHUB_OUTPUT": temp / "output",
        "GITHUB_STEP_SUMMARY": temp / "summary", "GITHUB_TOKEN": "private",
        "GITHUB_EVENT_NAME": "pull_request", "DEFAULT_BRANCH": "main",
        "GITHUB_ACTIONS": "true", "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "main",
        "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "owner/repo",
        "GITHUB_SHA": "1" * 40, "GITHUB_RUN_ID": "12345",
        "PYTHONPATH": workspace, "PIP_INDEX_URL": "https://private.invalid",
    }.items():
        monkeypatch.setenv(key, str(value))
    for key, spec in SPEC["inputs"].items():
        if key != "github-token":
            env = "REQUEST_DRAFT" if key == "github-draft" else key.replace("-", "_").upper()
            monkeypatch.setenv(env, spec["default"])
    monkeypatch.delenv("DRAFT_TOKEN", raising=False)
    return workspace


def run_step(monkeypatch, *, real_scan=False, token=""):
    """Run the trusted step with subprocess calls intercepted at the runner boundary."""
    # Windows may launch a shell when platform.uname first reads the host version.
    host = target_environment()
    monkeypatch.setattr("scripts.inventory.default_environment", host.copy)
    calls = []

    def invoke(command, *, cwd, env, **options):
        argv = list(map(str, command))
        calls.append(argv)
        assert cwd.parent == Path(os.environ["RUNNER_TEMP"])
        assert Path(env["HOME"]).parent == cwd
        assert not {"GITHUB_TOKEN", "PIP_INDEX_URL", "PYTHONPATH", "GITHUB_OUTPUT"} & env.keys()
        assert "private" not in str(env)
        assert not options.get("shell")
        assert "--apply" not in argv and "--pull" not in argv and "draft-test-token" not in str(argv)
        if "--github-draft" in argv:
            assert argv[3] == "depreach"
            assert env["DEPREACH_GITHUB_TOKEN"] == token
            assert {k for k in env if k.startswith("GITHUB_")} == DRAFT_CONTEXT
            assert all(env[key] == os.environ[key] for key in DRAFT_CONTEXT)
        else:
            assert not DRAFT_CONTEXT.intersection(env)
            assert "DEPREACH_GITHUB_TOKEN" not in env and "draft-test-token" not in str(env)
        assert argv[1:3] == ["-I", "-m"]
        if argv[3] in ("venv", "pip"):
            assert "DRAFT_TOKEN" not in os.environ
            assert options["check"]
            return subprocess.CompletedProcess(command, 0)
        assert argv[3:6] == ["depreach", "ci", os.environ["GITHUB_WORKSPACE"]]
        assert Path(argv[0]) == cwd / "venv" / "bin" / "python"
        code = ci.main(argv[5:]) if real_scan else 4
        return subprocess.CompletedProcess(command, code)

    monkeypatch.setattr(subprocess, "run", invoke)
    exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
    options = Path(os.environ["GITHUB_OUTPUT"]).read_text().strip().removeprefix("options=")
    assert "draft-test-token" not in options
    monkeypatch.setenv("SCAN_OPTIONS", options)
    monkeypatch.setenv("DRAFT_TOKEN", token)
    exec(compile(SCAN["run"], "action.yml:scan", "exec"), {})
    outputs = dict(line.split("=", 1) for line in Path(os.environ["GITHUB_OUTPUT"]).read_text().splitlines())
    assert len(calls) == 3 and calls[0][3] == "venv"
    extra = "[node]" if (os.environ.get("REVIEWED_EVIDENCE") or os.environ.get("REACHABILITY_DIR")
                         or os.environ.get("SCA_BRIEF") == "true") else ""
    assert calls[1][3:] == ["pip", "--isolated", "install", str(ACTION.parent) + extra]
    assert calls[2][0] == calls[1][0]
    assert outputs["artifact"] == Path(outputs["report"]).parent.name
    return calls[2], outputs


@pytest.mark.parametrize("source", ["osv", "vdb"])
def test_online_command_preparation_and_missing_summary(runner, source, monkeypatch):
    if source == "osv":
        monkeypatch.setenv("SOURCE", source)
    command, outputs = run_step(monkeypatch)
    assert command[8:] == ["--fail-on", "never", "--source", source]
    assert outputs["status"] == "4"


@pytest.mark.parametrize("use_example,expected", [(False, "0"), (True, "1")])
def test_first_pr_without_credentials_reports_the_same_critical_finding(runner, monkeypatch, use_example, expected):
    _, workflow, _ = _direct_action_examples()
    for key in ("GITHUB_TOKEN", "PIP_INDEX_URL", "DEPREACH_AI_KEY", "DEPREACH_GITHUB_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    assert os.environ["FAIL_ON"] == "never" and os.environ["AI_MODE"] == "off"
    assert os.environ["SCA_BRIEF"] == os.environ["AUTOFIX"] == "false"
    if use_example:
        inputs = workflow["jobs"]["scan"]["steps"][-1]["with"]
        monkeypatch.setenv("FAIL_ON", inputs["fail-on"])

    (runner / "requirements.txt").write_text("demo==1.0\n", encoding="utf-8")
    snapshot = runner.parent / "advisories.json"
    snapshot.write_text(json.dumps([{
        "id": "TEST-CRITICAL", "database_specific": {"severity": "CRITICAL"},
        "affected": [{"package": {"name": "demo", "ecosystem": "PyPI"}, "versions": ["1.0"]}],
    }]), encoding="utf-8")
    # Replace the default VDB lookup with an offline fixture for both runs.
    monkeypatch.setenv("ADVISORIES", str(snapshot))
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert "--offline" in command
    assert not {"--github-draft", "--allow-pypi", "--allow-npm", "--verify-image"} & set(command)
    assert outputs["status"] == expected
    report = Path(outputs["report"])
    assert "TEST-CRITICAL" in (report / "findings.json").read_text(encoding="utf-8")
    assert json.loads((report / "summary.json").read_bytes())["policy"]["triggered"] is use_example


def test_policy_failure_still_prepares_job_summary_and_artifacts(runner, monkeypatch, capsys):
    path = runner / "requirements.txt"
    path.write_text("demo==1.0\n", encoding="utf-8")
    (runner / "depreach.py").write_text("raise SystemExit(44)", encoding="utf-8")
    snapshot = runner.parent / "trusted advisories.json"
    snapshot.write_text(json.dumps([{"id": "TEST-1", "affected": [
        {"package": {"name": "demo", "ecosystem": "PyPI"}, "versions": ["1.0"]}
    ]}]), encoding="utf-8")
    monkeypatch.setenv("ADVISORIES", str(snapshot))
    monkeypatch.setenv("FAIL_ON", "any")
    monkeypatch.setenv("OMIT_DEV", "true")
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert {"--offline", "--omit-dev", "--advisories"} <= set(command)
    report = Path(outputs["report"])
    assert "--source" not in command
    assert outputs["status"] == "1", json.loads((report / "summary.json").read_text())["errors"]
    assert {"summary.json", "findings.json", "summary.md", "results.sarif"} <= {p.name for p in report.iterdir()}
    assert (report / "summary.md").read_bytes() == Path(os.environ["GITHUB_STEP_SUMMARY"]).read_bytes()
    assert "policy_failed" in (report / "summary.md").read_text(encoding="utf-8")
    assert path.read_text(encoding="utf-8") == "demo==1.0\n"
    assert "untrusted" not in capsys.readouterr().out


def test_comparison_inputs_remain_single_arguments(runner, monkeypatch):
    base = str(runner / "base $(ignored)")
    monkeypatch.setenv("BASE_ROOT", base)
    monkeypatch.setenv("NEW_ONLY", "true")
    monkeypatch.setenv("REQUIRE_COMPLETE", "true")
    command, _ = run_step(monkeypatch)
    assert {"--new-only", "--require-complete"} <= set(command)
    assert command[command.index("--base-root") + 1] == base


def test_supply_gate_defaults_off_even_if_environment_key_is_absent(runner, monkeypatch):
    assert SPEC["inputs"]["fail-on-supply-chain"]["default"] == "false"
    monkeypatch.delenv("FAIL_ON_SUPPLY_CHAIN")
    monkeypatch.setenv("BASE_ROOT", str(runner / "base"))
    command, _ = run_step(monkeypatch)
    assert "--base-root" in command and "--fail-on-supply-chain" not in command


@pytest.mark.parametrize("event", ["pull_request", "schedule", "workflow_dispatch"])
def test_supply_gate_with_explicit_base_is_read_only(runner, event, monkeypatch):
    base = str(runner / "base $(ignored)")
    monkeypatch.setenv("BASE_ROOT", base)
    monkeypatch.setenv("FAIL_ON_SUPPLY_CHAIN", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    command, _ = run_step(monkeypatch, token="draft-test-token")
    assert command.count("--fail-on-supply-chain") == 1
    assert command[command.index("--base-root") + 1] == base
    assert not {"--new-only", "--github-draft", "--apply", "--verify-image"} & set(command)


@pytest.mark.parametrize("event", ["pull_request", "schedule", "workflow_dispatch"])
@pytest.mark.parametrize("case", ["missing_base", "relative_base", "draft", "invalid_bool"])
def test_bad_supply_mode_stops_before_installation(runner, monkeypatch, event, case):
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("FAIL_ON_SUPPLY_CHAIN", "true" if case != "invalid_bool" else "TRUE")
    if case != "missing_base":
        monkeypatch.setenv("BASE_ROOT", "relative" if case == "relative_base" else str(runner / "base"))
    if case == "draft":
        monkeypatch.setenv("ALLOW_NPM", "true")
        monkeypatch.setenv("REQUEST_DRAFT", "true")
        monkeypatch.setenv("VERIFY_IMAGE", IMAGE)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unexpected child process"))
    with pytest.raises(SystemExit):
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
    assert "Blocked" in Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text()


def test_search_requires_registry_opt_in(runner, monkeypatch):
    monkeypatch.setenv("SEARCH_ALTERNATIVES", "true")
    with pytest.raises(SystemExit):
        run_step(monkeypatch)


def test_registry_opt_in_on_pull_request_does_not_enable_delivery(runner, monkeypatch):
    monkeypatch.setenv("ALLOW_NPM", "true")
    monkeypatch.setenv("SEARCH_ALTERNATIVES", "true")
    monkeypatch.setenv("ALLOW_PYPI", "true")
    monkeypatch.setenv("ADVISORIES", str(runner.parent / "trusted.json"))
    command, _ = run_step(monkeypatch, token="draft-test-token")
    assert {"--allow-npm", "--allow-pypi", "--advisories", "--search-alternatives"} <= set(command)
    assert not {"--github-draft", "--offline", "--verify-image"} & set(command)


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
@pytest.mark.parametrize("image", [IMAGE, "registry.example/checks/linux@" + IMAGE])
def test_draft_context_only_reaches_depreach(runner, monkeypatch, event, image):
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("REQUEST_DRAFT", "true")
    monkeypatch.setenv("ALLOW_PYPI", "true")
    monkeypatch.setenv("VERIFY_IMAGE", image)
    command, outputs = run_step(monkeypatch, token="draft-test-token")
    assert "--github-draft" in command and "--allow-pypi" in command
    assert command[command.index("--verify-image") + 1] == image
    assert "draft-test-token" not in str(outputs)


def test_verify_only_never_forwards_a_token(runner, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("ALLOW_NPM", "true")
    monkeypatch.setenv("VERIFY_IMAGE", IMAGE)
    command, _ = run_step(monkeypatch, token="draft-test-token")
    assert "--verify-image" in command and "--github-draft" not in command


@pytest.mark.parametrize("changes", [
    {"GITHUB_EVENT_NAME": "pull_request", "REQUEST_DRAFT": "false"},
    {"GITHUB_EVENT_NAME": "pull_request_target", "REQUEST_DRAFT": "false"},
    {"GITHUB_EVENT_NAME": "merge_group", "REQUEST_DRAFT": "false"},
    {"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_EVENT_NAME": "push"},
    {"GITHUB_REF_NAME": "other"}, {"GITHUB_REF_TYPE": "tag"}, {"DEFAULT_BRANCH": ""},
    {"GITHUB_REPOSITORY": "../private"}, {"GITHUB_SHA": "short"}, {"GITHUB_WORKSPACE": "../elsewhere"},
    {"GITHUB_RUN_ID": "invalid"}, {"VERIFY_IMAGE": "a" * 320 + "@" + IMAGE},
    {"VERIFY_IMAGE": "image:latest"}, {"VERIFY_IMAGE": "sha256:abc"}, {"VERIFY_IMAGE": ""},
    {"ALLOW_NPM": "false"}, {"OMIT_DEV": "true"}, {"BASE_ROOT": "base"},
    {"GITHUB_SERVER_URL": "https://other.invalid"}, {"REQUEST_DRAFT": "1"},
])
def test_invalid_trust_context_refuses_before_install(runner, monkeypatch, changes):
    env = {"GITHUB_EVENT_NAME": "schedule", "REQUEST_DRAFT": "true", "ALLOW_NPM": "true",
           "VERIFY_IMAGE": IMAGE, **changes}
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unexpected child process"))
    with pytest.raises(SystemExit):
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
    assert "Blocked" in Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text()


def test_missing_draft_token_cannot_use_ambient_credentials(runner, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("REQUEST_DRAFT", "true")
    monkeypatch.setenv("ALLOW_NPM", "true")
    monkeypatch.setenv("VERIFY_IMAGE", IMAGE)
    with pytest.raises(SystemExit, match="Missing draft token"):
        run_step(monkeypatch)
    assert "github-token" in Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text()


@pytest.mark.parametrize("key, value", [
    ("FAIL_ON", "--apply"), ("SOURCE", "$(unexpected)"), ("BASE_ROOT", "../base"),
    ("ADVISORIES", "--apply"), ("NEW_ONLY", "true"), ("OMIT_DEV", "1"), ("RUNNER_OS", "Windows"),
])
def test_bad_input_stops_before_installation(runner, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unexpected child process"))
    with pytest.raises(SystemExit):
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
    assert "Blocked" in Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text()


@pytest.mark.parametrize("code", [0, 1, 3, 4])
def test_final_runner_shell_returns_original_status(tmp_path, code):
    script = tmp_path / "return status.py"
    script.write_text(FINISH["run"], encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", script], cwd=tmp_path, env={**os.environ, "SCAN_STATUS": str(code)})
    assert result.returncode == code
