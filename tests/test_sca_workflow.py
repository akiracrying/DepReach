"""Verify the public SCA entry point without provider, registry or GitHub writes."""
import os
from pathlib import Path
import subprocess

import pytest
import yaml

from scripts import action_explain, ci_setup, sca_brief
from scripts.sca_workflow import CHECK, MAINTENANCE
from tests.test_action import BRIEF, EXPLAIN, FINISH, SPEC, run_step, runner
from tests.test_ci import read, write
from tests.test_ci_setup import ACTION, CHECKOUT, GH


def generate(root, capsys, *args):
    assert ci_setup.main([str(root), *GH, "--sca", *args]) == 0
    preview = capsys.readouterr()
    assert "registry downloads" in preview.err
    return tuple(yaml.safe_load_all(preview.out))


@pytest.mark.parametrize("options,source,fail", [
    ([], "vdb", "critical"),
    (["--source", "osv", "--require-complete", "--fail-on", "high"], "osv", "high"),
])
def test_one_public_check_pinned_permissions_and_maintenance(tmp_path, capsys, options, source, fail):
    scan, maintenance = generate(tmp_path, capsys, *options)
    assert not list(tmp_path.iterdir())
    assert ci_setup.main([str(tmp_path), *GH, "--sca", *options, "--write"]) == 0
    assert [yaml.safe_load((tmp_path / name).read_bytes()) for name in (CHECK, MAINTENANCE)] == [scan, maintenance]
    assert set(scan["on"]) == {"pull_request", "merge_group", "push", "workflow_call"}
    assert scan["on"]["push"] == {"tags": ["v*"]}
    assert scan["permissions"] == maintenance["permissions"] == {"contents": "read", "actions": "read"}
    assert set(scan["jobs"]) == {"depreach-sca"}
    job = scan["jobs"]["depreach-sca"]
    assert job["runs-on"] == "ubuntu-latest" and "permissions" not in job
    assert "write" not in str(scan) and "continue-on-error" not in str(scan)
    checkout, access, main, approval, restore, calls, reports = job["steps"]
    assert checkout == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
    assert "github.event.repository.fork == false" in access["if"]
    assert "github.ref_name == github.event.repository.default_branch" in access["if"]
    assert "workflow_dispatch" in access["if"] and "schedule" in access["if"]
    assert "if" not in main and "steps.access.outputs.review == 'true'" in approval["if"]
    assert "steps.approval.outcome == 'success'" in restore["if"]
    assert "steps.restore.outcome == 'success'" in calls["if"]
    assert reports["if"] == "!cancelled()"
    for index, step in enumerate((main, calls)):
        inputs = step["with"]
        assert step["uses"] == ACTION and inputs.keys() <= SPEC["inputs"].keys()
        assert inputs["fail-on"] == fail and inputs["source"] == source
        assert inputs["sca-brief"] == "true" and inputs["ai-scope"] == "auto"
        assert ("require-complete" in inputs) == bool(options)
        op = "==" if index else "!="
        for key in ("ai-mode", "ai-key"):
            assert f"steps.access.outputs.review {op} 'true'" in inputs[key]
            assert "steps.access.outputs.live == 'true'" in inputs[key]
        assert "github-token" not in inputs
    assert set(maintenance["on"]) == {"schedule", "workflow_dispatch"}
    caller, repair = (maintenance["jobs"][key] for key in ("depreach-sca", "repair"))
    assert caller["uses"] == "./" + CHECK and set(caller["secrets"]) == {"DEPREACH_AI_KEY"}
    assert repair["needs"] == "depreach-sca" and caller["if"] in repair["if"]
    assert "needs.depreach-sca.outputs.checked == 'true'" in repair["if"]
    assert "vars.DEPREACH_REPAIRS != 'off'" in repair["if"] and "!cancelled()" in repair["if"]
    assert repair["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert "secrets." not in str(repair)
    checkout2, draft, confirm = repair["steps"]
    assert checkout == checkout2 and draft["uses"] == ACTION
    assert draft["with"] == {"autofix": "true", "fail-on": "never", "source": source, "ai-mode": "preview",
                             "ai-scope": "auto", "github-token": "${{ github.token }}"}
    assert "steps.draft.outputs.artifact-id" in str(confirm)


@pytest.mark.parametrize("extra", [
    ["--new-only"], ["--allow-go"], ["--autopilot"], ["--autofix"], ["--platform", "gitlab"],
    ["--watch", "any"], ["--reachability"], ["--ai-preview"], ["--daily"], ["--python-version", "3.11"],
])
def test_incompatible_options_refused_before_writing(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *GH, "--sca", "--write", *extra])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())


@pytest.mark.parametrize("existing", [CHECK, MAINTENANCE, ".github/workflows/depreach-updates.yml"])
def test_do_not_mix_schedules_or_overwrite_a_draft_job(tmp_path, existing):
    path = tmp_path / existing
    path.parent.mkdir(parents=True)
    path.write_bytes(b"keep")
    for option in ("--sca", "--autopilot"):
        assert ci_setup.main([str(tmp_path), *GH, option, "--write"]) == 4
        assert list(path.parent.iterdir()) == [path] and path.read_bytes() == b"keep"


@pytest.mark.parametrize("severity,expected", [("CRITICAL", 1), ("HIGH", 0)])
def test_composite_policy_survives_brief_and_ai_preview(runner, monkeypatch, severity, expected):
    (runner / "requirements.txt").write_text("demo==1.0\n", encoding="utf-8")
    (runner / "app.py").write_text("import demo as dep\ndep.private_operation()\n")
    monkeypatch.setenv("SCA_BRIEF", "true")
    snapshot = write(runner.parent / "db.json", [{
        "id": "TEST-1", "database_specific": {"severity": severity},
        "affected": [{"package": {"name": "demo", "ecosystem": "PyPI"}, "versions": ["1.0"]}],
    }])
    monkeypatch.setenv("ADVISORIES", str(snapshot))
    monkeypatch.setenv("FAIL_ON", "critical")
    _, outputs = run_step(monkeypatch, real_scan=True)
    assert outputs["status"] == str(expected)
    root = Path(outputs["report"])
    original = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    monkeypatch.setenv("DEPREACH_AI_MODE", "preview")
    monkeypatch.setenv("DEPREACH_AI_SCOPE", "auto")
    monkeypatch.setenv("DEPREACH_AI_PROVIDER", "openai")

    def invoke(command, cwd, env, **kwargs):
        module = command[-2]
        assert command[-1] == root and cwd == root.parent
        assert not env.keys() & {"GITHUB_TOKEN", "DRAFT_TOKEN", "DEPREACH_AI_KEY", "DEPREACH_GITHUB_TOKEN"}
        with monkeypatch.context() as context:
            context.setattr(os, "environ", dict(env))
            target = {"scripts.sca_brief": sca_brief, "scripts.action_explain": action_explain}[module]
            code = target.main([str(root)])
        assert code == 0
        return subprocess.CompletedProcess(command, code)

    monkeypatch.setattr(subprocess, "run", invoke)
    for step in (BRIEF, EXPLAIN):
        exec(compile(step["run"], "action.yml", "exec"), {})
        if step is BRIEF:
            order = Path(os.environ["GITHUB_OUTPUT"]).read_text().split("priority=")[-1].strip()
            assert order == "[[1, 1]]"
            monkeypatch.setenv("DEPREACH_REVIEW_PRIORITY", order)
    assert read(root / "sca-brief.json")["policy_triggered"] is bool(expected)
    assert read(root / "sca-brief.json")["entries"][0]["application"]["kind"] == "package_call"
    assert "private_operation" in (root / "sca-brief.html").read_text(encoding="utf-8")
    assert "private_operation" not in (root / "ai-review.json").read_text(encoding="utf-8")
    assert read(root / "ai-review.json")["dry_run"] is True
    assert "DepReach next actions" in Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert all(p.read_bytes() == value for p, value in original.items())
    monkeypatch.setenv("SCAN_STATUS", outputs["status"])
    with pytest.raises(SystemExit) as result:
        exec(compile(FINISH["run"], "action.yml", "exec"), {})
    assert result.value.code == expected


@pytest.mark.skipif(os.name == "nt", reason="Run the generated Ubuntu Bash steps on Linux")
@pytest.mark.parametrize("branch,scan,review,artifact,calls,eligible,code", [
    ("main", "0", "false", "99", "", True, 0),
    ("main", "1", "true", "99", "1", True, 0),
    ("Main", "1", "false", "99", "", False, 0),
    ("main", "3", "false", "99", "", False, 0),
    ("main", "4", "false", "99", "", False, 0),
    ("main", "1", "true", "99", "3", False, 0),
    ("main", "1", "true", "99", "", False, 1),
    ("main", "0", "false", "", "", False, 1),
])
def test_only_valid_default_branch_reports_can_start_repairs(
        tmp_path, capsys, branch, scan, review, artifact, calls, eligible, code):
    flow, _ = generate(tmp_path, capsys)
    steps = flow["jobs"]["depreach-sca"]["steps"]
    out = tmp_path / "outputs"
    out.touch()
    env = dict(DEFAULT_BRANCH="main", GITHUB_REF_NAME=branch, LIVE="false", REVIEW=review, GITHUB_OUTPUT=str(out))
    subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", steps[1]["run"]], env=env, check=True)
    data = dict(line.split("=") for line in out.read_text().splitlines())
    env.update(TRUSTED=data.get("trusted", ""), SCAN_CODE=scan, CALL_CODE=calls, REPORT=artifact,
               CALLS="123" if calls else "")
    result = subprocess.run(["/bin/bash", "-eo", "pipefail", "-c", steps[-1]["run"]], env=env)
    assert result.returncode == code and ("checked=true" in out.read_text()) == eligible
