"""Check generated read-only review jobs against authored fixtures."""
import subprocess
import sys

import pytest
import yaml

from scripts import ci_setup
from tests.test_ci_setup import ACTION, CHECKOUT, GH
from tests.test_component_setup import _preview, _snapshot, repo


REVIEW = [".", *GH, "--reachability"]
PATH = ".github/workflows/depreach-reachability.yml"
DIRECTORY = "$" + "{{ runner.temp }}/depreach-reviewed"
RUN = "${{ vars.DEPREACH_EVIDENCE_RUN_ID }}"
ARTIFACT = "${{ vars.DEPREACH_EVIDENCE_ARTIFACT_ID }}"
DIGEST = "${{ vars.DEPREACH_EVIDENCE_SHA256 }}"
REVIEW_INPUTS = {"reachability-dir": DIRECTORY, "evidence-run-id": RUN, "evidence-sha256": DIGEST}


def test_preview_is_an_isolated_workflow_and_writes_only_on_request(repo, capsys):
    (workflow,), log = _preview(repo, capsys, REVIEW)
    assert "DEPREACH_EVIDENCE_RUN_ID" in log.err and "DEPREACH_EVIDENCE_ARTIFACT_ID" in log.err
    assert "DEPREACH_EVIDENCE_SHA256" in log.err
    assert workflow["on"] == {"workflow_dispatch": {}}
    assert workflow["permissions"] == {"actions": "read", "contents": "read"}
    job, = workflow["jobs"].values()
    assert job["runs-on"] == "ubuntu-latest"
    for guard in ("github.event.repository.fork == false", "github.ref_type == 'branch'",
                  "github.ref_name == github.event.repository.default_branch"):
        assert guard in job["if"]
    require, checkout, download, scan, confirm = job["steps"]
    assert checkout == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
    assert require["env"] == {"BUILD_RUN": RUN, "BUILD_ARTIFACT": ARTIFACT, "BUILD_SHA256": DIGEST}
    assert "vars." not in require["run"]
    assert download["uses"] == "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131"
    assert download["with"] == {
        "path": DIRECTORY, "run-id": require["env"]["BUILD_RUN"],
        "artifact-ids": require["env"]["BUILD_ARTIFACT"], "merge-multiple": "true",
        "github-token": "$" + "{{ github.token }}",
    }
    assert scan == {"id": "scan", "uses": ACTION, "with": {**REVIEW_INPUTS, "fail-on": "never"}}
    assert confirm["env"] == {"REPORT_ID": "${{ steps.scan.outputs.artifact-id }}"}
    assert ci_setup.main([*REVIEW, "--write"]) == 0
    before = _snapshot(repo)
    assert set(before) == {PATH} and yaml.safe_load(before[PATH]) == workflow
    assert ci_setup.main([*REVIEW, "--write", "--daily"]) == 4
    assert _snapshot(repo) == before


@pytest.mark.parametrize("scope", ["dependencies", "reachability", None])
def test_review_does_not_pass_inputs_or_expand_explicit_ai_scope_to_other_jobs(repo, capsys, scope):
    args = [*REVIEW, "--autopilot", "--ai-preview", "--source", "osv"]
    workflows, _ = _preview(repo, capsys, args + (["--ai-scope", scope] if scope else []))
    scan, monitor, review = workflows
    assert "DEPREACH_EVIDENCE" not in str([scan, monitor])
    assert "reachability-dir" not in str([scan, monitor])
    assert ("ai-mode" in str(scan)) == (scope != "reachability")
    assert "ai-mode" not in str(monitor)
    assert review["on"] == {"workflow_dispatch": {}, "schedule": [{"cron": "47 5 * * *"}]}
    inputs = review["jobs"]["reachability"]["steps"][-2]["with"]
    expected = {**REVIEW_INPUTS, "fail-on": "high", "source": "osv"}
    if scope != "dependencies":
        expected.update({"ai-mode": "preview", "ai-scope": "reachability"})
    assert inputs == expected


@pytest.mark.parametrize("flags", [
    ["--new-only"], ["--autofix"], ["--platform", "gitlab"], ["--ai-scope", "reachability"],
    ["--ai-preview", "--ai-scope", "dependencies"], ["--watch", "any"], ["--node-draft"],
])
def test_reject_incompatible_setup_before_writing(repo, flags):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([*REVIEW, "--write", *flags])
    assert exc.value.code == 2 and not _snapshot(repo)


@pytest.mark.skipif(sys.platform != "linux", reason="Run the generated Bash guard on Linux")
def test_approved_artifact_selection_is_one_id_and_a_new_directory(tmp_path):
    assert ci_setup.main([str(tmp_path), *REVIEW[1:], "--write"]) == 0
    job = yaml.safe_load((tmp_path / PATH).read_bytes())["jobs"]["reachability"]
    script = job["steps"][0]["run"]

    def allowed(run="123", artifact="4", digest="1b" * 32):
        env = {"RUNNER_TEMP": str(tmp_path), "BUILD_RUN": run, "BUILD_ARTIFACT": artifact, "BUILD_SHA256": digest}
        return subprocess.run(["/bin/bash", "--noprofile", "--norc", "-e", "-c", script], env=env,
                              cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, timeout=10).returncode == 0

    assert allowed()
    for bad in ("", "0", "1,2", "012", "1" * 17, "8\n9", "*.zip"):
        assert not allowed(run=bad) and not allowed(artifact=bad)
    for bad in ("", "a" * 63, "1" * 65, "B" * 64, "g" * 64, "1" * 64 + "\n", "*.zip"):
        assert not allowed(digest=bad)
    (tmp_path / "depreach-reviewed").mkdir()
    assert not allowed()
