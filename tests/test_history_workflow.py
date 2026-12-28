"""The test-only push reads one saved report without expanding production event permissions."""
from pathlib import Path

import pytest
import yaml

from tests import history_example


_ROOT = Path(__file__).resolve().parents[1]


def test_test_run_reads_one_known_artifact_with_a_read_only_token():
    tests = yaml.safe_load((_ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8"))["jobs"]
    job = tests["history_smoke"]
    assert job["permissions"] == {"contents": "read", "actions": "read"}
    assert "github.event_name == 'push'" in job["if"] and "startsWith(github.ref_name, 'codex/ci-')" in job["if"]
    assert job["needs"] == "watch_smoke"
    assert tests["watch_smoke"]["outputs"] == {"saved": "${{ steps.repeated.outputs.artifact-id }}"}
    checkout, verify, download, check = job["steps"]
    assert checkout["with"]["persist-credentials"] is False
    assert verify["env"]["SAVED_ID"] == download["with"]["artifact-ids"] == "${{ needs.watch_smoke.outputs.saved }}"
    assert verify["env"]["DEPREACH_HISTORY_TOKEN"] == download["with"]["github-token"] == "${{ github.token }}"
    assert verify["run"] == "python3 -I -S tests/history_example.py"
    assert download["with"]["merge-multiple"] == "true" and download["with"]["run-id"] == "${{ github.run_id }}"
    assert download["with"]["path"] == "${{ runner.temp }}/specific-report"
    assert check["run"] == 'python3 -I -S tests/watch_example.py repeat "$RUNNER_TEMP/specific-report"'


def _context():
    return {
        "GITHUB_REPOSITORY": "owner/repo", "GITHUB_REPOSITORY_ID": "17", "GITHUB_RUN_ID": "45",
        "GITHUB_RUN_NUMBER": "11", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "a" * 40,
        "GITHUB_EVENT_NAME": "push", "GITHUB_REF_NAME": "codex/ci-example",
        "GITHUB_REF_TYPE": "branch", "SAVED_ID": "29", "DEPREACH_HISTORY_TOKEN": "private",
        "GITHUB_SERVER_URL": "https://github.com", "GITHUB_API_URL": "https://api.github.com",
    }


@pytest.mark.parametrize("value", ["", "-1", "0", "012", "1.5", "1,2", str(2**53), "29\n"])
def test_unusable_id_never_reaches_the_api(value):
    with pytest.raises(ValueError):
        history_example.check(None, dict(_context(), SAVED_ID=value))


@pytest.mark.parametrize("branch,workflow,other", [
    ("codex/ci-example", "tests.yml", "release.yml"),
    ("main", "release.yml", "tests.yml"),
])
@pytest.mark.parametrize("case", ["valid", "other_branch", "other_source", "wrong_workflow", "other_caller", "expired"])
def test_live_probe_contract_without_network(monkeypatch, case, capsys, branch, workflow, other):
    selector = history_example._selector()
    env = dict(_context(), GITHUB_REF_NAME=branch)
    repo = {"id": 17, "full_name": "owner/repo"}
    run = {
        "id": 45, "run_number": 11, "run_attempt": 1, "workflow_id": 88,
        "head_branch": env["GITHUB_REF_NAME"], "head_sha": env["GITHUB_SHA"],
        "event": "push", "conclusion": None, "status": "in_progress",
        "repository": repo, "head_repository": repo, "path": ".github/workflows/" + workflow,
    }
    origin = {
        "id": 45, "repository_id": 17, "head_repository_id": 17,
        "head_sha": run["head_sha"], "head_branch": run["head_branch"],
    }
    item = {
        "id": 29, "workflow_run": origin, "name": "depreach-watch-1234567_", "size_in_bytes": 1000,
        "digest": "sha256:" + "f" * 64, "expired": case == "expired",
    }
    if case == "other_branch":
        origin["head_branch"] = "elsewhere"
    elif case == "other_source":
        origin["head_repository_id"] += 1
    elif case == "wrong_workflow":
        run["path"] = ".github/workflows/depreach-watch.yml"
    elif case == "other_caller":
        run["path"] = ".github/workflows/" + other

    def fake(ctx, token):
        assert token == env["DEPREACH_HISTORY_TOKEN"]
        assert ctx.workflow == ".github/workflows/" + workflow
        return {
            "/actions/runs/45": run,
            "/actions/runs/45/artifacts?per_page=100": {"artifacts": [{"id": 28}, item]},
        }.__getitem__

    monkeypatch.setattr(selector, "github", fake)
    if case == "valid":
        history_example.check(selector, env)
        assert "Verified" in capsys.readouterr().out
    else:
        with pytest.raises(ValueError):
            history_example.check(selector, env)
