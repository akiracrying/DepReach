"""Replay pnpm setup and subsequent monitoring without invoking an external service."""
import re
import shutil

import pytest
import yaml

from scripts import ci_setup, watch
from scripts.isolated_tests import NODE_IMAGE, PYTHON_IMAGE
from tests.test_ci import read
from tests.test_ci_profile import _npm, _python
from tests.test_ci_setup import CHECKOUT
from tests.test_component_setup import CRON, MANUAL, NODE, PR, SCAN, UPDATE, _snapshot
from tests.test_github_pr import forbid_network, job
from tests.test_pnpm_draft import _COMPONENT, _run, _scenario, forbid_programs
from tests.test_pnpm_node_smoke import _fixture
from tests.test_watch_component import _result


_SHA = "f" * 40
_ACTION = "akiracrying/DepReach@" + _SHA


def _init(root, capsys, *, drafts, pnpm):
    before = _snapshot(root)
    assert ci_setup.main([str(root), "--autofix", "--daily", "--new-only", "--ai-preview",
                          "--action-sha", _SHA, "--write"]) == 0
    result = capsys.readouterr()
    assert result.err.count("pinned pnpm CLI") == int(pnpm)
    assert ("Read-only" in result.err) == (not drafts)
    files = _snapshot(root)
    assert files.keys() == before.keys() | ({SCAN, UPDATE} if drafts else {SCAN})
    assert all(files[path] == raw for path, raw in before.items())
    for secret in ("private-registry-setting", "private-js-output", str(root)):
        assert secret not in result.err + result.out
        assert all(secret.encode() not in files[path] for path in files.keys() - before.keys())

    scan = yaml.safe_load(files[SCAN])
    assert scan["permissions"] == {"contents": "read"}
    assert scan["on"] == {"workflow_dispatch": {}, "pull_request": {}, **({} if drafts else {"schedule": CRON})}
    for task in scan["jobs"].values():
        assert all(level in ("read", "none") for level in task.get("permissions", {}).values())
    for forbidden in ("github-token", "github-draft", "project-directory", "allow-npm", "allow-pypi",
                      "verify-image", "pull_request_target", "secrets."):
        assert forbidden not in str(scan)
    comparison, full = [step for step in scan["jobs"]["scan"]["steps"] if step.get("uses") == _ACTION]
    assert comparison["if"] == PR
    assert full["if"] == (MANUAL if drafts else f"({MANUAL} || github.event_name == 'schedule')")
    policy = {"fail-on": "never", "ai-mode": "preview", **(NODE if drafts else {})}
    assert full["with"] == policy
    assert comparison["with"] == {**policy, "new-only": "true", "base-root": "${{ github.workspace }}/.depreach-base"}
    if drafts:
        return yaml.safe_load(files[UPDATE])


def _drafts(workflow, projects):
    assert workflow["on"] == {"workflow_dispatch": {}, "schedule": CRON}
    assert "secrets." not in str(workflow)
    seen = set()
    for task in workflow["jobs"].values():
        for step in task["steps"]:
            inputs = step.get("with", {})
            if inputs.get("github-draft") != "true":
                continue
            directory = inputs.get("project-directory")
            assert directory in projects and directory not in seen
            seen.add(directory)
            assert task.get("permissions", workflow.get("permissions")) == {
                "contents": "write", "pull-requests": "write"}
            assert task["if"] == (f"({MANUAL} || github.event_name == 'schedule') && github.ref_type == 'branch' "
                                  "&& github.ref_name == github.event.repository.default_branch")
            assert task["steps"][0] == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
            pull = next(s for s in task["steps"] if 'docker pull "$CHECK_IMAGE"' in s.get("run", ""))
            assert task["steps"].index(pull) < task["steps"].index(step)
            image = task["env"]["CHECK_IMAGE"]
            assert re.fullmatch(r".+@sha256:[0-9a-f]{64}", image)
            node = projects[directory] in ("pnpm", "npm")
            assert image == (NODE_IMAGE if node else PYTHON_IMAGE)
            profile = ({"verify-node": "true", "allow-npm": "true", "download-npm-archives": "true"} if node else
                       {"verify-python": "unittest", "allow-pypi": "true", "download-wheels": "true"})
            assert step["uses"] == _ACTION
            assert inputs == {**profile, "verify-image": "${{ env.CHECK_IMAGE }}", "github-draft": "true",
                              "github-token": "${{ github.token }}", "search-alternatives": "true",
                              "ai-mode": "preview", "fail-on": "never",
                              **({"project-directory": directory} if directory else {})}
    assert seen == projects.keys()


@pytest.mark.parametrize("layout", ["pnpm", "mixed", "npm"])
def test_init_separates_pull_request_review_and_verified_drafts(tmp_path, capsys, layout):
    root = tmp_path / "workspace"
    if layout == "mixed":
        _npm(root / "legacy")
        _python(root / "api")
        shutil.copytree(_fixture(tmp_path / "input", "passing").root, root / _COMPONENT)
        projects = {"api": "python", "legacy": "npm", _COMPONENT: "pnpm"}
    else:
        if layout == "npm":
            _npm(root)
        else:
            root = _fixture(tmp_path / "input", "passing").root
        projects = {None: layout}
    update = _init(root, capsys, drafts=True, pnpm=layout != "npm")
    _drafts(update, projects)


@pytest.mark.parametrize("fault", ["npmrc", "missing_tests"])
@pytest.mark.parametrize("mixed", [False, True])
def test_unsupported_pnpm_keeps_entire_setup_read_only(tmp_path, capsys, fault, mixed):
    project = _fixture(tmp_path / "input", "passing").root
    if fault == "npmrc":
        (project / ".npmrc").write_bytes(b"# private-registry-setting")
    else:
        (project / "test/basic.test.cjs").unlink()
    root = project
    if mixed:
        root = tmp_path / "workspace"
        _python(root / "api")
        _npm(root / "legacy")
        shutil.copytree(project, root / _COMPONENT)
    _init(root, capsys, drafts=False, pnpm=False)


def test_watch_rechecks_the_scoped_inventory_without_reusing_draft_approval(job, tmp_path, monkeypatch):
    case = _scenario(job, tmp_path, monkeypatch, _COMPONENT)
    summary, previous = _run(case)
    assert summary["delivery"]["status"] == "created" and summary["verification"] == "passed"
    assert summary["node_checks"]["registry_sha256"] == case.staged
    fingerprint = _result(previous, _COMPONENT, "pnpm-lock.yaml")
    original = _snapshot(previous)
    case.workspace.rename(tmp_path / "removed")
    case.github.calls.clear()
    case.metadata.clear()
    case.downloads.clear()
    current = tmp_path / "watched"
    assert watch.main([str(previous), "--offline", "--advisories", str(tmp_path / "input/osv.json"),
                       "-o", str(current)]) == 0
    assert not case.github.calls and not case.metadata and not case.downloads
    assert case.staged == summary["node_checks"]["registry_sha256"]
    assert _snapshot(previous) == original
    assert _result(current, _COMPONENT, "pnpm-lock.yaml") == fingerprint
    state, report = read(current / "watch.json"), read(current / "summary.json")
    assert state["project_directory"] == _COMPONENT and not state["events"]
    assert report["inventory_reused"] and not report["applied"] and report["findings"] == 1
    project, = report["projects"]
    assert project["provider"] == "pnpm" and project["update"] == "not_requested"
    for item in (report, state, project):
        assert not {"delivery", "verification", "verified_inputs", "node_checks", "apply_eligible"} & item.keys()
    assert not {"verification.json", "delivery.json", "proposal.json", "proposed-sbom.json"} & {
        p.name for p in current.rglob("*")}
