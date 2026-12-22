"""Replay a mixed-service init on synthetic manifests, without running a job."""
import json

import pytest
import yaml

from scripts import ci_setup
from scripts.isolated_tests import NODE_IMAGE, PYTHON_IMAGE
from tests.test_ci_profile import _file, _npm, _python
from tests.test_ci_setup import ACTION, CHECKOUT, GH
from tests.test_component_setup import (
    AUTO, CRON, DAILY, MANUAL, NODE, PR, SCAN, UPDATE, _preview, _scan_inputs, _snapshot, repo,
)
from tests.test_fleet_setup import _expected, _overview
from tests.test_go_list import _LIB, _local, _record
from tests.test_maven_tree import _node, _tree
from tests.test_pnpm_profile import _project as _pnpm


_POM = """<project><dependencies><dependency><groupId>org.example</groupId>
<artifactId>private-library</artifactId><version>1.0</version></dependency></dependencies></project>"""
_MOD = "module example.org/private-service\n\ngo 1.21\n\nrequire example.org/library v1.2.3\n"
_READ = {"contents": "read"}
_WRITE = {"contents": "write", "pull-requests": "write"}


def _inventories(root):
    manifests = {
        "workers/api/pom.xml": _POM,
        "services/web/go.mod": _MOD,
        "on/go-deps.json": json.dumps([_local(Imports=[_LIB]), _record()]),
        "100/maven-deps.json": json.dumps(_tree(_node("private-library"))),
    }
    for path, text in manifests.items():
        _file(root, path, text)
    return {path.rsplit("/", 1)[0] for path in manifests}


def test_daily_mixed_roster_keeps_pr_gates_and_grants_write_only_to_verified_jobs(repo, capsys):
    profiles = {"clients/api": "unittest", "apps/web": "node:test", "apps/store": "node:test"}
    _python(repo / "clients/api")
    _npm(repo / "apps/web")
    _pnpm(repo / "apps/store")
    scans = _inventories(repo)
    args = [*DAILY, "--fail-on-supply-chain", "--python-version", "3.11", "--ai-preview", "--fetch-kev",
            "--fetch-epss", "--risk-max-age-days", "7", "--fail-on-kev"]
    (review, workflow), output = _preview(repo, capsys, args)
    assert "7 services (3 eligible for drafts, 4 scan-only)" in output.err
    assert "Only draft jobs have write access" in output.err
    for path in profiles.keys() | scans:
        assert path not in output.err.split()
    for secret in ("private-library", "private-service", "private-source"):
        assert secret not in output.out + output.err

    assert review["on"] == {"pull_request": {}, "workflow_dispatch": {}}
    comparison, manual = _scan_inputs(review)
    assert "scan-directory" not in str(review)
    common = {"python-version": "3.11", "ai-mode": "preview", "fetch-kev": "true", "fetch-epss": "true",
              "risk-max-age-days": "7"}
    policy = {**common, **NODE, "fail-on": "high", "fail-on-kev": "true"}
    assert manual["if"] == MANUAL and manual["with"] == policy
    assert comparison["if"] == PR
    assert comparison["with"] == {
        **policy, "base-root": "${{ github.workspace }}/.depreach-base", "new-only": "true",
        "fail-on-supply-chain": "true", "ai-scope": "supply-chain",
    }

    assert workflow["on"] == {"workflow_dispatch": {}, "schedule": CRON}
    assert workflow["permissions"] == _READ
    assert workflow["concurrency"]["cancel-in-progress"] is False
    assert "env" not in workflow
    jobs = workflow["jobs"]
    expected = _expected(profiles.keys() | scans)
    assert jobs.keys() == expected.keys() | {"overview"}
    trusted = (f"({MANUAL} || github.event_name == 'schedule') && github.ref_type == 'branch' "
               "&& github.ref_name == github.event.repository.default_branch")
    _overview(jobs["overview"], expected, trusted)
    for key, (directory, _) in expected.items():
        job = jobs[key]
        assert job["if"] == trusted and job["runs-on"] == "ubuntu-latest"
        assert job["outputs"] == {"artifact": "${{ steps.scan.outputs.artifact-name }}"}
        checkout, *middle, step = job["steps"]
        assert checkout == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
        assert step["id"] == "scan" and step["uses"] == ACTION
        if directory in scans:
            assert job["permissions"] == _READ
            assert not middle and "env" not in job
            assert step == {"id": "scan", "uses": ACTION, "with": {
                **common, "scan-directory": directory, "fail-on": "never",
            }}
        else:
            assert job["permissions"] == _WRITE
            pull, = middle
            assert 'docker pull "$CHECK_IMAGE"' in pull["run"]
            python = profiles[directory] == "unittest"
            assert job["env"]["CHECK_IMAGE"] == (PYTHON_IMAGE if python else NODE_IMAGE)
            checker = ({"verify-python": "unittest", "allow-pypi": "true", "download-wheels": "true"} if python
                       else {"verify-node": "true", "allow-npm": "true", "download-npm-archives": "true"})
            assert step["with"] == {
                **common, **checker, "project-directory": directory, "fail-on": "never",
                "verify-image": "${{ env.CHECK_IMAGE }}", "github-draft": "true",
                "github-token": "${{ github.token }}", "search-alternatives": "true",
            }

    before = _snapshot(repo)
    assert ci_setup.main([*args, "--write"]) == 0
    capsys.readouterr()
    files = _snapshot(repo)
    assert files.keys() == before.keys() | {SCAN, UPDATE}
    assert all(files[path] == raw for path, raw in before.items())
    assert yaml.safe_load(files[SCAN]) == review and yaml.safe_load(files[UPDATE]) == workflow
    assert _preview(repo, capsys, args)[1].out == output.out
    assert ci_setup.main([*args, "--write"]) == 4 and _snapshot(repo) == files


def test_manual_mixed_setup_inherits_no_implicit_downloads_or_threshold_for_scan_job(repo, capsys):
    _python(repo / "api")
    _file(repo, "worker/go.mod", _MOD)
    (review, workflow), _ = _preview(repo, capsys, AUTO)
    full, = _scan_inputs(review)
    assert full["with"] == {"fail-on": "high"}
    assert workflow["on"] == {"workflow_dispatch": {}}
    expected = _expected(["worker", "api"])
    condition = MANUAL + " && github.ref_type == 'branch' && github.ref_name == github.event.repository.default_branch"
    _overview(workflow["jobs"]["overview"], expected, condition)
    for key, (directory, _) in expected.items():
        job = workflow["jobs"][key]
        assert job["if"] == condition
        if directory == "worker":
            assert job["permissions"] == _READ and len(job["steps"]) == 2
            assert job["steps"][-1]["with"] == {"scan-directory": directory, "fail-on": "never"}


@pytest.mark.parametrize("case", ["opt_out", "only_scans", "extra_lock", "overlap", "no_tests", "unsafe_name"])
def test_no_partial_or_elevated_workflow_when_the_mixed_profile_is_unavailable(repo, capsys, case):
    _inventories(repo)
    if case != "only_scans":
        _python(repo / "api")
    if case == "extra_lock":
        _file(repo, "api/pom.xml", _POM)
    elif case == "overlap":
        _file(repo, "api/worker/go.mod", _MOD)
    elif case == "no_tests":
        _file(repo, "legacy/requirements.txt", "demo==1.0\n")
    elif case == "unsafe_name":
        _file(repo, "bad directory/pom.xml", _POM)
    args = [".", *GH, "--daily", "--new-only"] if case == "opt_out" else DAILY
    (workflow,), output = _preview(repo, capsys, args)
    assert workflow["on"] == {"pull_request": {}, "workflow_dispatch": {}, "schedule": CRON}
    assert len(_scan_inputs(workflow)) == 2
    for value in ("scan-directory", "private-service", "private-library", "bad directory", UPDATE):
        assert value not in output.out + output.err
