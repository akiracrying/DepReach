"""Read-only service reports must not need a neighbouring privileged project."""
import json

import pytest
import yaml

from scripts import ci, ci_setup, fleet
from tests.test_autopilot import _AUTO, _MONITOR, _READ, _monitor, _review
from tests.test_ci import read, write
from tests.test_ci_profile import _file, _python
from tests.test_ci_setup import ACTION, CHECKOUT
from tests.test_component_setup import DAILY, CRON, MANUAL, SCAN, UPDATE, _preview, _snapshot, repo
from tests.test_fleet_setup import _expected, _overview
from tests.test_mixed_lock_reports import _SERVICES
from tests.test_mixed_locks import services
from tests.test_mixed_setup import _inventories, _MOD, _POM


_SERVICES_FILE = ".github/workflows/depreach-services.yml"


@pytest.mark.parametrize("extra", [False, True])
def test_generate_independent_service_reports_without_checkout_credentials_or_draft_permissions(repo, capsys, extra):
    roster = services(repo).keys() | _inventories(repo)
    options = ["--source", "osv", "--ai-preview", "--fail-on-supply-chain"] if extra else []
    docs, output = _preview(repo, capsys, [*_AUTO, *options])
    scan, monitor, overview = docs
    if not extra:
        _review(scan, "high")
        _monitor(monitor, "high")
    assert len(roster) == 8 and "8 independent services" in output.err
    assert "private-library" not in output.out + output.err
    assert "scan-directory" not in str([scan, monitor])
    assert monitor["permissions"] == {"actions": "read", "contents": "read"}
    assert "github-token" not in str([scan, overview])
    assert not any(key in str(docs) for key in ("github-draft", "verify-image", "secrets.",
                                                "allow-go", "allow-npm", "pull-requests", "write"))
    assert overview["on"] == {"workflow_dispatch": {}, "schedule": CRON}
    assert overview["permissions"] == _READ and overview["concurrency"]["cancel-in-progress"] is False
    jobs = overview["jobs"]
    expected = _expected(roster)
    assert jobs.keys() == expected.keys() | {"overview"}
    condition = (f"({MANUAL} || github.event_name == 'schedule') && github.ref_type == 'branch' && "
                 "github.ref_name == github.event.repository.default_branch")
    _overview(jobs["overview"], expected, condition)
    for key, (path, _) in expected.items():
        job = jobs[key]
        assert job["permissions"] == _READ and job["if"] == condition and "needs" not in job
        checkout, action = job["steps"]
        assert checkout == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
        inputs = {"scan-directory": path, "fail-on": "never"}
        if extra:
            inputs.update({"source": "osv", "ai-mode": "preview"})
        assert action == {"uses": ACTION, "with": inputs, "id": "scan"}
    before = _snapshot(repo)
    assert ci_setup.main([*_AUTO, *options, "--write"]) == 0
    names = [SCAN, _MONITOR, _SERVICES_FILE]
    assert set(_snapshot(repo)) == set(before) | set(names)
    assert [yaml.safe_load((repo / name).read_bytes()) for name in names] == docs


def test_replay_service_inputs_and_collect_the_real_reports(repo, capsys):
    root, reports = repo / "project", repo / "results"
    roster = services(root).keys() | _inventories(root)
    (_, _, workflow), _ = _preview(repo, capsys, [str(root), *_AUTO[1:]])
    db = write(repo / "osv.json", [
        {"id": "TEST-" + name.upper(), "affected": [
            {"package": {"ecosystem": ecosystem, "name": package}, "versions": ["1.2.3"]}]}
        for name, (_, _, ecosystem, package) in _SERVICES.items()])
    before = _snapshot(root)
    jobs = workflow["jobs"]
    labels = json.loads(jobs["overview"]["steps"][-1]["with"]["services"])
    missing = labels[0]
    for key, (name, label) in _expected(roster).items():
        if label == missing:
            continue
        selected = jobs[key]["steps"][-1]["with"]["scan-directory"]
        assert ci.main([str(root), "--scan-directory", selected, "--advisories", str(db), "--offline",
                        "-o", str(reports / label)]) == 0
        summary = read(reports / label / "summary.json")
        assert summary["project_directory"] == name and not summary["applied"]
    assert _snapshot(root) == before
    args = [item for label in labels for item in ("--expect-service", label)]
    assert fleet.main([str(reports), "-o", str(repo / "view"), *args]) == 4
    combined = read(repo / "view/fleet.json")
    assert combined["counts"]["available"] == 7 and combined["counts"]["unavailable"] == 1
    assert combined["counts"]["findings"] >= 3


@pytest.mark.parametrize("occupied", [_SERVICES_FILE, UPDATE])
@pytest.mark.parametrize("draft", [True, False])
def test_stale_service_or_update_workflow_blocks_the_whole_preset(repo, occupied, draft):
    services(repo)
    if draft:
        _python(repo / "api")
    _file(repo, occupied, "previous file")
    before = _snapshot(repo)
    assert ci_setup.main([*_AUTO, "--write"]) == 4
    assert before == _snapshot(repo)


def test_single_service_and_explicit_autofix_remain_unchanged(repo, capsys):
    _file(repo, "service/go.mod", _MOD)
    assert len(_preview(repo, capsys, _AUTO)[0]) == 2
    _file(repo, "java/pom.xml", _POM)
    assert len(_preview(repo, capsys, _AUTO)[0]) == 3
    assert len(_preview(repo, capsys, DAILY)[0]) == 1
    _file(repo, "java/nested/go.mod", _MOD)
    assert len(_preview(repo, capsys, _AUTO)[0]) == 2
