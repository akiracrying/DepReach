"""Use real isolated Python checks for one synthetic service, without registry or GitHub traffic."""
import os
import shutil
import sys

import pytest

from scripts import checked_wheels, ci, ci_data, github_pr, isolated_tests
from scripts.ci_components import detect_components
from tests.test_ci_explain import snapshot
from tests.test_ci_profile import _npm
from tests.test_python_checker_smoke import AFTER, BEFORE, IMAGE_ENV, _fixture, _json, _passed


_SERVICE = "services/api"


def _workspace(tmp_path, monkeypatch, scenario):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or real GitHub operations allowed")

    for operation in ("socket.getaddrinfo", "socket.socket.connect", "requests.Session.request", "scripts.github_pr.submit"):
        monkeypatch.setattr(operation, forbidden)
    source, wheels, _ = _fixture(tmp_path, scenario)
    workspace = tmp_path / "workspace"
    shutil.copytree(source, workspace / _SERVICE)
    _npm(workspace / "web")
    # Neither the inventory nor the test code of another service may be
    # present in the checker or in the selected component's proposed change.
    (workspace / "billing").mkdir()
    (workspace / "billing/go.mod").write_text(
        "module example.org/service\nrequire example.org/billing v1.2.3\n", encoding="utf-8")
    (workspace / "billing/test_other.py").write_text("raise AssertionError('other service')\n", encoding="utf-8")
    releases = _json(tmp_path / "releases.json")
    metadata = {f"https://pypi.org/pypi/demo/{row['info']['version']}/json": row for row in releases}
    archives = {file["url"]: (wheels / file["filename"]).read_bytes() for row in releases for file in row["urls"]}
    monkeypatch.setattr(ci_data, "_fetch_json", metadata.__getitem__)
    monkeypatch.setattr(checked_wheels, "_download", lambda wheel, *_: archives[wheel.url])
    return workspace


@pytest.mark.parametrize("scenario", ["passing", "regression"])
def test_offline_component_fixture_stages_only_authored_wheels(tmp_path, monkeypatch, scenario):
    monkeypatch.setattr("subprocess.Popen", lambda *a, **kw: pytest.fail("No container or host execution"))
    workspace = _workspace(tmp_path, monkeypatch, scenario)
    assert detect_components(workspace)[0] == {_SERVICE: "unittest", "web": "node:test"}
    staged = tmp_path / "staged"
    result = checked_wheels.prepare_wheels(BEFORE, AFTER, staged, lookup_release=ci_data.Releases(network=True).lookup,
                                           wheelhouse=None, download=True)
    assert result["status"] == "prepared" and result["unique_releases"] == 2
    for side, version in (("before", "1.0"), ("after", "1.1")):
        wheel = f"demo-{version}-py3-none-any.whl"
        assert (staged / side / wheel).read_bytes() == (tmp_path / "wheels" / wheel).read_bytes()


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires an explicitly provisioned local Linux Docker Python checker image")
@pytest.mark.parametrize("scenario", ["passing", "regression"])
def test_scoped_draft_with_real_python_checker(tmp_path, monkeypatch, scenario):
    workspace = _workspace(tmp_path, monkeypatch, scenario)
    service = workspace / _SERVICE
    original = snapshot(workspace)
    submissions = []
    passing = scenario == "passing"

    def submit(root, proposals, report):
        submissions.append(root)
        assert passing and root == service
        assert github_pr._component(root, workspace, proposals, report) == _SERVICE
        assert github_pr._changes(root, proposals, report) == {"requirements.txt": (BEFORE, AFTER)}
        assert report["verified_inputs"] == isolated_tests._snapshots(service, proposals, (None, None), set())[2]
        return {"status": "created", "pull_request": 101}

    monkeypatch.setattr(github_pr, "submit", submit)
    monkeypatch.setattr(isolated_tests, "PYTHON_IMAGE", os.environ[IMAGE_ENV])
    output = tmp_path / "report"
    code = ci.main([str(workspace), "--project-directory", _SERVICE, "--github-draft", "--verify-python", "unittest",
                    "--allow-pypi", "--download-wheels", "--advisories", str(tmp_path / "advisories.json"),
                    "-o", str(output)])
    summary = _json(output / "summary.json")
    assert code == summary["exit_code"] == (0 if passing else 3), summary
    assert summary["project_directory"] == _SERVICE and summary["projects_scanned"] == 1
    assert not summary["applied"] and snapshot(workspace) == original
    checks = _json(output / "verification.json")
    assert checks["image"] == os.environ[IMAGE_ENV] and checks["wheel_preparation"]["status"] == "prepared"
    assert checks["before"]["snapshot_sha256"] != checks["after"]["snapshot_sha256"]
    _passed(checks["before"])
    proposal = _json(output / "project-0001/proposal.json")
    assert proposal["actions"][0]["target_purl"] == "pkg:pypi/demo@1.1"
    assert proposal["project_tests"] == summary["verification"] == checks["status"]
    assert proposal["apply_eligible"] is passing
    if passing:
        _passed(checks["after"])
        assert checks["before"]["suite_sha256"] == checks["after"]["suite_sha256"]
        assert checks["status"] == "passed" and submissions == [service]
        assert summary["delivery"]["status"] == "created"
    else:
        assert checks["status"] == "failed" and checks["reasons"] == ["after_failed"]
        assert checks["after"]["status"] == "failed" and checks["after"]["exit_code"] > 0
        assert not submissions and "delivery" not in summary and not (output / "delivery.json").exists()
