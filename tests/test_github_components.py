"""Verify service-scoped draft delivery against an in-memory GitHub API."""
import copy
import hashlib
import os
import stat
from types import SimpleNamespace

import pytest
import requests

from scripts import github_pr, isolated_tests
from tests import test_github_pr as model
from tests.test_github_pr import forbid_network, job


_API = "services/api"


@pytest.fixture(autouse=True)
def isolated(forbid_network, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No Git, Docker or external tools allowed")

    monkeypatch.setattr("subprocess.Popen", forbidden)


def _branch(directory):
    return "depreach/verified-updates-" + hashlib.sha256(directory.encode("ascii")).hexdigest()


def _tree(path):
    return {"path": path, "type": "tree", "mode": "040000", "sha": model.TREE}


def _blob(path, data):
    return {"path": path, "type": "blob", "mode": "100644", "sha": model._oid(data)}


def _service(job, monkeypatch, directory=_API, profile="unittest"):
    _, workspace, _, report = job
    report = copy.deepcopy(report)
    root = workspace / directory
    node = profile == "node:test"
    name = "package-lock.json" if node else "requirements.txt"
    lock = root / name
    test = root / "tests" / ("app.test.js" if node else "test_app.py")
    test.parent.mkdir(parents=True)
    test.write_bytes(b"fixture")
    before, after = (b'{"version":"1"}', b'{"version":"2"}') if node else (model.BEFORE, model.AFTER)
    lock.write_bytes(before)
    updates = [(lock, before, after)]
    report["project_directory"] = directory
    report["node_checks" if node else "python_checks"] = {
        "profile": profile, "tests": 3, "suite_sha256": "f" * 64}
    project = report["projects"][0]
    project.update(manifest=name, input_sha256=hashlib.sha256(before).hexdigest())
    fake = model.FakeGitHub()
    monkeypatch.setattr(model, "BRANCH", _branch(directory))
    monkeypatch.setattr(requests.Session, "request", lambda session, *a, **kw: fake.request(session, *a, **kw))
    fake.files = [_tree("services"), _tree(directory), _blob(directory + "/" + name, before),
                  _tree(directory + "/tests"), _blob(test.relative_to(workspace).as_posix(), b"fixture"),
                  _tree(directory + "2"), _blob(directory + "2/" + name, b"sibling"), _blob("README.md", b"repo")]
    if node:
        (root / "package.json").write_bytes(b"{}")
        fake.files.append(_blob(directory + "/package.json", b"{}"))
        project.update(provider="npm", completeness="complete", inventory_reasons=[])
        report["releases"]["npm"] = {"source": "npm", "mode": "network"}
    report["verified_inputs"] = isolated_tests._snapshots(root, updates, (None, None), set())[2]
    return SimpleNamespace(root=root, lock=lock, updates=updates, report=report, project=project, fake=fake)


@pytest.fixture
def service(job, monkeypatch):
    return _service(job, monkeypatch)


def _submit(service):
    return github_pr.submit(service.root, service.updates, service.report)


def _blocked(service):
    result = _submit(service)
    assert result["status"] == "blocked" and result["reason"]
    assert model.TOKEN not in str(result) and "private comment" not in str(result)
    assert not service.fake.writes


@pytest.mark.parametrize("profile", ["unittest", "pytest", "node:test"])
def test_local_checks_apply_only_to_the_prefixed_tree_and_repeat_without_writes(job, monkeypatch, profile):
    service = _service(job, monkeypatch, profile=profile)
    fake = service.fake
    workspace = os.environ["GITHUB_WORKSPACE"]
    assert _submit(service)["status"] == "created"
    assert os.environ["GITHUB_WORKSPACE"] == workspace
    assert fake.pr["head"]["ref"] == _branch(_API) and fake.pr["draft"]
    assert _API in fake.pr["title"] and f"Tests covered only `{_API}`" in fake.pr["body"]
    assert "private comment" not in str(fake.pr) and model.TOKEN not in str(fake.pr)
    assert fake.writes[1][2] == {"base_tree": model.TREE, "tree": [
        _blob(_API + "/" + service.lock.name, service.updates[0][2])]}
    first = fake.tip
    fake.calls.clear()
    assert _submit(service)["status"] == "unchanged" and not fake.writes
    service.updates[0] = (service.lock, service.lock.read_bytes(), b"new checked version")
    service.report["verified_inputs"] = isolated_tests._snapshots(service.root, service.updates, (None, None), set())[2]
    assert _submit(service)["status"] == "updated" and fake.tip != first
    assert fake.writes[-2] == ("PATCH", "/git/refs/heads/" + _branch(_API), {"sha": fake.tip, "force": False})
    assert fake.commits[fake.tip]["commit"]["parents"] == [first, model.BASE]
    assert service.lock.read_bytes() == service.updates[0][1]


def test_identical_contents_in_two_services_do_not_share_ownership_or_fingerprints(service, job, monkeypatch):
    first = service.fake
    assert _submit(service)["status"] == "created"
    other = _service(job, monkeypatch, directory="services/worker")
    second = other.fake
    assert _submit(other)["status"] == "created"
    assert first.pr["head"]["ref"] != second.pr["head"]["ref"]
    assert first.pr["body"].splitlines()[0] != second.pr["body"].splitlines()[0]
    assert (first.commits[first.tip]["commit"]["message"].splitlines()[-1]
            != second.commits[second.tip]["commit"]["message"].splitlines()[-1])
    second.calls.clear()
    second.pr["body"] = first.pr["body"]
    _blocked(other)


@pytest.mark.parametrize("value", [None, "", ".", "..", "services\\api", "services//api", "services/api/",
                                   "/services/api", "services/../api", "services/API", "services/api2", "app"])
def test_directory_must_be_the_exact_service_under_the_original_workspace(service, value):
    service.report["project_directory"] = value
    _blocked(service)
    assert not service.fake.calls


@pytest.mark.parametrize("issue", ["missing", "both", "profile", "suite", "zero", "wrong_manifest",
                                   "provider", "incomplete", "unknown", "status", "changed", "duplicate",
                                   "sibling", "nested"])
def test_only_one_service_root_lock_with_complete_matching_checks_can_be_sent(service, issue):
    checks = service.report["python_checks"]
    if issue == "missing":
        del service.report["python_checks"]
    elif issue == "both":
        service.report["node_checks"] = {**checks, "profile": "node:test"}
    elif issue == "profile":
        checks["profile"] = "node:test"
    elif issue == "suite":
        checks["suite_sha256"] = "invalid"
    elif issue == "zero":
        checks["tests"] = 0
    elif issue == "wrong_manifest":
        service.project["manifest"] = "requirements-dev.txt"
    elif issue == "provider":
        service.project["provider"] = "npm"
    elif issue == "incomplete":
        service.project["lookup_issues"] = ["incomplete"]
    elif issue == "unknown":
        service.project["completeness"] = "unknown"
    elif issue == "status":
        service.report["status"] = "incomplete"
    elif issue == "changed":
        service.lock.write_bytes(b"changed")
    elif issue == "duplicate":
        service.updates *= 2
    else:
        path = (service.root.parent / "worker" if issue == "sibling" else service.root / "sub") / service.lock.name
        path.parent.mkdir()
        path.write_bytes(model.BEFORE)
        service.updates[0] = (path, model.BEFORE, model.AFTER)
    _blocked(service)
    assert not service.fake.calls


@pytest.mark.parametrize("node", ["ancestor", "root", "lock", "hardlink"])
def test_linked_inputs_are_refused_before_any_api_call(service, monkeypatch, node):
    target = {"ancestor": service.root.parent, "root": service.root}.get(node, service.lock)
    original = type(target).lstat

    def redirected(path):
        if path != target:
            return original(path)
        if node == "hardlink":
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        return SimpleNamespace(st_mode=stat.S_IFLNK)

    monkeypatch.setattr(type(target), "lstat", redirected)
    _blocked(service)
    assert not service.fake.calls


@pytest.mark.parametrize("issue", ["truncated", "stale", "ancestor", "service", "parent", "not_tree", "mode",
                                   "hidden_link", "extra", "removed", "sibling", "duplicate", "case", "collision",
                                   "separator", "trailing_dot", "unexpected_mode", "modified_test",
                                   "verified_before", "verified_after"])
def test_incomplete_or_different_remote_scope_stops_before_uploads(service, issue):
    fake = service.fake
    files = fake.files
    if issue == "truncated":
        fake.truncated = True
    elif issue == "stale":
        fake.base = model.OTHER
    elif issue in ("ancestor", "service", "parent", "removed"):
        files.pop({"ancestor": 0, "service": 1, "parent": 3, "removed": 4}[issue])
    elif issue == "not_tree":
        files[1].update(type="blob", mode="100644")
    elif issue == "mode":
        files[0]["mode"] = "160000"
    elif issue == "hidden_link":
        files.append({**_blob(_API + "/.hidden", b"link"), "mode": "120000"})
    elif issue == "extra":
        files.append(_blob(_API + "/unverified.py", b"extra"))
    elif issue == "sibling":
        files[2]["sha"], files[6]["sha"] = files[6]["sha"], files[2]["sha"]
    elif issue == "duplicate":
        files.append(files[2])
    elif issue == "case":
        files.append(_tree("services/API"))
    elif issue == "collision":
        files.append(_blob(_API + "/REQUIREMENTS.TXT", model.BEFORE))
    elif issue in ("separator", "trailing_dot"):
        files.append(_tree("services\\api" if issue == "separator" else "services/api."))
    elif issue == "unexpected_mode":
        files[4]["mode"] = "100755"
    elif issue == "modified_test":
        files[4]["sha"] = model.OTHER
    else:
        service.report["verified_inputs"][issue.removeprefix("verified_")] = "0" * 64
    _blocked(service)


@pytest.mark.parametrize("endpoint,data", [
    ("", {"full_name": model.REPO, "default_branch": "main", "fork": True}),
    ("/git/ref/heads/main", {"ref": "refs/heads/another", "object": {"type": "commit", "sha": model.BASE}}),
    ("/git/ref/heads/" + _branch(_API), {}),
    ("/git/commits/" + model.BASE, {"sha": model.OTHER, "tree": {"sha": model.TREE}}),
    ("/pulls", [{"state": "closed", "merged_at": "2026-03-19"}, {"state": "open"}]),
])
def test_wrong_or_incomplete_api_context_prevents_writes(service, endpoint, data):
    service.fake.hook = lambda method, path: model._response(data) if path == endpoint else None
    _blocked(service)


@pytest.mark.parametrize("issue", ["head", "base", "commit", "scope", "tip", "draft"])
def test_draft_must_still_belong_to_this_exact_service_and_repository(service, issue):
    fake = service.fake
    assert _submit(service)["status"] == "created"
    fake.calls.clear()
    if issue in ("head", "base"):
        fake.pr[issue]["repo"]["full_name"] = "fork/service"
    elif issue == "commit":
        fake.commits[fake.tip]["commit"]["message"] = github_pr._TITLE + "\n\n" + github_pr._MARKER + "\n"
    elif issue == "scope":
        fake.pr["body"] = fake.pr["body"].replace(_API, "services/other")
    elif issue == "tip":
        fake.tip = model.OTHER
    else:
        fake.pr["draft"] = False
    _blocked(service)
