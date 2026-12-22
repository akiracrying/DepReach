"""BOT-01. Model GitHub in memory. All transport, including DNS, is forbidden."""
import base64
import hashlib
import json
import socket

import pytest
import requests

from scripts import github_pr
from tests.test_isolated_tests import docker


REPO = "example/service"
BASE, TREE, OTHER = "a" * 40, "b" * 40, "c" * 40
BRANCH = "depreach/verified-updates"
BOT = "github-actions[bot]"
TOKEN = "fixture-secret"
FILE = "app/requirements.txt"
BEFORE = b"demo==1.0  # private comment\r\n"
AFTER = BEFORE.replace(b"1.0", b"1.1")


def _oid(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _response(data, status=200):
    result = requests.Response()
    result.status_code = status
    result._content = json.dumps(data).encode()
    result._content_consumed = True
    return result


class FakeGitHub:
    """Only implement API operations permitted for a draft PR."""
    def __init__(self):
        self.calls = []
        self.base = BASE
        self.tip = self.pr = None
        self.commits = {}
        self.files = [{"path": FILE, "mode": "100644", "type": "blob", "sha": _oid(BEFORE)}]
        self.truncated = False
        self.hook = lambda method, path: None

    @property
    def writes(self):
        return [(method, path, body) for method, path, body in self.calls if method != "GET"]

    def request(self, session, method, url, *, headers, json, params, allow_redirects, timeout):
        prefix = f"https://api.github.com/repos/{REPO}"
        assert url.startswith(prefix) and session.trust_env is False
        assert headers["Authorization"] == f"Bearer {TOKEN}"
        assert allow_redirects is False and timeout
        path, body = url[len(prefix):], json
        self.calls.append((method, path, body))
        forced = self.hook(method, path)
        if forced is not None:
            return forced
        if method == "GET":
            if path == "":
                return _response({"default_branch": "main", "full_name": REPO})
            if path == "/git/ref/heads/main":
                return _response({"ref": "refs/heads/main", "object": {"sha": self.base, "type": "commit"}})
            if path == "/pulls":
                assert params["head"] == f"example:{BRANCH}" and params["state"] == "all"
                return _response([self.pr] if self.pr else [])
            if path == "/pulls/7":
                return _response(self.pr)
            if path == "/git/ref/heads/" + BRANCH:
                if self.tip is None:
                    return _response({}, 404)
                return _response({"ref": "refs/heads/" + BRANCH, "object": {"sha": self.tip, "type": "commit"}})
            if path.startswith("/commits/"):
                return _response(self.commits[path.rsplit("/", 1)[1]])
            if path == "/git/commits/" + self.base:
                return _response({"sha": self.base, "tree": {"sha": TREE}})
            if path == "/git/trees/" + TREE:
                assert params == {"recursive": "1"}
                return _response({"sha": TREE, "tree": self.files, "truncated": self.truncated})
        if method == "POST":
            if path == "/git/blobs":
                assert body["encoding"] == "base64"
                return _response({"sha": _oid(base64.b64decode(body["content"], validate=True))}, 201)
            if path == "/git/trees":
                assert body["base_tree"] == TREE
                return _response({"sha": "d" * 40}, 201)
            if path == "/git/commits":
                sha = f"{len(self.commits) + 1:040x}"
                self.commits[sha] = {"sha": sha, "committer": {"login": BOT}, "commit": body}
                return _response({"sha": sha}, 201)
            if path == "/git/refs":
                assert body["ref"] == "refs/heads/" + BRANCH
                if self.tip is not None:
                    return _response({}, 422)
                self.tip = body["sha"]
                return _response({"object": {"sha": self.tip}}, 201)
            if path == "/pulls":
                assert self.tip and body["draft"] is True and body["head"] == BRANCH and body["base"] == "main"
                assert not self.pr or self.pr["state"] == "closed"
                self.pr = {**body, "number": 7, "state": "open", "user": {"login": BOT},
                           "base": {"ref": "main", "repo": {"full_name": REPO}},
                           "head": {"ref": BRANCH, "repo": {"full_name": REPO}, "sha": self.tip}}
                return _response(self.pr, 201)
        if method == "PATCH":
            if path == "/git/refs/heads/" + BRANCH:
                assert body["force"] is False
                if self.tip not in self.commits[body["sha"]]["commit"]["parents"]:
                    return _response({}, 422)
                self.pr["head"]["sha"] = self.tip = body["sha"]
                return _response({"object": {"sha": self.tip}})
            if path == "/pulls/7":
                assert set(body) == {"body"}
                self.pr.update(body)
                return _response(self.pr)
        pytest.fail(f"Unexpected API operation {method} {path}")


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Real network access attempted")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(requests.Session, "send", forbidden)


@pytest.fixture
def job(tmp_path, monkeypatch):
    root = tmp_path / "checkout"
    path = root / FILE
    path.parent.mkdir(parents=True)
    path.write_bytes(BEFORE)
    env = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "schedule", "GITHUB_REF_TYPE": "branch",
           "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": REPO, "GITHUB_REF_NAME": "main",
           "GITHUB_RUN_ID": "12345", "GITHUB_WORKSPACE": str(root), "GITHUB_SHA": BASE,
           "DEPREACH_GITHUB_TOKEN": TOKEN}
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    fake = FakeGitHub()
    monkeypatch.setattr(requests.Session, "request", lambda session, *a, **kw: fake.request(session, *a, **kw))
    project = {"manifest": FILE, "provider": "pinned_requirements", "update": "proposed",
               "lookup_issues": [], "status": "scanned", "completeness": "partial",
               "inventory_reasons": ["transitive_closure_not_established"],
               "input_sha256": hashlib.sha256(BEFORE).hexdigest()}
    report = {"verification": "passed", "exit_code": 0, "projects": [project], "errors": [], "skipped": [],
              "advisories": {"source": "osv", "mode": "snapshot", "sha256": "a" * 64},
              "releases": {"pypi": {"source": "pypi", "mode": "snapshot", "sha256": "b" * 64},
                           "npm": {"source": "npm", "mode": "disabled"}}}
    return fake, root, [(path, BEFORE, AFTER)], report


def _submit(job):
    # A directly simulated delivery represents a fresh successful check of this batch.
    updates = job[2]
    job[3]["verified_inputs"] = {
        side: github_pr.file_set_digest([(path.relative_to(job[1]).as_posix(), "100644", _oid(contents[index]))
                                         for path, *contents in updates if path.is_relative_to(job[1])])
        for index, side in enumerate(("before", "after"))
    }
    return github_pr.submit(*job[1:])


def _blocked(job):
    result = _submit(job)
    assert result["status"] == "blocked" and result["reason"]
    assert TOKEN not in str(result) and "private comment" not in str(result)
    return result


def _existing(job):
    fake = job[0]
    assert _submit(job)["status"] == "created"
    fake.calls.clear()
    return fake


def test_draft_is_reproducible_without_rewriting_checkout_or_existing_history(job):
    fake, root, updates, _ = job
    result = _submit(job)
    first = fake.tip
    assert result == {"status": "created", "pull_request": 7, "head_sha": first, "base_sha": BASE}
    assert (root / FILE).read_bytes() == BEFORE and fake.pr["draft"] is True
    assert f"<!-- depreach:head:{first} -->" in fake.pr["body"]
    assert f"https://github.com/{REPO}/actions/runs/12345" in fake.pr["body"]
    assert TOKEN not in str(fake.pr) and "private comment" not in str(fake.pr)
    assert fake.commits[first]["commit"]["parents"] == [BASE]
    assert [path for _, path, _ in fake.writes] == [
        "/git/blobs", "/git/trees", "/git/commits", "/git/refs", "/pulls"]
    assert fake.writes[1][2]["tree"] == [{"path": FILE, "mode": "100644", "type": "blob", "sha": _oid(AFTER)}]
    fake.calls.clear()
    assert _submit(job) == {**result, "status": "unchanged"}
    assert not fake.writes
    updates[0] = (root / FILE, BEFORE, AFTER.replace(b"1.1", b"1.2"))
    assert _submit(job)["status"] == "updated"
    assert fake.tip != first and fake.commits[fake.tip]["commit"]["parents"] == [first, BASE]
    assert fake.writes[-2] == ("PATCH", "/git/refs/heads/" + BRANCH, {"sha": fake.tip, "force": False})
    assert fake.writes[-1][:2] == ("PATCH", "/pulls/7")
    assert fake.pr["draft"] is True and f"<!-- depreach:head:{fake.tip} -->" in fake.pr["body"]


@pytest.mark.parametrize("key,value", [
    ("GITHUB_ACTIONS", "false"), ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_EVENT_NAME", "push"),
    ("GITHUB_EVENT_NAME", "pull_request_target"), ("GITHUB_REF_TYPE", "tag"), ("DEPREACH_GITHUB_TOKEN", ""),
    ("GITHUB_SERVER_URL", "https://example.invalid"), ("GITHUB_SHA", "abc"),
    ("GITHUB_REF_NAME", "../main"), ("GITHUB_WORKSPACE", "outside"), ("GITHUB_RUN_ID", "1)"),
    ("GITHUB_REPOSITORY", "user/service/../remote"),
])
def test_bad_event_or_context_prevents_api_calls(job, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    _blocked(job)
    assert not job[0].calls


def test_nondefault_branch_prevents_all_writes(job, monkeypatch):
    monkeypatch.setenv("GITHUB_REF_NAME", "feature/test")
    _blocked(job)
    assert not job[0].writes


@pytest.mark.parametrize("target,change", [
    ("report", {"verification": "not_run"}), ("report", {"exit_code": 1}),
    ("report", {"errors": [{"kind": "failed"}]}), ("report", {"skipped": [{"path": "missing"}]}),
    ("project", {"status": "failed"}), ("project", {"update": "blocked"}),
    ("project", {"lookup_issues": ["vdb_unsupported_package"]}),
    ("project", {"inventory_reasons": ["missing_dependencies"]}), ("project", {"provider": "npm"}),
    ("report", {"advisories": {"source": "vdb", "mode": "local", "update": "failed"}}),
    ("report", {"advisories": {"source": "vdb", "mode": "local", "update": "skipped"}}),
    ("report", {"advisories": {"source": "osv", "mode": "snapshot", "sha256": "invalid"}}),
    ("report", {"advisories": {"source": "custom", "mode": "network"}}),
    ("report", {"releases": {"pypi": {"source": "pypi", "mode": "disabled"}}}),
    ("report", {"releases": {"pypi": {"source": "npm", "mode": "network"}}}),
    ("report", {"releases": {"pypi": {"source": "pypi", "mode": "snapshot", "sha256": "bad"}}}),
    ("report", {"releases": {}}),
])
def test_failed_checks_incomplete_coverage_or_unsuitable_data(job, target, change):
    report = job[3]
    (report if target == "report" else report["projects"][0]).update(change)
    _blocked(job)
    assert not job[0].calls


@pytest.mark.parametrize("advisories", [
    {"source": "vdb", "mode": "local", "update": "current"},
    {"source": "vdb", "mode": "local", "update": "updated"},
    {"source": "osv", "mode": "network"},
])
def test_manual_run_with_current_sources(job, monkeypatch, advisories):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    job[3].update(advisories=advisories)
    job[3]["releases"]["pypi"] = {"source": "pypi", "mode": "network"}
    assert _submit(job)["status"] == "created"


_HASHED = (b"\xef\xbb\xbf# private comment\r\nDemo_Pkg==1.0 \\\r\n    --hash=sha256:" + b"A" * 64
           + b"\r\nbase==2.0 --hash=sha256:" + b"b" * 64 + b"\r\n")
_UPDATED = _HASHED.replace(b"1.0", b"1.1").replace(b"A" * 64, b"c" * 64)


def _hashed_job(job, monkeypatch, *, component=False, profile="pytest", before=_HASHED, after=_UPDATED):
    fake, workspace, updates, report = job
    root = workspace / "app"
    path = root / "requirements.txt"
    path.write_bytes(before)
    updates[:] = [(path, before, after)]
    report["projects"][0].update(manifest="requirements.txt", input_sha256=hashlib.sha256(before).hexdigest(),
                                  hash_mode="declared", declared_hashes_verified=True)
    report["python_checks"] = {"profile": profile, "tests": 1, "suite_sha256": "1" * 64}
    fake.files[0]["sha"] = _oid(before)
    if component:
        report["project_directory"] = "app"
        branch = BRANCH + "-" + hashlib.sha256(b"app").hexdigest()
        monkeypatch.setitem(globals(), "BRANCH", branch)
        fake.files.insert(0, {"path": "app", "type": "tree", "mode": "040000", "sha": TREE})
    else:
        monkeypatch.setenv("GITHUB_WORKSPACE", str(root))
        fake.files[0]["path"] = path.name
    return fake, root, updates, report


@pytest.mark.parametrize("profile", ["pytest", "unittest"])
@pytest.mark.parametrize("component", [False, True])
def test_hash_bound_drafts_publish_only_the_reconstructed_bytes(job, monkeypatch, profile, component):
    selected = _hashed_job(job, monkeypatch, component=component, profile=profile)
    fake, root, _, _ = selected
    assert _submit(selected)["status"] == "created"
    assert (root / "requirements.txt").read_bytes() == _HASHED
    assert base64.b64decode(fake.writes[0][2]["content"]) == _UPDATED
    assert fake.writes[1][2]["tree"][0]["path"] == (FILE if component else "requirements.txt")
    assert "private comment" not in str(fake.pr) and fake.pr["draft"] is True
    fake.calls.clear()
    assert _submit(selected)["status"] == "unchanged" and not fake.writes


@pytest.mark.parametrize("case", [
    "mode_missing", "mode_changed", "missing", "false", "truthy_int", "wrong_hash", "suite_missing",
    "profile", "suite", "zero", "node", "provider", "roots", "two_projects", "two_files", "nested", "variant",
])
def test_hash_bound_drafts_require_positive_worker_evidence_before_api(job, monkeypatch, case):
    selected = _hashed_job(job, monkeypatch)
    fake, root, updates, report = selected
    item = report["projects"][0]
    if case == "mode_missing":
        del item["hash_mode"]
    elif case == "mode_changed":
        item["hash_mode"] = "none"
    elif case == "missing":
        del item["declared_hashes_verified"]
    elif case in {"false", "truthy_int"}:
        item["declared_hashes_verified"] = False if case == "false" else 1
    elif case == "wrong_hash":
        item["input_sha256"] = "f" * 64
    elif case == "suite_missing":
        del report["python_checks"]
    elif case == "profile":
        report["python_checks"]["profile"] = "custom"
    elif case == "suite":
        report["python_checks"]["suite_sha256"] = "invalid"
    elif case == "zero":
        report["python_checks"]["tests"] = 0
    elif case == "node":
        report["node_checks"] = dict(report["python_checks"], profile="node:test")
    elif case == "provider":
        item.update(provider="npm", completeness="complete")
    elif case == "roots":
        item["pin_graph"] = {"status": "incomplete"}
    elif case == "two_projects":
        report["projects"].append(dict(item, manifest="other/requirements.txt"))
    elif case == "two_files":
        updates *= 2
    else:
        name = "nested/requirements.txt" if case == "nested" else "requirements-prod.txt"
        path = root / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(_HASHED)
        item["manifest"] = name
        updates[:] = [(path, _HASHED, _UPDATED)]
    assert _blocked(selected)["reason"] == "unverified_hashed_update"
    assert not fake.calls


@pytest.mark.parametrize("inputs", [None, {}, {"before": "a" * 64, "after": "a" * 64},
                                    {"before": "a" * 64, "after": "z" * 64}])
def test_hash_bound_delivery_needs_distinct_verified_trees_before_contacting_github(job, monkeypatch, inputs):
    fake, root, updates, report = _hashed_job(job, monkeypatch)
    report["verified_inputs"] = inputs
    result = github_pr.submit(root, updates, report)
    assert result == {"status": "blocked", "reason": "unverified_hashed_update"}
    assert not fake.calls


@pytest.mark.parametrize("after", [
    _UPDATED.replace(b"private comment", b"new comment"),
    _UPDATED.replace(b"Demo_Pkg", b"demo-pkg"), _UPDATED.replace(b"\r\n", b"\n"),
    _UPDATED.replace(b"b" * 64, b"d" * 64), _UPDATED.replace(b"c" * 64, b"A" * 64),
    _UPDATED.replace(b"1.1", b"0.9"), _UPDATED.replace(b"1.1", b"1.0.0"),
    _UPDATED.replace(b"1.1", b"1.0"), _UPDATED.replace(b"base", b"other"),
    _UPDATED.split(b"base==")[0], _UPDATED + b"more==1 --hash=sha256:" + b"d" * 64 + b"\n",
    _UPDATED + b"-r private.txt\n", _UPDATED.replace(b" --hash=sha256:" + b"b" * 64, b""),
    AFTER,
])
def test_reported_success_never_authorizes_extra_edits_or_weaker_integrity(job, monkeypatch, after):
    selected = _hashed_job(job, monkeypatch, after=after)
    assert _blocked(selected)["reason"] == "invalid_hashed_update"
    assert not selected[0].calls


@pytest.mark.parametrize("before,after", [(BEFORE, _UPDATED), (_HASHED, AFTER), (BEFORE, AFTER)])
def test_hash_mode_cannot_be_forged_or_downgraded(job, monkeypatch, before, after):
    selected = _hashed_job(job, monkeypatch, before=before, after=after)
    if before == _HASHED or after == _UPDATED:
        del selected[3]["projects"][0]["hash_mode"]
    _blocked(selected)
    assert not selected[0].calls


def test_plain_pin_with_a_comment_mentioning_hash_keeps_plain_delivery(job):
    fake, root, updates, _ = job
    before = BEFORE.replace(b"private comment", b"use --hash next time")
    (root / FILE).write_bytes(before)
    fake.files[0]["sha"] = _oid(before)
    updates[0] = (root / FILE, before, before.replace(b"1.0", b"1.1"))
    assert _submit(job)["status"] == "created"


@pytest.mark.parametrize("scenario,code", [("pass", 0), ("missing_flag", 3), ("changed_tests", 4)])
def test_ci_hash_bound_draft_rechecks_the_project_before_any_api_operation(job, tmp_path, monkeypatch,
                                                                          scenario, code):
    from scripts import ci, isolated_tests
    from tests.test_hashed_pin_smoke import _case, _SUITE

    case = _case(tmp_path, continued=True, paired=True)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(case.root))
    fake = job[0]
    fake.files = [{"path": p.relative_to(case.root).as_posix(), "type": "blob", "mode": "100644",
                   "sha": _oid(p.read_bytes())} for p in case.root.rglob("*") if p.is_file()]
    output = tmp_path / "report"
    run_checks = isolated_tests.run_checks
    checks = []

    def invoke(args, cwd, timeout, *, stdout):
        assert args[:2] == ["fake-docker", "run"] and isolated_tests.PYTHON_IMAGE in args
        assert not fake.calls
        stdout.write(json.dumps({"tests": 1, "suite_sha256": _SUITE}).encode() + b"\n")
        return 0

    def verify(*args, **kwargs):
        result = run_checks(*args, **kwargs)
        assert result["status"] == "passed" and result["wheel_preparation"]["declared_hashes_verified"]
        if scenario == "missing_flag":
            del result["wheel_preparation"]["declared_hashes_verified"]
        return result

    check_inputs = ci._check_inputs

    def recheck(*args):
        check_inputs(*args)
        checks.append(True)
        if scenario == "changed_tests" and len(checks) == 2:
            (case.root / "tests/test_version.py").write_bytes(b"# changed after verification\n")

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fake-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    monkeypatch.setattr(isolated_tests, "run_checks", verify)
    monkeypatch.setattr(ci, "_check_inputs", recheck)
    # GitHub jobs require an online context. Both metadata sources remain local
    # and the job fixture models every permitted GitHub request in memory.
    args = [arg for arg in case.args if arg != "--offline"]
    assert ci.main([*args, "--verify-python", "unittest", "--wheelhouse", str(case.wheels),
                    "--github-draft", "-o", str(output)]) == code
    summary = json.loads((output / "summary.json").read_bytes())
    assert case.pin.read_bytes() == case.before and not summary["applied"]
    if code:
        assert not fake.calls and "delivery" not in summary
    else:
        assert summary["delivery"]["status"] == "created"
        assert base64.b64decode(fake.writes[0][2]["content"]) == case.after


@pytest.mark.parametrize("kind", ["outside", "workflow", "duplicate", "changed", "empty", "no_change", "too_many"])
def test_only_verified_manifest_edits_reach_git(job, kind):
    fake, root, updates, report = job
    if kind in {"outside", "workflow"}:
        path = root.parent / "requirements.txt" if kind == "outside" else root / ".github/workflows/requirements.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(BEFORE)
        updates[0] = (path, BEFORE, AFTER)
        report["projects"][0]["manifest"] = "../requirements.txt" if kind == "outside" else ".github/workflows/requirements.txt"
    elif kind == "changed":
        (root / FILE).write_bytes(b"edited")
    elif kind == "empty":
        updates.clear()
    elif kind == "no_change":
        updates[0] = (root / FILE, BEFORE, BEFORE)
    else:
        updates *= 2 if kind == "duplicate" else 26
    _blocked(job)
    assert not fake.calls


@pytest.mark.parametrize("kind", ["truncated", "missing", "symlink", "sha", "branch"])
def test_remote_tree_must_match_local_verified_bytes(job, kind):
    fake = job[0]
    if kind == "truncated":
        fake.truncated = True
    elif kind == "missing":
        fake.files.clear()
    elif kind == "symlink":
        fake.files[0]["mode"] = "120000"
    elif kind == "sha":
        fake.files[0]["sha"] = OTHER
    else:
        fake.base = OTHER
    _blocked(job)
    assert not fake.writes


@pytest.mark.parametrize("kind", ["orphan", "author", "fork", "tip", "ref", "marker", "head_marker",
                                  "closed", "merged_retained", "ready", "base", "committer", "message"])
def test_refuse_foreign_non_draft_or_detached_branches(job, kind):
    fake = _existing(job)
    pr = fake.pr
    if kind == "orphan":
        fake.pr = None
    elif kind == "author":
        pr["user"]["login"] = "other"
    elif kind == "fork":
        pr["head"]["repo"]["full_name"] = "fork/service"
    elif kind == "tip":
        pr["head"]["sha"] = OTHER
    elif kind == "ref":
        pr["head"]["ref"] = "unrelated-branch"
    elif kind == "marker":
        pr["body"] = f"<!-- depreach:head:{fake.tip} -->"
    elif kind == "head_marker":
        pr["body"] = pr["body"].replace(fake.tip, OTHER)
    elif kind in {"closed", "merged_retained"}:
        pr.update(state="closed", merged_at="2026-03-19" if kind == "merged_retained" else None)
    elif kind == "ready":
        pr["draft"] = False
    elif kind == "base":
        pr["base"]["ref"] = "other"
    elif kind == "committer":
        fake.commits[fake.tip]["committer"]["login"] = "developer"
    else:
        fake.commits[fake.tip]["commit"]["message"] = "unrelated change"
    _blocked(job)
    assert not fake.writes


def test_base_race_after_building_commit_prevents_ref_or_pr_writes(job):
    fake = job[0]

    def race(method, path):
        if method == "POST" and path == "/git/commits":
            fake.base = OTHER

    fake.hook = race
    result = _blocked(job)
    assert result["reason"] == "base_changed_rescan_required"
    assert fake.tip is None and fake.pr is None


def test_changed_base_requires_fresh_scan_even_for_identical_files(job, monkeypatch):
    fake = _existing(job)
    original = fake.tip
    fake.base = OTHER
    assert _blocked(job)["reason"] == "base_changed_rescan_required"
    assert not fake.writes
    monkeypatch.setenv("GITHUB_SHA", OTHER)
    result = _submit(job)
    assert result["status"] == "updated" and result["base_sha"] == OTHER
    assert fake.commits[fake.tip]["commit"]["parents"] == [original, OTHER]
    assert OTHER in fake.pr["body"] and fake.tip != original


def test_tip_race_before_draft_creation(job):
    fake = job[0]

    def race(method, path):
        if method == "GET" and fake.tip is not None:
            fake.tip = OTHER

    fake.hook = race
    _blocked(job)
    assert fake.pr is None


def test_repeat_rechecks_branch_before_returning_unchanged(job):
    fake = _existing(job)

    def race(method, path):
        if path.startswith("/git/trees/"):
            fake.tip = OTHER

    fake.hook = race
    _blocked(job)
    assert not fake.writes


def test_competing_update_rejected_without_retry_or_force(job):
    fake = _existing(job)
    job[2][0] = (job[1] / FILE, BEFORE, b"demo==2.0\n")

    def race(method, path):
        if method == "PATCH" and path.startswith("/git/refs/"):
            fake.tip = OTHER

    fake.hook = race
    _blocked(job)
    assert fake.tip == OTHER
    assert [path for method, path, _ in fake.writes if method == "PATCH"] == ["/git/refs/heads/" + BRANCH]


@pytest.mark.parametrize("when", ["before_ref", "before_body", "unchanged"])
def test_draft_hand_off_during_delivery_stops_further_updates(job, when):
    fake = _existing(job)
    original = fake.tip
    if when != "unchanged":
        job[2][0] = (job[1] / FILE, BEFORE, b"demo==2.0\n")

    def race(method, path):
        if when != "before_body" and path.startswith("/git/trees/"):
            fake.pr["draft"] = False
        if when == "before_body" and fake.tip != original:
            fake.pr["state"] = "closed"

    fake.hook = race
    _blocked(job)
    if when != "before_body":
        assert fake.tip == original
    assert not any(path == "/pulls/7" for _, path, _ in fake.writes)


def test_merged_and_deleted_branch_allows_a_fresh_draft(job):
    fake = _existing(job)
    fake.pr.update(state="closed", merged_at="2026-03-19")
    fake.tip = None
    assert _submit(job)["status"] == "created"
    assert fake.pr["draft"] is True and fake.pr["state"] == "open"


def test_npm_updates_require_matching_source_and_complete_lockfile(job):
    fake, root, updates, report = job
    name = "app/package-lock.json"
    path = root / name
    before, after = b'{"version":"1"}', b'{"version":"2"}'
    path.write_bytes(before)
    updates[:] = [(path, before, after)]
    fake.files[0].update(path=name, sha=_oid(before))
    project = report["projects"][0]
    project.update(manifest=name, provider="npm", input_sha256=hashlib.sha256(before).hexdigest(),
                   completeness="complete", inventory_reasons=[])
    _blocked(job)
    assert not fake.calls
    report["releases"]["npm"] = {"source": "npm", "mode": "network"}
    project.update(completeness="partial", inventory_reasons=["unknown_peer"])
    _blocked(job)
    assert not fake.calls
    project.update(completeness="complete", inventory_reasons=[])
    assert _submit(job)["status"] == "created"
    assert fake.writes[1][2]["tree"][0]["path"] == name


@pytest.mark.parametrize("failure", [302, 403, 429, 500, "timeout", "wrong_blob"])
def test_transport_errors_never_expose_response_or_token(job, failure):
    fake = job[0]

    def reject(method, path):
        if path == "/git/blobs":
            if failure == "timeout":
                raise requests.Timeout(TOKEN)
            return _response({"sha": OTHER, "message": TOKEN}, 201 if failure == "wrong_blob" else failure)

    fake.hook = reject
    _blocked(job)
    assert fake.tip is None and fake.pr is None


@pytest.mark.parametrize("outcome,code", [("passed", 0), ("failed", 3), ("blocked", 3), ("base_changed", 4)])
def test_ci_delivers_only_after_passed_checks_without_editing_checkout(job, monkeypatch, outcome, code, docker):
    from scripts import ci
    from scripts.isolated_tests import run_checks

    fake, root, updates, _ = job
    advisory = {"id": "TEST-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}]}
    release = {"info": {"name": "demo", "version": "1.1", "requires_dist": [], "yanked": False},
               "urls": [{"packagetype": "bdist_wheel", "filename": "demo-1.1-py3-none-any.whl", "yanked": False}]}
    db, registry = root.parent / "advisories.json", root.parent / "releases.json"
    db.write_text(json.dumps([advisory]), encoding="utf-8")
    registry.write_text(json.dumps([release]), encoding="utf-8")
    output = root.parent / "output"

    def verify(checkout, proposals, **config):
        assert checkout == root and proposals == updates and not fake.calls
        if outcome == "base_changed":
            fake.base = OTHER
        if outcome in ("base_changed", "passed"):
            return run_checks(checkout, proposals, **config)
        return {"status": outcome}

    monkeypatch.setattr("scripts.isolated_tests.run_checks", verify)
    argv = [str(root), "--advisories", str(db), "--releases", str(registry), "-o", str(output),
            "--verify-image", "sha256:" + "a" * 64, "--github-draft"]
    assert ci.main(argv) == code
    summary = json.loads((output / "summary.json").read_bytes())
    assert (root / FILE).read_bytes() == BEFORE and not summary["applied"]
    assert TOKEN not in json.dumps(summary)
    if outcome in {"failed", "blocked"}:
        assert not fake.calls and "delivery" not in summary
    else:
        assert summary["delivery"] == json.loads((output / "delivery.json").read_bytes())
        assert summary["delivery"]["status"] == ("blocked" if code else "created")
        assert bool(fake.writes) == (code == 0)
