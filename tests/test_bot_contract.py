"""Verify the boundary between the CI scanner, offline checker and draft writer.

The GitHub API and container CLI are in-memory doubles. Only the source and
provider inputs under pytest's synthetic workspace are used.
"""
import json
import re
import subprocess
from pathlib import Path

import pytest

from scripts import ci, isolated_tests
from tests.test_action import SCAN
from tests.test_github_pr import AFTER, BEFORE, FILE, OTHER, _oid, forbid_network, job


IMAGE = "checks.example/offline@sha256:" + "1" * 64


@pytest.fixture
def draft(job, monkeypatch):
    fake, root, _, _ = job
    app = root / "app" / "app.py"
    app.write_bytes(b"# trusted test fixture\n")
    fake.files.append({"path": "app/app.py", "mode": "100644", "type": "blob", "sha": _oid(app.read_bytes())})
    db, registry = root.parent / "advisories.json", root.parent / "releases.json"
    db.write_text(json.dumps([{"id": "TEST-1", "affected": [
        {"package": {"ecosystem": "PyPI", "name": "demo"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}
    ]}]), encoding="utf-8")
    registry.write_text(json.dumps([{
        "info": {"name": "demo", "version": "1.1", "requires_dist": [], "yanked": False},
        "urls": [{"packagetype": "bdist_wheel", "filename": "demo-1.1-py3-none-any.whl", "yanked": False}],
    }]), encoding="utf-8")
    output = root.parent / "report"
    checked = []

    def invoke(command, *args, **kwargs):
        assert command[:2] == ["fixture-runtime", "run"]
        mount = command[command.index("--mount") + 1]
        snapshot = Path(mount.split("source=")[1].split(",target=")[0])
        checked.append(((snapshot / FILE).read_bytes(), (snapshot / "app/app.py").read_bytes()))
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-runtime")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)

    def scan():
        code = ci.main([str(root), "--advisories", str(db), "--releases", str(registry), "-o", str(output),
                        "--verify-image", IMAGE, "--github-draft"])
        report = json.loads((output / "summary.json").read_bytes())
        assert report["exit_code"] == code and report["findings"] == 1
        assert not report["applied"] and (root / FILE).read_bytes() == BEFORE
        return code, report

    return fake, app, checked, scan


def test_two_checks_match_draft_bytes_and_base_source(draft):
    fake, app, checked, scan = draft
    code, report = scan()
    assert checked == [(BEFORE, app.read_bytes()), (AFTER, app.read_bytes())]
    assert code == 0 and report["delivery"]["status"] == "created"
    assert report["verification"] == "passed"
    inputs = report["verified_inputs"]
    assert set(inputs) == {"before", "after"} and inputs["before"] != inputs["after"]
    assert all(re.fullmatch("[0-9a-f]{64}", digest) for digest in inputs.values())
    tree = next(body for _, endpoint, body in fake.writes if endpoint == "/git/trees")
    assert tree["tree"] == [{"path": FILE, "mode": "100644", "type": "blob", "sha": _oid(AFTER)}]


@pytest.mark.parametrize("difference", ["different_bytes", "extra_local", "extra_remote", "different_mode"])
def test_remote_base_must_match_checked_source_beyond_changed_manifest(draft, difference):
    fake, app, checked, scan = draft
    remote = next(item for item in fake.files if item["path"] == "app/app.py")
    if difference == "different_bytes":
        remote["sha"] = _oid(b"# different module at HEAD\n")
    elif difference == "extra_local":
        fake.files.remove(remote)
    elif difference == "extra_remote":
        fake.files.append({"path": "app/other.py", "mode": "100644", "type": "blob", "sha": _oid(b"# extra\n")})
    else:
        remote["mode"] = "100755"
    code, report = scan()
    assert checked == [(BEFORE, app.read_bytes()), (AFTER, app.read_bytes())]
    assert code == 4 and not fake.writes
    assert report["delivery"] == {"status": "blocked", "reason": "verified_tree_mismatch"}


def test_source_changed_after_checks_is_not_deliverable(draft, monkeypatch):
    fake, app, checked, scan = draft
    verify = isolated_tests.run_checks
    original = app.read_bytes()

    def edited(*args, **kwargs):
        result = verify(*args, **kwargs)
        app.write_bytes(b"# checkout changed while tests ran\n")
        return result

    monkeypatch.setattr(isolated_tests, "run_checks", edited)
    code, report = scan()
    assert checked == [(BEFORE, original), (AFTER, original)]
    assert code == 3 and not fake.calls and report["verification"] == "blocked"


@pytest.mark.parametrize("ref", ["tip", "base"])
def test_branch_move_during_draft_creation_is_reported_as_failed_delivery(draft, ref):
    fake, _, _, scan = draft

    def move_branch(method, path):
        if (method, path) == ("POST", "/pulls"):
            setattr(fake, ref, OTHER)

    fake.hook = move_branch
    code, report = scan()
    # The server has already opened the draft. Never report success with stale
    # SHAs and never attempt to overwrite a competing update.
    assert fake.pr is not None and fake.writes[-1][:2] == ("POST", "/pulls")
    assert getattr(fake, ref) == OTHER
    assert code == 4 and report["delivery"]["status"] == "blocked"


def test_unexecuted_checks_cannot_authorize_delivery(draft, monkeypatch):
    fake, _, checked, scan = draft

    def skipped(*args, **kwargs):
        return {"status": "passed", "before": {"status": "not_run"}, "after": {"status": "not_run"}}

    monkeypatch.setattr(isolated_tests, "run_checks", skipped)
    code, report = scan()
    assert not checked and not fake.calls and code == 3
    assert report["verification"] == "blocked"


@pytest.mark.parametrize("side, field, value", [
    ("before", "status", "not_run"), ("after", "exit_code", 1),
])
def test_snapshot_digests_cannot_override_contradictory_outcomes(draft, monkeypatch, side, field, value):
    fake, app, checked, scan = draft
    verify = isolated_tests.run_checks

    def inconsistent(*args, **kwargs):
        result = verify(*args, **kwargs)
        assert result["status"] == "passed"
        result[side][field] = value
        return result

    monkeypatch.setattr(isolated_tests, "run_checks", inconsistent)
    code, report = scan()
    assert checked == [(BEFORE, app.read_bytes()), (AFTER, app.read_bytes())]
    assert code == 3 and not fake.calls and report["verification"] == "blocked"


def test_checked_batch_cannot_be_substituted_after_verification(draft, monkeypatch):
    fake, app, checked, scan = draft
    verify = isolated_tests.run_checks

    def substituted(root, updates, **kwargs):
        result = verify(root, updates, **kwargs)
        path, before, after = updates[0]
        updates[0] = path, before, after.replace(b"1.1", b"1.2")
        return result

    monkeypatch.setattr(isolated_tests, "run_checks", substituted)
    code, report = scan()
    assert checked == [(BEFORE, app.read_bytes()), (AFTER, app.read_bytes())]
    assert code == 3 and not fake.calls and report["verification"] == "blocked"


@pytest.mark.parametrize("mode", ["launch_error", "missing_report"])
def test_action_exposes_startup_or_missing_report_as_scan_error(tmp_path, monkeypatch, mode, capsys):
    work = tmp_path / "work"
    work.mkdir()
    outputs = tmp_path / "outputs"
    summary = tmp_path / "summary"
    monkeypatch.setenv("SCAN_OPTIONS", json.dumps({"work": str(work), "env": {}, "args": []}))
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))

    def run(command, **kwargs):
        assert command[1:5] == ["-I", "-m", "depreach", "ci"]
        if mode == "launch_error":
            raise OSError("private-diagnostic")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", run)
    exec(compile(SCAN["run"], "action.yml:scan", "exec"), {})
    fields = dict(line.split("=", 1) for line in outputs.read_text(encoding="utf-8").splitlines())
    assert fields["status"] == "4"
    logs = capsys.readouterr()
    assert "private-diagnostic" not in logs.out + logs.err + str(fields)
    if summary.exists():
        assert "private-diagnostic" not in summary.read_text(encoding="utf-8")
