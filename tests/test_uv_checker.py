"""Exercise the actual snapshot, proof and rollback boundaries with an inert Docker runner."""
import subprocess

import pytest

from scripts import ci, isolated_tests
from tests.test_ci import read
from tests.test_ci_uv_fix import repo, resolver, _args, _lock, _PROJECT, _sha
from tests.test_isolated_tests import IMAGE, _snapshot


@pytest.mark.parametrize("event", ["success", "test_failure", "manifest_change", "source_change", "tampered_proof",
                                   "policy", "preview"])
def test_only_confirmed_passing_snapshots_can_apply_uv_update(repo, resolver, event, monkeypatch):
    calls = []

    def docker(command, **kwargs):
        assert command[:2] == ["trusted-docker", "run"]
        assert "--pull=never" in command and command[command.index("--network") + 1] == "none"
        assert IMAGE in command
        folder = _snapshot(command)
        assert (folder / "pyproject.toml").read_bytes() == _PROJECT
        assert {file.name for file in folder.iterdir()} == {"pyproject.toml", "uv.lock", "app.py"}
        calls.append((folder / "uv.lock").read_bytes())
        if len(calls) == 2:
            if event == "test_failure":
                return subprocess.CompletedProcess(command, 1)
            if event in {"source_change", "manifest_change"}:
                (repo / ("app.py" if event == "source_change" else "pyproject.toml")).write_bytes(b"# changed\n")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "trusted-docker")
    monkeypatch.setattr(isolated_tests.subprocess, "run", docker)
    if event == "tampered_proof":
        original = isolated_tests.run_checks

        def tamper(*args, **kwargs):
            result = original(*args, **kwargs)
            result["after"]["snapshot_sha256"] = result["before"]["snapshot_sha256"]
            return result

        monkeypatch.setattr(isolated_tests, "run_checks", tamper)
    flags = [] if event == "preview" else ["--apply"]
    if event == "policy":
        flags += ["--fail-on", "any"]
    out = repo.parent / "checks"
    code = ci.main([*_args(repo), "--offline", "--verify-image", IMAGE, *flags, "-o", str(out)])
    report = read(out / "summary.json")
    proposal = read(out / "project-0001/proposal.json")
    assert report["exit_code"] == code
    assert report["projects"][0]["update"] == "proposed"
    assert proposal["transitive_resolution"] == "uv_offline"
    if event == "policy":
        assert not calls and not report["applied"] and code == 1
        assert not proposal["apply_eligible"]
    else:
        assert calls == [_lock(), _lock("1.2.1")]
        checked = read(out / "verification.json")
        if event in {"success", "preview"}:
            assert checked["status"] == "passed" and code == 0
            assert proposal["project_tests"] == "passed" and proposal["apply_eligible"]
            assert report["applied"] == (["uv.lock"] if event == "success" else [])
        else:
            assert checked["status"] in {"blocked", "failed"} and code == 3
            assert not report["applied"] and not proposal["apply_eligible"]
    assert (repo / "uv.lock").read_bytes() == (_lock("1.2.1") if event == "success" else _lock())
    assert proposal["before_sha256"] == _sha(_lock()) and proposal["after_sha256"] == _sha(_lock("1.2.1"))


@pytest.mark.parametrize("change", ["lock", "manifest", "neighbor"])
def test_inputs_are_rechecked_even_after_successful_checker(repo, resolver, monkeypatch, change):
    original = ci._record_verification

    def after(*args, **kwargs):
        original(*args, **kwargs)
        path = {"lock": "uv.lock", "manifest": "pyproject.toml", "neighbor": "requirements.txt"}[change]
        with (repo / path).open("ab") as stream:
            stream.write(b"\n# concurrent edit\n")

    monkeypatch.setattr(ci, "_record_verification", after)
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "trusted-docker")
    monkeypatch.setattr(isolated_tests.subprocess, "run",
                        lambda command, **kwargs: subprocess.CompletedProcess(command, 0))
    out = repo.parent / "late-changes"
    assert ci.main([*_args(repo), "--offline", "--verify-image", IMAGE, "--apply", "-o", str(out)]) == 4
    report = read(out / "summary.json")
    assert report["errors"][0]["stage"] == "apply" and not report["applied"]
    expected = _lock() + (b"\n# concurrent edit\n" if change == "lock" else b"")
    assert (repo / "uv.lock").read_bytes() == expected
