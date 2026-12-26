"""Compare installed Python and npm previews from their trusted consumer directory."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import yaml


_REPO = "akiracrying/DepReach"
_FIXTURE = {
    "requirements.txt": b"demo==1.0\n",
    "test_demo.py": (b"import unittest\nclass Demo(unittest.TestCase):\n"
                     b"    def test_api(self): raise AssertionError('must never run')\n"),
}


def _check(text, sha, drafts):
    names = ["depreach.yml", "depreach-watch.yml"] + (["depreach-updates.yml"] if drafts else [])
    assert [s for s in text.splitlines() if s.startswith("# ")] == [f"# .github/workflows/{s}" for s in names]
    flows = list(yaml.safe_load_all(text))
    assert len(flows) == len(names)
    for flow in flows:
        job, = flow["jobs"].values()
        for step in job["steps"]:
            if "uses" in step:
                action, pin = step["uses"].split("@")
                assert re.fullmatch("[0-9a-f]{40}", pin) and pin != "0" * 40
                if action.startswith(_REPO):
                    assert pin == sha

    scan, monitor = flows[:2]
    assert scan["on"] == {"pull_request": {}, "workflow_dispatch": {}}
    assert scan["permissions"] == {"contents": "read"}
    job = scan["jobs"]["scan"]
    assert job.get("permissions", scan["permissions"]) == scan["permissions"]
    pr, manual = [step for step in job["steps"] if step.get("uses") == f"{_REPO}@{sha}"]
    assert pr["if"] == "github.event_name == 'pull_request'"
    assert pr["with"] == {"base-root": "${{ github.workspace }}/.depreach-base", "new-only": "true", "fail-on": "high"}
    assert manual["with"] == {"fail-on": "high"}
    assert set(monitor["on"]) == {"workflow_dispatch", "schedule"}
    assert monitor["on"]["schedule"] == [{"cron": "37 5 * * *"}]
    assert monitor["permissions"] == {"contents": "read", "actions": "read"}
    job = monitor["jobs"]["monitor"]
    assert job.get("permissions", monitor["permissions"]) == monitor["permissions"]
    assert "github.ref_name == github.event.repository.default_branch" in job["if"]
    steps = {step["id"]: step for step in job["steps"] if "id" in step}
    assert steps["history"]["uses"] == f"{_REPO}/history@{sha}"
    assert steps["watch"]["uses"] == f"{_REPO}/watch@{sha}"
    assert steps["watch"]["with"]["fail-on-event"] == "new_advisory,severity_changed,fix_hints_changed"
    assert steps["scan"]["uses"] == f"{_REPO}@{sha}" and steps["scan"]["with"] == {"fail-on": "high"}
    if drafts:
        updates = flows[2]
        assert updates["on"] == {"workflow_dispatch": {}, "schedule": [{"cron": "17 5 * * *"}]}
        assert updates["permissions"] == {"contents": "read"}
        proposal = updates["jobs"]["propose"]
        assert proposal["permissions"] == {"contents": "write", "pull-requests": "write"}
        assert "github.ref_name == github.event.repository.default_branch" in proposal["if"]
        update = proposal["steps"][-1]
        assert update["uses"] == f"{_REPO}@{sha}" and update["with"]["github-draft"] == "true"
        assert update["with"]["verify-python"] == "unittest"


def compare(sha):
    assert re.fullmatch("[0-9a-f]{40}", sha) and sha != "0" * 40
    launcher = Path("node_modules/.bin") / ("depreach.cmd" if os.name == "nt" else "depreach")
    commands = ([sys.executable, "-I", "-m", "depreach"], [str(launcher)])
    keep = {"PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "HOME", "USERPROFILE", "LANG"}
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update(DEPREACH_PYTHON=sys.executable, UV_OFFLINE="1")
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="autopilot-") as directory:
        repo = Path(directory)
        for files in ({}, _FIXTURE):
            for name, body in files.items():
                (repo / name).write_bytes(body)
            previews = []
            for command in commands:
                result = subprocess.run([*command, "init", repo.name, "--autopilot"], env=env,
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)
                assert {p.name: p.read_bytes() for p in repo.iterdir()} == files
                previews.append(result.stdout)
            assert previews[0] == previews[1], "The installed CLIs produced different workflow previews"
            _check(previews[0].decode("utf-8"), sha, bool(files))


def test_preview_comparison_rejects_mismatches_and_shared_wrong_pins(tmp_path, monkeypatch, capsys):
    # Only the test process needs pytest and the local scanner. The installed
    # smoke check above runs with the regular wheel dependencies alone.
    import pytest
    from scripts import action_pin, ci_setup

    def forbidden(*args, **kwargs):
        pytest.fail("No network or external commands in this fixture")

    monkeypatch.chdir(tmp_path)
    for operation in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)
    sha = "a" * 40
    monkeypatch.setattr(action_pin, "read_pin", lambda: sha)
    commands = []

    def invoke(command, **options):
        commands.append(command)
        assert command[-3::2] == ["init", "--autopilot"]
        assert options["env"]["DEPREACH_PYTHON"] == sys.executable
        assert ci_setup.main(command[-2:]) == 0
        payload = capsys.readouterr().out.encode("utf-8")
        if mismatch and command[0] != sys.executable:
            payload += b"\n"
        return subprocess.CompletedProcess(command, 0, stdout=payload)

    monkeypatch.setattr(subprocess, "run", invoke)
    mismatch = False
    compare(sha)
    assert len(commands) == 4 and len({cmd[-2] for cmd in commands}) == 1
    assert commands[0][:-3] == [sys.executable, "-I", "-m", "depreach"]
    assert Path(commands[1][0]).parent == Path("node_modules/.bin")
    with pytest.raises(AssertionError):
        compare("b" * 40)
    mismatch = True
    with pytest.raises(AssertionError, match="different workflow previews"):
        compare(sha)
    assert not list(tmp_path.iterdir())


if __name__ == "__main__":
    compare(sys.argv[1])
