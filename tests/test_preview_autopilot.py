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


def _check_sca(text, sha):
    check, maintenance = yaml.safe_load_all(text)
    assert set(check["jobs"]) == {"depreach-sca"}
    assert all(level == "read" for level in check["permissions"].values())
    assert set(maintenance["jobs"]) == {"depreach-sca", "repair"}
    assert set(maintenance["on"]) == {"workflow_dispatch", "schedule"}
    assert maintenance["jobs"]["depreach-sca"]["uses"] == "./.github/workflows/depreach-sca.yml"
    scan = check["jobs"]["depreach-sca"]
    repair = maintenance["jobs"]["repair"]
    for job in (scan, repair):
        assert job["runs-on"] == "ubuntu-latest"
        actions = [step["uses"] for step in job["steps"] if step.get("uses", "").startswith(_REPO + "@")]
        assert actions and set(actions) == {f"{_REPO}@{sha}"}
    assert "DEPREACH_DRAFT_TOKEN" not in text
    assert repair["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert "github.ref_name == github.event.repository.default_branch" in repair["if"]
    update, = [step for step in repair["steps"] if step.get("uses") == f"{_REPO}@{sha}"]
    assert update["with"]["github-token"] == "${{ github.token }}"


def _written_sca(command, env):
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="sca-") as directory:
        repo = Path(directory)
        for name, body in _FIXTURE.items():
            (repo / name).write_bytes(body)
        subprocess.run([*command, "init", repo.name, "--sca", "--write"], env=env,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)
        files = {path.relative_to(repo).as_posix(): path.read_bytes() for path in repo.rglob("*") if path.is_file()}
        for name, body in _FIXTURE.items():
            assert files.pop(name) == body
        assert set(files) == {".github/workflows/depreach-sca.yml", ".github/workflows/depreach-maintenance.yml"}
        return files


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
            for mode in ("--autopilot", "--sca"):
                previews = []
                for command in commands:
                    result = subprocess.run([*command, "init", repo.name, mode], env=env,
                                            stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True)
                    assert {p.name: p.read_bytes() for p in repo.iterdir()} == files
                    previews.append(result.stdout)
                assert previews[0] == previews[1], "The installed CLIs produced different workflow previews"
                if mode == "--sca":
                    _check_sca(previews[0].decode("utf-8"), sha)
                    if files:
                        wheel, npm = [_written_sca(command, env) for command in commands]
                        assert wheel == npm
                        written = [yaml.safe_load(wheel[f".github/workflows/depreach-{name}.yml"])
                                   for name in ("sca", "maintenance")]
                        assert written == list(yaml.safe_load_all(previews[0]))
                else:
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
        if command[-1] == "--write":
            assert command[-4] == "init" and command[-2] == "--sca"
            assert ci_setup.main(command[-3:]) == 0
            return subprocess.CompletedProcess(command, 0, stdout=capsys.readouterr().out.encode("utf-8"))
        commands.append(command)
        assert command[-3] == "init" and command[-1] in ("--autopilot", "--sca")
        assert options["env"]["DEPREACH_PYTHON"] == sys.executable
        assert ci_setup.main(command[-2:]) == 0
        payload = capsys.readouterr().out.encode("utf-8")
        if mismatch == command[-1] and command[0] != sys.executable:
            payload += b"\n"
        return subprocess.CompletedProcess(command, 0, stdout=payload)

    monkeypatch.setattr(subprocess, "run", invoke)
    mismatch = None
    compare(sha)
    assert [cmd[-1] for cmd in commands] == ["--autopilot", "--autopilot", "--sca", "--sca"] * 2
    assert len({cmd[-2] for cmd in commands}) == 1
    assert commands[0][:-3] == [sys.executable, "-I", "-m", "depreach"]
    assert Path(commands[1][0]).parent == Path("node_modules/.bin")
    with pytest.raises(AssertionError):
        compare("b" * 40)
    for number, name in enumerate(("depreach-sca", "repair")):
        assert ci_setup.main([".", "--sca"]) == 0
        documents = list(yaml.safe_load_all(capsys.readouterr().out))
        steps = documents[number]["jobs"][name]["steps"]
        action = next(step for step in steps if step.get("uses") == f"{_REPO}@{sha}")
        action["uses"] = f"{_REPO}@{'b' * 40}"
        with pytest.raises(AssertionError):
            _check_sca(yaml.safe_dump_all(documents), sha)
    for mismatch in ("--autopilot", "--sca"):
        with pytest.raises(AssertionError, match="different workflow previews"):
            compare(sha)
    assert not list(tmp_path.iterdir())


if __name__ == "__main__":
    compare(sys.argv[1])
