"""Preview the two workflows without executing the generated jobs."""
import socket
import subprocess

import pytest
import yaml

from scripts import ci_setup
from scripts.isolated_tests import NODE_IMAGE, NODE_VERSION, PYTHON_IMAGE
from tests.test_node_checker_smoke import _fixture as node_project


SHA = "1234567890" * 4
SCAN = ".github/workflows/depreach.yml"
UPDATE = ".github/workflows/depreach-updates.yml"
BASE = ["--action-sha", SHA]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or project execution during setup")
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)


def python_project(path, pytest_pin=False):
    project = path / "app"
    (project / "tests").mkdir(parents=True)
    (project / "requirements.txt").write_bytes(b"demo==1.0\n" + (b"pytest==8.4.0\n" if pytest_pin else b""))
    (project / "tests" / "test_app.py").write_text(
        "import unittest\nclass TestApp(unittest.TestCase):\n    def test_ready(self):\n        pass\n",
        encoding="utf-8")
    (project / "setup.py").write_bytes(b"raise AssertionError('untrusted-private-source')")
    return project


@pytest.mark.parametrize("kind", ["unittest", "pytest", "node:test"])
@pytest.mark.parametrize("daily", [False, True])
def test_dual_preview_and_exclusive_creation(tmp_path, capsys, kind, daily):
    root = node_project(tmp_path, "ok")[0] if kind == "node:test" else python_project(tmp_path, kind == "pytest")
    options = [str(root), *BASE, "--autofix", "--new-only", "--fail-on", "high"]
    if daily:
        options.append("--daily")
    assert ci_setup.main(options) == 0
    captured = capsys.readouterr()
    assert "untrusted-private-source" not in captured.err + captured.out
    assert "Selected " + kind in captured.err, captured.err
    assert not (root / ".github").exists()
    assert "# " + SCAN in captured.out and "# " + UPDATE in captured.out
    scan, update = list(yaml.safe_load_all(captured.out))
    assert scan["permissions"] == {"contents": "read"}
    assert set(scan["on"]) == {"workflow_dispatch", "pull_request"}
    assert not any(token in str(scan) for token in ("verify-image", "write", "allow-npm", "allow-pypi",
                                                    "github-token", "schedule", "pull_request_target"))
    pr_steps = scan["jobs"]["scan"]["steps"]
    assert pr_steps[-2]["with"]["new-only"] == "true"
    for step in pr_steps[-2:]:
        assert step["with"]["fail-on"] == "high"
        assert step["uses"].endswith("@" + SHA)
        if kind == "node:test":
            assert step["with"]["node-version"] == NODE_VERSION
    assert update["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert set(update["on"]) == ({"workflow_dispatch", "schedule"} if daily else {"workflow_dispatch"})
    job = update["jobs"]["propose"]
    assert "default_branch" in job["if"] and "ref_type" in job["if"]
    assert ("schedule" in job["if"]) is daily
    assert job["env"]["CHECK_IMAGE"] == (NODE_IMAGE if kind == "node:test" else PYTHON_IMAGE)
    assert job["steps"][0]["with"]["persist-credentials"] is False
    options_out = job["steps"][-1]["with"]
    assert options_out["fail-on"] == "never" and "new-only" not in options_out
    assert options_out["github-draft"] == "true" and options_out["github-token"] == "$" + "{{ github.token }}"
    if kind == "node:test":
        assert options_out["verify-node"] == options_out["allow-npm"] == "true"
        assert "allow-pypi" not in options_out
    else:
        assert options_out["verify-python"] == kind and options_out["allow-pypi"] == "true"
        assert "allow-npm" not in options_out
    assert ci_setup.main([*options, "--write"]) == 0
    for name, spec in ((SCAN, scan), (UPDATE, update)):
        assert yaml.safe_load((root / name).read_bytes()) == spec
    assert ci_setup.main([*options, "--write"]) == 4


@pytest.mark.parametrize("reason", ["ambiguous", "incomplete", "unknown", "no_tests"])
def test_profile_fallback_writes_only_read_only_workflow(tmp_path, capsys, reason):
    root = python_project(tmp_path)
    if reason == "ambiguous":
        (root / "requirements-dev.txt").write_bytes(b"test==2.0\n")
    elif reason == "incomplete":
        (root / "pyproject.toml").write_text("[project]\nname='app'", encoding="utf-8")
    elif reason == "unknown":
        (root / "requirements.txt").write_bytes(b"demo>0.1\n")
    else:
        (root / "tests/test_app.py").write_bytes(b"# No tests\n")
    assert ci_setup.main([str(root), *BASE, "--daily", "--new-only", "--autofix", "--write"]) == 0
    assert "Read-only" in capsys.readouterr().err
    scan = yaml.safe_load((root / SCAN).read_bytes())
    assert scan["permissions"] == {"contents": "read"} and "github-token" not in str(scan)
    assert scan["on"]["schedule"] == [{"cron": "17 5 * * *"}]
    manual = scan["jobs"]["scan"]["steps"][-1]
    assert "schedule" in manual["if"] and "new-only" not in manual["with"]
    assert not (root / UPDATE).exists()


@pytest.mark.parametrize("existing", [SCAN, UPDATE])
def test_preflight_considers_both_files_before_first_write(tmp_path, existing):
    root = python_project(tmp_path)
    target = root / existing
    target.parent.mkdir(parents=True)
    target.write_bytes(b"owner file\n")
    assert ci_setup.main([str(root), *BASE, "--autofix", "--write"]) == 4
    assert target.read_bytes() == b"owner file\n"
    assert list(target.parent.iterdir()) == [target]


def test_racing_second_write_preserves_owner_file_and_safe_first_step(tmp_path, monkeypatch):
    root = python_project(tmp_path)
    save = ci_setup._save_new
    def race(path, data):
        if path == root / UPDATE:
            path.write_bytes(b"created concurrently")
        save(path, data)
    monkeypatch.setattr(ci_setup, "_save_new", race)
    assert ci_setup.main([str(root), *BASE, "--autofix", "--write"]) == 4
    assert (root / UPDATE).read_bytes() == b"created concurrently"
    assert yaml.safe_load((root / SCAN).read_bytes())["permissions"] == {"contents": "read"}


@pytest.mark.parametrize("args", [
    ["--platform", "gitlab", "--daily"], ["--platform", "gitlab", "--autofix"],
    [*BASE, "--autofix", "--node-draft"], [*BASE, "--autofix", "--python-draft", "pytest"],
    [*BASE, "--autofix", "--draft-image", NODE_IMAGE], [*BASE, "--autofix", "--node-version", "22.0.0"],
])
def test_conflicting_switches_are_errors(tmp_path, args):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), "--write", *args])
    assert exc.value.code == 2 and not list(tmp_path.iterdir())
