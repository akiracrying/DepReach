"""Use authored root inventories and a fake Docker transport, never an actual pull."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import action_autofix, ci_profile, isolated_tests
from tests.test_ci_profile import _file, _npm, _python, _PYTEST
from tests.test_pnpm_profile import _project as _pnpm


_REASONS = {"unittest": "python_unittest_import", "pytest": "python_pytest_pin",
            "npm": "npm_node_test_import", "pnpm": "pnpm_node_test_import"}
_NONE = {"profile": None, "reason": "unsupported_project", "args": [], "image": None}


@pytest.fixture
def root(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package execution or external subprocess permitted")

    for operation in ("subprocess.Popen", "subprocess.run", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "os.system", "runpy.run_path"):
        monkeypatch.setattr(operation, forbidden)
    work = tmp_path / "runner temp"
    work.mkdir()
    monkeypatch.chdir(work)
    project = tmp_path / "private checkout $(untrusted)"
    project.mkdir()
    return project


def _create(root, profile):
    if profile == "pytest":
        _python(root, pins="demo==1.0\npytest==8.4.0\n", source=_PYTEST)
    else:
        {"unittest": _python, "npm": _npm, "pnpm": _pnpm}[profile](root)


def _expected(profile):
    if profile in ("unittest", "pytest"):
        image = isolated_tests.PYTHON_IMAGE
        flags = ["--allow-pypi", "--verify-python", profile, "--download-wheels"]
    else:
        image = isolated_tests.NODE_IMAGE
        flags = ["--allow-npm", "--verify-node", "--download-npm-archives"]
    return {"profile": profile, "reason": _REASONS[profile], "image": image,
            "args": ["--autofix-profile", profile, "--github-draft", "--verify-image", image,
                     "--search-alternatives", *flags]}


def _cli(capsys, argv, expected):
    assert action_autofix.main(argv) == 0
    captured = capsys.readouterr()
    assert not captured.err
    payload = json.loads(captured.out)
    assert payload == expected
    assert captured.out == json.dumps(payload, separators=(",", ":")) + "\n"


def _blocked(capsys, argv):
    assert action_autofix.main(argv) == 4
    captured = capsys.readouterr()
    assert not captured.out and captured.err == "DepReach could not prepare automatic dependency checks.\n"


@pytest.mark.parametrize("profile", _REASONS)
def test_static_selection_is_closed_and_does_not_invoke_docker(root, profile, capsys, monkeypatch):
    _create(root, profile)
    monkeypatch.setattr(isolated_tests, "_docker", lambda *_: pytest.fail("Not asked to pull"))
    monkeypatch.setenv("CHECK_IMAGE", "untrusted-image")
    expected = _expected(profile)
    assert action_autofix.select(root) == expected
    _cli(capsys, [str(root)], expected)


@pytest.mark.parametrize("case", ["empty", "no_tests", "multiple", "subdirectory", "unsupported"])
def test_unsupported_project_never_pulls_even_if_requested(root, capsys, monkeypatch, case):
    if case == "no_tests":
        _file(root, "requirements.txt", "demo==1.0\n")
    elif case == "multiple":
        _npm(root)
        _python(root / "private-service")
    elif case == "subdirectory":
        _python(root / "private-service")
    elif case == "unsupported":
        _python(root, pins="private-package>=1\n")
    monkeypatch.setattr(isolated_tests, "_docker", lambda *_: pytest.fail("No supported root"))
    _cli(capsys, [str(root), "--pull"], _NONE)


@pytest.mark.parametrize("detection", [
    ("pytest", "python_unittest_import"), ("node:test", "python_pytest_pin"),
    ("pnpm", "pnpm_node_test_import"), ("node:test", "private-unknown-reason"),
    (None, "npm_node_test_import"), (["unittest"], "python_unittest_import"), ("unittest", {}),
])
def test_neither_a_recognized_reason_nor_a_runner_alone_authorizes_a_pull(root, capsys, monkeypatch, detection):
    def detect(path):
        print("private diagnostic", file=sys.stderr)
        print("private checkout")
        return detection

    monkeypatch.setattr(ci_profile, "detect_profile", detect)
    monkeypatch.setattr(isolated_tests, "_docker", lambda *_: pytest.fail("No established reason"))
    _cli(capsys, [str(root), "--pull"], _NONE)


def _docker_path(directory):
    path = directory / ("docker.exe" if os.name == "nt" else "docker")
    path.write_bytes(b"synthetic executable marker only")
    path.chmod(0o755)
    return path


@pytest.mark.parametrize("profile", _REASONS)
def test_pull_uses_only_the_pinned_digest_and_an_empty_private_home(root, capsys, monkeypatch, profile):
    _create(root, profile)
    _docker_path(root)
    trusted = root.parent / "trusted tools"
    trusted.mkdir()
    binary = _docker_path(trusted)
    work = Path.cwd()
    config = work / "config.json"
    config.write_text("private authentication", encoding="utf-8")
    monkeypatch.setenv("PATH", os.pathsep.join([str(root), ".", str(trusted)]))
    for name in ("DOCKER_CONFIG", "DOCKER_HOST", "DOCKER_CONTEXT", "HTTP_PROXY", "GITHUB_TOKEN", "DRAFT_TOKEN",
                 "DEPREACH_AI_KEY", "RUNNER_TEMP"):
        monkeypatch.setenv(name, str(root))
    expected = _expected(profile)
    calls = []

    def fake(args, **options):
        directory = Path(options["cwd"])
        assert directory.parent == work and not list(directory.iterdir())
        assert not directory.is_relative_to(root)
        env = {"HOME": str(directory), "DOCKER_CONFIG": str(directory)}
        if os.name == "nt":
            env["SystemRoot"] = os.environ["SystemRoot"]
        assert options["env"] == env
        assert options["shell"] is False and 0 < options["timeout"] <= 120
        assert all(options[key] == subprocess.DEVNULL for key in ("stdin", "stdout", "stderr"))
        calls.append((args, directory))
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", fake)
    _cli(capsys, [str(root), "--pull"], expected)
    (command, private), = calls
    assert command == [str(binary.resolve()), "pull", expected["image"]]
    assert not private.exists() and config.read_text(encoding="utf-8") == "private authentication"


@pytest.mark.parametrize("failure", ["exit", "exception", "timeout", "docker_missing", "inside_project"])
def test_failed_pulls_never_return_draft_arguments_or_diagnostics(root, capsys, monkeypatch, failure):
    _python(root)
    if failure == "inside_project":
        monkeypatch.chdir(root)
    if failure == "docker_missing":
        _docker_path(root)
        monkeypatch.setenv("PATH", str(root))
    else:
        monkeypatch.setattr(isolated_tests, "_docker", lambda *_: "private-docker")

    def fail(args, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired("private-docker", 120)
        if failure == "exception":
            raise OSError("private diagnostic")
        assert failure == "exit"
        return subprocess.CompletedProcess(args, 1)

    monkeypatch.setattr(subprocess, "run", fail)
    _blocked(capsys, [str(root), "--pull"])
    assert not list(Path.cwd().glob("depreach-pull-*"))


@pytest.mark.parametrize("args", [[], ["private-relative"], ["--pull"], ["root", "--p"], ["root", "--pull=1"],
                                  ["root", "--pull", "--pull"], ["root", "private-option"]])
def test_bad_arguments_are_silent_about_values(root, capsys, monkeypatch, args):
    monkeypatch.setattr(ci_profile, "detect_profile", lambda *_: pytest.fail("Invalid arguments"))
    _blocked(capsys, [str(root) if item == "root" else item for item in args])
