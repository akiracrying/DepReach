"""Exercise the installed action pin through init. All files are temporary data."""
import sys

import pytest
import yaml

from scripts import action_pin, ci_setup


_COMMIT = "abcd1234" * 5
_EXPLICIT = "f1e2d3c4" * 5
_FORGED = "98765432" * 5
_ACTION = "akiracrying/DepReach@"
_STAMP = b'{"repository":"akiracrying/DepReach","sha":"' + _COMMIT.encode() + b'"}\n'
_FLAGS = ["--daily", "--autofix", "--new-only", "--write"]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("init cannot run tools or access the network")

    for operation in ("subprocess.Popen", "os.system", "socket.getaddrinfo", "socket.socket.connect"):
        monkeypatch.setattr(operation, forbidden)


@pytest.fixture
def install(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    module = tmp_path / "installer/action_pin.py"
    module.parent.mkdir()
    module.write_bytes(b"")
    monkeypatch.setattr(action_pin, "__file__", str(module))
    return root, module.with_name("action_commit.json")


def _poison(root, monkeypatch):
    monkeypatch.chdir(root)
    forged = _STAMP.replace(_COMMIT.encode(), _FORGED.encode())
    for path in (root / "action_commit.json", root / "scripts/action_commit.json"):
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(forged)
    for key in ("GITHUB_SHA", "GITHUB_ACTION_REF", "DEPREACH_ACTION_SHA", "DEPREACH_ACTION_COMMIT"):
        monkeypatch.setenv(key, _FORGED)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(root))
    monkeypatch.setenv("DEPREACH_ACTION_PIN_PATH", str(root / "action_commit.json"))


def _forbid_pin_read(monkeypatch):
    def forbidden():
        pytest.fail("This choice must not consult the bundled GitHub pin")

    monkeypatch.setattr(action_pin, "read_pin", forbidden)
    if hasattr(ci_setup, "read_pin"):
        monkeypatch.setattr(ci_setup, "read_pin", forbidden)


def _refused(root, capsys, *args):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(root), *args, *_FLAGS])
    output = capsys.readouterr()
    assert exc.value.code == 2 and "--action-sha" in output.err
    assert not output.out and "private-stamp" not in output.err
    assert str(root.parent) not in output.err and not (root / ".github").exists()


def test_dispatch_pins_all_three_action_steps_and_selects_real_unittest_profile(install, monkeypatch, capsys):
    import depreach
    root, stamp = install
    stamp.write_bytes(_STAMP)
    (root / "requirements.txt").write_bytes(b"demo==1.0\n")
    (root / "test_demo.py").write_bytes(
        b"import unittest\nclass Demo(unittest.TestCase):\n"
        b"    def test_api(self):\n        raise AssertionError('must never run')\n")
    monkeypatch.setattr(sys, "argv", ["depreach", "init", str(root), *_FLAGS])
    assert depreach.main() == 0
    assert "Selected unittest" in capsys.readouterr().err
    output = root / ".github/workflows"
    assert {p.name for p in output.iterdir()} == {"depreach.yml", "depreach-updates.yml"}
    scan = yaml.safe_load((output / "depreach.yml").read_bytes())
    draft = yaml.safe_load((output / "depreach-updates.yml").read_bytes())
    assert scan["permissions"] == {"contents": "read"}
    assert set(scan["on"]) == {"pull_request", "workflow_dispatch"}
    pr, manual = [step for step in scan["jobs"]["scan"]["steps"] if step.get("uses") == _ACTION + _COMMIT]
    assert pr["if"] == "github.event_name == 'pull_request'"
    assert pr["with"]["new-only"] == "true" and "base-root" in pr["with"]
    assert manual["if"] == "github.event_name == 'workflow_dispatch'"
    assert manual["with"] == {"fail-on": "never"}
    assert "github-token" not in str(scan)
    assert draft["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert set(draft["on"]) == {"schedule", "workflow_dispatch"}
    job = draft["jobs"]["propose"]
    assert "github.event.repository.default_branch" in job["if"]
    check = job["steps"][-1]
    assert check["uses"] == _ACTION + _COMMIT
    assert check["with"]["verify-python"] == "unittest" and check["with"]["github-draft"] == "true"
    assert "new-only" not in check["with"] and "base-root" not in check["with"]
    assert stamp.read_bytes() == _STAMP


def test_autofix_without_discoverable_tests_keeps_daily_scan_read_only(install, capsys):
    root, stamp = install
    stamp.write_bytes(_STAMP)
    (root / "requirements.txt").write_bytes(b"demo==1.0\n")
    assert ci_setup.main([str(root), *_FLAGS]) == 0
    assert "no_supported_tests" in capsys.readouterr().err
    output = root / ".github/workflows"
    assert [p.name for p in output.iterdir()] == ["depreach.yml"]
    workflow = yaml.safe_load((output / "depreach.yml").read_bytes())
    assert set(workflow["on"]) == {"schedule", "pull_request", "workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "read"}
    actions = [step for step in workflow["jobs"]["scan"]["steps"] if step.get("uses") == _ACTION + _COMMIT]
    assert len(actions) == 2 and "schedule" in actions[1]["if"]
    assert "github-token" not in str(workflow) and "github-draft" not in str(workflow)


def test_project_stamps_cwd_and_environment_cannot_supply_or_override_a_pin(install, monkeypatch, capsys):
    root, stamp = install
    _poison(root, monkeypatch)
    _refused(root, capsys)
    stamp.write_bytes(_STAMP)
    assert ci_setup.main([]) == 0
    preview = capsys.readouterr()
    assert _FORGED not in preview.out + preview.err
    assert yaml.safe_load(preview.out)["jobs"]["scan"]["steps"][-1]["uses"] == _ACTION + _COMMIT
    assert not (root / ".github").exists()


@pytest.mark.parametrize("bad", [
    b"", b"private-stamp", _STAMP.strip(), _STAMP.replace(b"\n", b"\r\n"),
    _STAMP.replace(b"DepReach", b"private-stamp"), _STAMP.replace(b"DepReach", b"depreach"), _STAMP + _STAMP,
    _STAMP.replace(_COMMIT.encode(), b"\xff" + b"1" * 39), _STAMP.replace(b'"sha"', b'"ref"'),
    _STAMP.replace(_COMMIT.encode(), _COMMIT.upper().encode()), _STAMP.replace(_COMMIT.encode(), b"0" * 40),
    _STAMP.replace(_COMMIT.encode(), b"main"), _STAMP.replace(b"{", b'{"sha":"private-stamp",'),
])
def test_corrupt_release_pin_refuses_to_guess_or_write(install, monkeypatch, capsys, bad):
    root, stamp = install
    _poison(root, monkeypatch)
    stamp.write_bytes(bad)
    _refused(root, capsys)
    assert stamp.read_bytes() == bad


@pytest.mark.parametrize("contents", [_STAMP, b"private-stamp"])
def test_explicit_pin_and_gitlab_do_not_consult_the_bundled_commit(install, monkeypatch, capsys, contents):
    root, stamp = install
    stamp.write_bytes(contents)
    _forbid_pin_read(monkeypatch)
    assert ci_setup.main([str(root), "--action-sha", _EXPLICIT.upper()]) == 0
    scan = yaml.safe_load(capsys.readouterr().out)
    assert scan["jobs"]["scan"]["steps"][-1]["uses"] == _ACTION + _EXPLICIT
    image = "registry.example/org/depreach@sha256:" + "ab" * 32
    assert ci_setup.main([str(root), "--platform", "gitlab", "--image", image]) == 0
    gitlab = yaml.safe_load(capsys.readouterr().out)
    assert gitlab["depreach-review"]["image"]["name"] == image and _ACTION not in str(gitlab)
    assert not list(root.iterdir())


@pytest.mark.parametrize("value", ["", "main", "0" * 40, _EXPLICIT[:-1]])
def test_invalid_explicit_pin_never_falls_back_to_installed_value(install, monkeypatch, capsys, value):
    root, stamp = install
    stamp.write_bytes(_STAMP)
    _forbid_pin_read(monkeypatch)
    _refused(root, capsys, "--action-sha", value)
