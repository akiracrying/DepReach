"""Verify migration check transport, evidence and refusal paths without running project code."""
import hashlib
import json
import os
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from scripts import check_python as checker, isolated_tests as checks
from scripts.ci_data import Releases
from tests.test_python_checker_smoke import AFTER, BEFORE, _fixture


_APP = b"import demo\n\ndef convert(value):\n    return demo.old(value)\n"
_NEW = _APP.replace(b"demo.old", b"demo.new")
_CASE = b"""import unittest
import app


class Migration(unittest.TestCase):
    def test_contract(self):
        actual = app.convert('private-example')
        self.assertIs(type(actual), type('PRIVATE-EXAMPLE'))
        self.assertEqual(actual, 'PRIVATE-EXAMPLE')
"""
_DIGEST = hashlib.sha256(_CASE).hexdigest()
_SUITE = {"tests": 2, "suite_sha256": "a" * 64}


@pytest.fixture(autouse=True)
def forbid_execution(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager, Docker, project or generated test execution")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr(checks, "_docker", lambda _: "fake-docker")
    monkeypatch.setattr(checks, "_invoke", forbidden)
    monkeypatch.setitem(sys.modules, "app", None)
    monkeypatch.setitem(sys.modules, "demo", None)
    monkeypatch.setitem(sys.modules, "_depreach_regression", None)


@pytest.fixture
def migration(tmp_path):
    root, wheels, _ = _fixture(tmp_path, "passing")
    (root / "app.py").write_bytes(_APP)
    updates = [(root / "requirements.txt", BEFORE, AFTER), (root / "app.py", _APP, _NEW)]
    options = dict(image=checks.PYTHON_IMAGE, python_profile="unittest", regression=_CASE,
                   timeout=45, exclude=(), wheelhouse=wheels,
                   lookup_release=Releases(snapshot=tmp_path / "releases.json").lookup)
    return root, updates, options


def _transport(monkeypatch, options, *, failure=None, fail_at=1):
    calls = []

    def invoke(args, cwd, timeout, *, stdout):
        index = len(calls)
        assert args[:2] == ["fake-docker", "run"] and timeout == 45
        assert args[args.index("--network") + 1] == "none"
        assert {"--pull=never", "--read-only", "--cap-drop=ALL", "--user=65534:65534"} <= set(args)
        mounts = [args[i + 1] for i, arg in enumerate(args) if arg == "--mount"]
        assert len(mounts) == 3 and all(arg.endswith(",readonly") for arg in mounts)
        paths = {m.split("target=")[1].split(",")[0]: Path(m.split("source=")[1].split(",target=")[0])
                 for m in mounts}
        assert set(paths) == {"/checker", "/input", "/wheels"}
        calls.append(paths)
        assert (paths["/checker"] / "run.py").read_bytes() == checks._CHECKER.read_bytes()
        assert (paths["/input"] / "requirements.txt").read_bytes() == (BEFORE, AFTER)[index]
        assert not (paths["/input"] / "regression.py").exists()
        assert not (paths["/wheels"] / "regression.py").exists()
        assert "private-example" not in repr(args)
        result = dict(_SUITE)
        if options.get("regression") is not None:
            assert args[-3:] == ["depreach", options["python_profile"], "app"]
            assert '/checker/run.py "$1" "$2"' in args[-4] and "app" not in args[-4]
            assert (paths["/checker"] / "regression.py").read_bytes() == _CASE
            assert (paths["/input"] / "app.py").read_bytes() == (_APP, _NEW)[index]
            result["regression_sha256"] = _DIGEST
        else:
            assert args[-2:] == ["depreach", options["python_profile"]]
            assert not (paths["/checker"] / "regression.py").exists()
            assert (paths["/input"] / "app.py").read_bytes() == _APP
        if failure and index == fail_at:
            if failure == "failed":
                return 1
            if failure == "omitted":
                result.pop("regression_sha256")
            elif failure == "suite":
                result["suite_sha256"] = "f" * 64
            else:
                result["regression_sha256"] = failure
        stdout.write(json.dumps(result).encode("ascii"))
        return 0

    monkeypatch.setattr(checks, "_invoke", invoke)
    return calls


@pytest.mark.parametrize("profile", ["unittest", "pytest"])
def test_read_only_case_has_separate_digest_on_both_sides(migration, monkeypatch, profile):
    root, updates, options = migration
    options["python_profile"] = profile
    calls = _transport(monkeypatch, options)
    report = checks.run_checks(root, updates, **options)
    assert report["status"] == "passed" and not report["reasons"]
    assert len(calls) == 2 and calls[0]["/checker"] == calls[1]["/checker"]
    assert all(not path.exists() for call in calls for path in call.values())
    assert all(row["regression_sha256"] == _DIGEST for row in (report, report["before"], report["after"]))
    assert all(report[side][k] == v for side in ("before", "after") for k, v in _SUITE.items())
    assert checks.confirm(root, updates, report, **options) == report["verified_inputs"]
    assert "private-example" not in json.dumps(report) and "demo.old" not in json.dumps(report)
    assert not (root / "regression.py").exists()
    assert all(path.read_bytes() == before for path, before, _ in updates)
    assert not checks.confirm(root, updates, report, **dict(options, regression=None))
    assert not checks.confirm(root, updates, report, **dict(options, regression=_CASE + b"\n"))
    assert not checks.confirm(root, updates[::-1], report, **options)
    for location in ("before", "after", None):
        for value in (None, "0" * 64):
            edited = deepcopy(report)
            row = edited[location] if location else edited
            if value is None:
                del row["regression_sha256"]
            else:
                row["regression_sha256"] = value
            assert not checks.confirm(root, updates, edited, **options)
    (root / "app.py").write_bytes(_APP + b"\n")
    assert not checks.confirm(root, updates, report, **options)


def test_src_approval_is_rechecked_before_use_even_for_hidden_configuration(migration, monkeypatch):
    root, updates, options = migration
    updates = updates[:1]
    options.update(python_profile="pytest", regression=None)
    (root / "pyproject.toml").write_text('[tool.pytest.ini_options]\npythonpath=["src"]\n')
    (root / "src").mkdir()
    (root / "src" / "store.py").write_text("raise AssertionError('no imports')")
    _transport(monkeypatch, options)
    report = checks.run_checks(root, updates, **options)
    assert report["status"] == "passed" and report["python_source_root"] == "src"
    assert checks.confirm(root, updates, report, **options) == report["verified_inputs"]
    assert not checks.confirm(root, updates, dict(report, python_source_root="lib"), **options)
    (root / ".pytest.ini").write_text("[pytest]\n")
    assert not checks.confirm(root, updates, report, **options)


@pytest.mark.parametrize("fail_at", [0, 1])
@pytest.mark.parametrize("failure", ["failed", "omitted", "0" * 64, "invalid", "suite"])
def test_missing_or_different_evidence_is_never_success(migration, monkeypatch, fail_at, failure):
    root, updates, options = migration
    calls = _transport(monkeypatch, options, failure=failure, fail_at=fail_at)
    report = checks.run_checks(root, updates, **options)
    expected = "failed" if failure == "failed" and fail_at == 1 else "blocked"
    assert report["status"] == expected
    if failure == "suite":
        assert len(calls) == 2 and report["reasons"] == ["test_suite_changed"]
    else:
        assert len(calls) == fail_at + 1
        if failure != "failed":
            assert report["reasons"] == ["invalid_test_evidence"]
    assert not checks.confirm(root, updates, report, **options)


def test_standard_verification_and_migration_proof_cannot_be_substituted(migration, monkeypatch):
    root, updates, settings = migration
    ordinary = dict(settings, regression=None)
    _transport(monkeypatch, ordinary)
    report = checks.run_checks(root, updates[:1], **ordinary)
    assert report["status"] == "passed" and "regression_sha256" not in report
    assert checks.confirm(root, updates[:1], report, **ordinary) == report["verified_inputs"]
    assert not checks.confirm(root, updates, report, **settings)
    assert not checks.confirm(root, updates[:1], report, **settings)
    assert checks.run_checks(root, updates, **ordinary)["reasons"] == ["requires_single_root_requirements"]
    _transport(monkeypatch, ordinary, failure=_DIGEST)
    assert checks.run_checks(root, updates[:1], **ordinary)["reasons"] == ["invalid_test_evidence"]


@pytest.mark.parametrize("name", [
    "test_app.py", "test.py", "TestApp.py", "App_test.py", "setup.py", "conftest.py", "__init__.py",
    "__main__.py", "sitecustomize.py", "usercustomize.py", "unittest.py", "os.py", "COM1.py", "class.py",
    "1app.py", ".app.py", "ä.py", "app.pyc", "app.PY", "app;id.py", "app.tmp.py", "../../app.py",
    "other/app.py", "a" * 129 + ".py",
])
def test_only_simple_root_application_modules_can_be_edited(migration, name):
    root, updates, options = migration
    updates[1] = (root / name, _APP, _NEW)
    assert checks.run_checks(root, updates, **options)["reasons"] == ["invalid_migration_updates"]


def test_migration_pair_order_path_count_and_profile(migration):
    root, updates, options = migration
    extra = (root / "extra.py", _APP, _NEW)
    for invalid in ([], updates[:1], updates[::-1], updates + [extra], [extra, updates[1]],
                    [(root / "other" / "requirements.txt", BEFORE, AFTER), updates[1]]):
        assert checks.run_checks(root, invalid, **options)["reasons"] == ["invalid_migration_updates"]
    for other in ({"python_profile": None}, {"python_profile": None, "node_profile": True},
                  {"python_profile": "custom"}, {"node_profile": True}):
        assert checks.run_checks(root, updates, **{**options, **other})["status"] == "blocked"


@pytest.mark.parametrize("case", [b"", b"\r\n ", b"\x00", b"\xff", b"x" * 16385, "test", bytearray(_CASE)])
def test_invalid_case_never_staged(migration, case):
    root, updates, options = migration
    options["regression"] = case
    assert checks.run_checks(root, updates, **options)["reasons"] == ["invalid_regression"]


@pytest.mark.parametrize("scenario", ["success", "wrong", "empty", "overflow", "timeout", "failed"])
def test_child_runs_in_isolated_interpreter_with_timeout_and_bounded_proof(tmp_path, monkeypatch, scenario):
    path = tmp_path / "regression.py"
    path.write_bytes(_CASE)
    target = tmp_path / "packages"
    monkeypatch.setattr(checker, "_REGRESSION", path)
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        assert command == ["/usr/local/bin/python", "-I", "-B", "-S", "/checker/run.py",
                           "--regression", "app", str(target)]
        assert not kwargs["shell"] and kwargs["check"] and kwargs["close_fds"] and kwargs["start_new_session"]
        assert kwargs["timeout"] == 30 and kwargs["stdin"] == kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["cwd"] == checker._WORK
        assert kwargs["env"] == {"HOME": str(tmp_path), "TMPDIR": str(tmp_path), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
        if scenario == "timeout":
            raise subprocess.TimeoutExpired(command, 30)
        if scenario == "failed":
            raise subprocess.CalledProcessError(1, command)
        proof = {"empty": "", "wrong": "a" * 64, "overflow": _DIGEST + "x"}.get(scenario, _DIGEST)
        kwargs["stdout"].write(proof.encode("ascii"))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", run)
    if scenario == "success":
        assert checker._regression(target, "app") == _DIGEST
    else:
        with pytest.raises((ValueError, subprocess.SubprocessError)):
            checker._regression(target, "app")
    assert len(calls) == 1


def test_regression_worker_refuses_to_load_project_on_host(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The checker cannot load a generated test on the host")

    monkeypatch.setattr(checker.importlib.util, "spec_from_file_location", forbidden)
    monkeypatch.setattr(sys, "argv", ["/checker/run.py", "--regression", "app", str(tmp_path / "packages")])
    assert checker.main() == 1
    with pytest.raises(ValueError):
        checker._regression_worker("app", tmp_path / "packages")


@pytest.mark.parametrize("profile", ["unittest", "pytest"])
@pytest.mark.parametrize("failure", [False, True])
def test_worker_precedes_project_discovery_without_changing_test_identity(tmp_path, monkeypatch, profile, failure):
    calls = []

    def install(private, pins):
        calls.append("install")
        return private / "packages"

    def check(target, module):
        calls.append("example")
        assert module == "app" and target.name == "packages"
        assert str(target) not in sys.path
        if failure:
            raise ValueError("example failed")
        return _DIGEST

    def suite(*args):
        calls.append(profile)
        return ["project.test_only"]

    monkeypatch.setattr(checker, "_TMP", tmp_path)
    monkeypatch.setattr(checker, "_WORK", tmp_path)
    monkeypatch.setattr(checker, "_verified_pins", lambda: {"pytest": "8.0.0"})
    monkeypatch.setattr(checker, "_install", install)
    monkeypatch.setattr(checker, "_regression", check)
    monkeypatch.setattr(checker, "_" + profile, suite)
    monkeypatch.setattr(os, "environ", {})
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.setattr(sys, "argv", list(sys.argv))
    if failure:
        with pytest.raises(ValueError, match="example failed"):
            checker._check(profile, "app")
        assert calls == ["install", "example"]
    else:
        report = checker._check(profile, "app")
        assert calls == ["install", "example", profile]
        assert report == {"tests": 1, "suite_sha256": hashlib.sha256(b'["project.test_only"]').hexdigest(),
                          "regression_sha256": _DIGEST}
