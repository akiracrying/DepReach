"""Root and service discovery must agree without running any project code."""
import os
from pathlib import Path

import pytest
import yaml

from scripts import ci_profile, ci_setup
from scripts.ci_components import detect_components
from scripts.ci_profile import detect_profile
from tests.test_ci_profile import _file, _npm, _python
from tests.test_doctor import _check, repo
from tests.test_pnpm_profile import _project as _pnpm


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    # On Windows querying platform details for the first time may use a helper.
    from packaging.markers import default_environment
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network calls, commands or imported project tests")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "runpy.run_path"):
        monkeypatch.setattr(operation, forbidden)


@pytest.mark.parametrize("filename", [
    "go.work", "go.work.sum", "pnpm-workspace.yaml", "pnpm-workspace.yml", "pnpm-lock.other.yaml",
    ".pnpmrc", ".pnpmfile.cjs", ".yarnrc.yml", "lerna.json", "nx.json", "rush.json", "turbo.json",
    "workspace.json", "uv.toml", "nested/setup.py", "setup.cfg", "tox.ini", "pixi.toml", "environment.yml",
    "constraints.txt", "requirements_dev.in", "pylock.custom.toml", "nested/project.lock",
    "tools/app/SETUP.PY", "tools/svc/.PNPMFILE.mjs", "other/Package.JSON", "other/REQUIREMENTS.TXT",
    "tools/settings.gradle.kts", ".config/Go.Work", ".github/actions/release/pnpm-workspace.yml",
    "app/.mvn/maven.config", "app/private.CDX.JSON", "other/PACKAGE.RESOLVED",
])
def test_unmodeled_markers_stop_root_and_service_selection_without_loading_config(tmp_path, monkeypatch, filename):
    root = tmp_path / "private-service"
    _python(root)
    marker = _file(root, filename, "private-secret")

    def guard(original):
        def guarded(path, *args, **kwargs):
            assert Path(path) != marker
            return original(path, *args, **kwargs)
        return guarded

    monkeypatch.setattr(Path, "open", guard(Path.open))
    monkeypatch.setattr(os, "open", guard(os.open))
    assert detect_profile(root) == (None, "unsupported_workspace")
    assert detect_components(tmp_path) == ({}, "unsupported_project")


@pytest.mark.parametrize("project", [_python, _npm, _pnpm])
def test_supported_root_keeps_its_checker_but_not_with_an_independent_workspace(tmp_path, project):
    project(tmp_path)
    _file(tmp_path, "pyproject.toml", "[tool.ruff]\nline-length=100\n")
    if project is _python:
        _file(tmp_path, "requirements.in", "demo>=1\n")
    for directory in ("vendor", "node_modules", ".venv", "build", ".github/workflows"):
        _file(tmp_path, directory + "/app/go.work", "not read")
        _file(tmp_path, directory + "/app/package.json", "not read")
    assert detect_profile(tmp_path)[0] == ("unittest" if project is _python else "node:test")
    _file(tmp_path, "other/GO.WORK", "private-secret")
    assert detect_profile(tmp_path) == (None, "unsupported_workspace")


@pytest.mark.parametrize("filename,reason", [
    ("nested/package.json", "discovery_gaps"), ("nested/requirements.in", "discovery_gaps"),
    ("nested/go.mod", "multiple_projects"), ("nested/requirements.txt", "multiple_projects"),
    ("nested/.npmrc", "unsafe_project"), ("nested/pyproject.toml", "unsupported_workspace"),
])
def test_old_discovery_and_configuration_rejections_take_precedence(tmp_path, filename, reason):
    _python(tmp_path)
    _file(tmp_path, filename, "[tool.black]\nline-length=95\n")
    assert detect_profile(tmp_path) == (None, reason)


def test_setup_py_is_opaque_only_at_the_root_of_a_standalone_python_project(tmp_path, monkeypatch):
    root = tmp_path / "api"
    _python(root)
    _file(root, "setup.py", "raise AssertionError('untrusted-private-source')")
    original = ci_profile._read

    def guarded(path, limit):
        assert path.name != "setup.py"
        return original(path, limit)

    monkeypatch.setattr(ci_profile, "_read", guarded)
    assert detect_profile(root) == ("unittest", "python_unittest_import")
    assert detect_components(tmp_path) == ({}, "unsupported_project")
    _npm(tmp_path / "web")
    _file(tmp_path, "web/setup.py", "private-secret")
    assert detect_profile(tmp_path / "web") == (None, "unsupported_workspace")


def test_audit_catches_tool_configuration_replaced_after_discovery(tmp_path, monkeypatch):
    _npm(tmp_path)
    config = _file(tmp_path, "pyproject.toml", "[tool.ruff]\nline-length=90\n")
    discover = ci_profile.discover

    def changed(*args, **kwargs):
        result = discover(*args, **kwargs)
        config.write_text("[tool.uv.workspace]\nmembers=['*']\n", encoding="utf-8")
        return result

    monkeypatch.setattr(ci_profile, "discover", changed)
    assert detect_profile(tmp_path) == (None, "unsupported_workspace")


@pytest.mark.parametrize("filename", ["package.json", "package-lock.json"])
def test_root_input_must_still_exist_when_the_suite_is_selected(tmp_path, monkeypatch, filename):
    _npm(tmp_path)
    original = ci_profile._node

    def remove_input(*args):
        result = original(*args)
        (tmp_path / filename).rename(tmp_path / "old-input")
        return result

    monkeypatch.setattr(ci_profile, "_node", remove_input)
    assert detect_profile(tmp_path) == (None, "unsupported_workspace")


def test_audit_shares_the_test_walk_and_applies_its_budget_before_reading_sources(tmp_path, monkeypatch):
    _python(tmp_path)
    _file(tmp_path, ".github/workflows/config/test.py", "private-secret")
    monkeypatch.setattr(ci_profile, "_MAX_ENTRIES", 3)
    original = os.scandir
    visited = []

    def counted(path):
        assert not Path(path).is_relative_to(tmp_path / ".github/workflows")
        visited.append(Path(path))
        return original(path)

    with monkeypatch.context() as scan:
        scan.setattr(os, "scandir", counted)
        assert detect_profile(tmp_path) == ("unittest", "python_unittest_import")
    assert visited.count(tmp_path) == visited.count(tmp_path / "tests") == 2
    _file(tmp_path, "extra.txt", "extra")
    with monkeypatch.context() as scan:
        scan.setattr(os, "scandir", counted)
        scan.setattr(ci_profile, "_signals", lambda *_: pytest.fail("over budget"))
        assert detect_profile(tmp_path) == (None, "unsafe_project")


@pytest.mark.parametrize("marker", ["go.work", "pnpm-workspace.yaml", ".npmrc", "nested/setup.py"])
def test_doctor_and_init_only_offer_a_read_only_scan(repo, capsys, marker):
    _file(repo, marker, "private-secret")
    report = _check(repo, capsys, "--require-autofix", status=3)
    assert report["offline_scan_ready"] and report["autofix"]["profile"] is None
    reason = "unsafe_project" if marker == ".npmrc" else "unsupported_workspace"
    assert report["autofix"]["reason"] == reason
    assert ci_setup.main([str(repo), "--action-sha", "a" * 40, "--autofix"]) == 0
    preview = capsys.readouterr()
    workflow, = yaml.safe_load_all(preview.out)
    assert workflow["permissions"] == {"contents": "read"} and set(workflow["jobs"]) == {"scan"}
    assert reason in preview.err and "github-draft" not in preview.out and "github-token" not in preview.out
    assert all(value not in preview.err + preview.out for value in ("private-secret", "private-name", marker))
