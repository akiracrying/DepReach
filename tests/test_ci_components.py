"""Author independent temporary services without running their code or tools."""
import os
from pathlib import Path

import pytest

from scripts import ci_components, ci_profile
from scripts.ci_components import detect_components, valid_path
from scripts.discovery import EXCLUDED
from tests.test_ci_profile import _file, _npm, _python


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls, commands or imported project tests")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "runpy.run_path"):
        monkeypatch.setattr(operation, forbidden)


_LIMIT = "/".join(["a" * 50] * 3 + ["b" * 47])


@pytest.mark.parametrize("value", [
    "api", "a" * 63, "Z_9-0", "001", "null", "on", "OFF", "true", "one/two/three/four",
    "foo_bar-1/Api-v2", "com10", "NUL-service", _LIMIT,
])
def test_portable_paths_preserve_literal_names(value):
    assert valid_path(value) is True


@pytest.mark.parametrize("value", [
    None, [], {}, True, 1, b"api", Path("api"), "", ".", "..", ".env", ".github", "../app",
    "a/../b", "/api", "api/", "api//test", "api\\test", "C:/services", "//host/share", "host:42",
    "name.with.dot", "_hidden", "-flag", " nonliteral", "a/b ", "a\n", "a\0", "$" + "{{ secrets }}",
    "app;bad", "one/*", "ápi", "api/Ｗeb", "a" * 64, _LIMIT + "b", "a/b/c/d/e",
    "con", "Com0", "cOm9", "aux", "test/NuL", "a/lPt1/b", "LPT0", "prN/x", "reports",
    "foo/SECRETS", "Credentials/api", "foo/id_ed25519", "KUBECONFIG", "COVERAGE",
    *(name.upper() + "/app" for name in sorted(EXCLUDED)),
])
def test_unsafe_ambiguous_and_worker_excluded_names_are_never_paths(value):
    assert valid_path(value) is False


def test_single_nested_service_and_two_languages_have_stable_independent_profiles(tmp_path):
    _python(tmp_path / "services/server/v1/api")
    _file(tmp_path, "services/server/v1/api/requirements.in", "demo>=1")
    _file(tmp_path, "services/server/v1/api/pyproject.toml", "[tool.ruff]\nline-length=100\n")
    _file(tmp_path, "pyproject.toml", "[tool.black]\nline-length=99\n")
    assert ci_profile.detect_profile(tmp_path)[0] is None
    assert detect_components(tmp_path) == ({"services/server/v1/api": "unittest"}, "component_profiles")
    _npm(tmp_path / "services/web")
    _python(tmp_path / "billing", pins="demo==1.0\npytest==8.0.0\n", source="def test_charge(): pass\n")
    profiles, reason = detect_components(tmp_path)
    assert reason == "component_profiles"
    assert list(profiles.items()) == [
        ("billing", "pytest"), ("services/server/v1/api", "unittest"), ("services/web", "node:test")]


def test_distinct_prefixes_and_siblings_are_not_nested(tmp_path):
    for path in ("app", "app2", "apps/a", "apps/b", "apps-a"):
        _python(tmp_path / path)
    profiles, reason = detect_components(tmp_path)
    assert reason == "component_profiles" and list(profiles) == ["app", "app2", "apps-a", "apps/a", "apps/b"]


def test_limit_is_checked_before_profiling_and_never_partially_accepted(tmp_path, monkeypatch):
    for index in range(8):
        _python(tmp_path / f"worker-{index}")
    assert len(detect_components(tmp_path)[0]) == 8
    _npm(tmp_path / "web")
    monkeypatch.setattr(ci_profile, "detect_profile", lambda *_: pytest.fail("too many services"))
    assert detect_components(tmp_path) == ({}, "component_limit")


@pytest.mark.parametrize("service", ["", "apps/api", "apps/api/nested", "bad.service", "a/b/c/d/e"])
def test_root_mixed_nested_or_unsafe_services_are_not_suggested(tmp_path, service):
    _python(tmp_path / "apps/api")
    _npm(tmp_path / service)
    expected = ("unsupported_project" if not service else
                "overlapping_components" if service.startswith("apps/") else "unsafe_component_path")
    assert detect_components(tmp_path) == ({}, expected)


@pytest.mark.parametrize("first,second", [
    ("API", "api"), ("Services/api", "services/web"), ("web/Portal/one", "web/portal/two"),
    ("Apps/service", "apps/Service/worker"),
])
def test_collisions_of_roots_and_parent_segments_even_on_windows(tmp_path, monkeypatch, first, second):
    paths = [tmp_path / first / "requirements.txt", tmp_path / second / "package-lock.json"]
    monkeypatch.setattr(ci_components, "discover", lambda *args, **kwargs: (paths, []))
    monkeypatch.setattr(ci_profile, "detect_profile", lambda *_: pytest.fail("ambiguous component"))
    assert detect_components(tmp_path) == ({}, "ambiguous_component_path")


def test_one_failed_profile_suppresses_every_component_and_any_underlying_message(tmp_path, monkeypatch):
    _python(tmp_path / "app")
    _npm(tmp_path / "private-token")
    seen = []
    real = ci_profile.detect_profile

    def selected(path):
        seen.append(path.name)
        if path.name == "app":
            return real(path)
        return None, "private-token"

    monkeypatch.setattr(ci_profile, "detect_profile", selected)
    assert detect_components(tmp_path) == ({}, "unsupported_component")
    assert seen == ["app", "private-token"]


def test_profiles_must_agree_with_the_inventory_seen_by_global_discovery(tmp_path, monkeypatch):
    _python(tmp_path / "api")
    monkeypatch.setattr(ci_profile, "detect_profile", lambda *_: ("node:test", "npm_node_test_import"))
    assert detect_components(tmp_path) == ({}, "unsupported_component")


def test_workspace_appearing_after_discovery_cancels_the_selection(tmp_path, monkeypatch):
    _python(tmp_path / "api")
    discover = ci_components.discover

    def changed(*args, **kwargs):
        snapshot = discover(*args, **kwargs)
        _file(tmp_path, "pyproject.toml", "[tool.uv.workspace]\nmembers = ['api']\n")
        return snapshot

    monkeypatch.setattr(ci_components, "discover", changed)
    assert detect_components(tmp_path) == ({}, "unsupported_project")


@pytest.mark.parametrize("case", ["missing_tests", "unsafe_pin", "runner", "workspace", "registry", "roots"])
def test_one_incompatible_service_fails_the_whole_real_selection(tmp_path, case):
    _python(tmp_path / "a")
    root = tmp_path / "z"
    if case == "missing_tests":
        _file(root, "requirements.txt", "demo==1.0")
    elif case == "unsafe_pin":
        _python(root, pins="demo>=1")
    elif case == "roots":
        _python(root)
        _file(root, "requirements.in", "demo>=2")
    elif case == "workspace":
        _npm(root, manifest={"workspaces": ["apps/*"]})
    elif case == "registry":
        _npm(root, package={"resolved": "https://private.invalid/demo.tgz"})
    else:
        _npm(root, manifest={"scripts": {"test": "test-command"}})
    assert detect_components(tmp_path) == ({}, "unsupported_component")


@pytest.mark.parametrize("filename", [
    "package.json", "other/requirements.in", "nested/Cargo.toml", "apps/package.json",
    "pyproject.toml", "go.sum", "other/package.json", "backend/pyproject.toml",
])
def test_discovery_gaps_reject_even_a_supported_sibling(tmp_path, filename):
    _python(tmp_path / "backend")
    _file(tmp_path, filename, "[tool.uv.workspace]\nmembers = ['**']\n")
    assert detect_components(tmp_path) == ({}, "discovery_gaps")


@pytest.mark.parametrize("filename", [
    "pnpm-workspace.yaml", "apps/pnpm-workspace.yml", "lerna.json", "go.work", "apps/uv.toml",
    "apps/.npmrc", "pip.ini", "apps/web/.yarnrc.yml", "apps/web/private.lock",
    "apps/web/requirements-dev.in", "apps/web/setup.py", "other/constraints.txt",
    "apps/web/pyproject.TOML", "other/REQUiREMENTS.TXT", "other/Package.JSON", "other/env/poetry.lock",
    "turbo.json", "other/pylock.toml", "apps/.pnpmfile.cjs", "apps/pylock.test.toml",
    "other/requirements-dev.txt", "go.mod", "package-lock.json", "deps/other.cdx.json", "Cargo.lock",
])
def test_unknown_workspace_or_non_independent_inputs_are_not_ignored(tmp_path, filename):
    _npm(tmp_path / "apps/web")
    _file(tmp_path, filename, "private-input")
    profiles, reason = detect_components(tmp_path)
    assert profiles == {} and reason in {"discovery_gaps", "unsupported_project"}


def test_root_profile_is_never_reclassified_as_nested(tmp_path):
    assert detect_components(tmp_path) == ({}, "unsupported_project")
    _python(tmp_path)
    assert ci_profile.detect_profile(tmp_path) == ("unittest", "python_unittest_import")
    assert detect_components(tmp_path) == ({}, "unsupported_project")


def test_workflow_creation_does_not_change_detection_or_consume_the_budget(tmp_path, monkeypatch):
    _python(tmp_path / "api")
    monkeypatch.setattr(ci_components, "_MAX_ENTRIES", 4)
    expected = {"api": "unittest"}, "component_profiles"
    assert detect_components(tmp_path) == expected
    directory = tmp_path / ".github/workflows"
    for name in ("depreach.yml", "depreach-updates.yml", "pyproject.toml", "app/package.json"):
        _file(directory, name, "private-workflow")
    original = os.scandir

    def protected(path):
        assert not Path(path).is_relative_to(directory)
        return original(path)

    with monkeypatch.context() as scan:
        scan.setattr(os, "scandir", protected)
        assert detect_components(tmp_path) == expected
    _file(tmp_path, "extra.txt", "plain data")
    with monkeypatch.context() as scan:
        scan.setattr(os, "scandir", protected)
        assert detect_components(tmp_path) == ({}, "component_limit")


def test_excluded_checkouts_do_not_become_nested_projects(tmp_path):
    _python(tmp_path / "api")
    for path in ("vendor/lib", "api/.venv", "api/node_modules/pkg", ".git", "build/lib"):
        _file(tmp_path / path, "package.json", "not read")
    assert detect_components(tmp_path) == ({"api": "unittest"}, "component_profiles")


@pytest.mark.parametrize("error", [OSError, ValueError, RecursionError, OverflowError])
def test_errors_have_fixed_diagnostics_and_never_reveal_paths(tmp_path, monkeypatch, error):
    def failed(*args, **kwargs):
        raise error("private path " + str(tmp_path))

    monkeypatch.setattr(ci_components, "discover", failed)
    assert detect_components(tmp_path) == ({}, "unsafe_project")
