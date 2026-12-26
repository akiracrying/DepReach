"""Profile only literal, independent pnpm inputs. No JS, Docker or registry access."""
import base64
import json
import os
import stat
from pathlib import Path

import pytest

from scripts import ci_profile
from scripts.ci_components import detect_components
from scripts.ci_profile import detect_profile
from tests.test_ci_profile import _file, _npm, _python


_PROFILE = "node:test", "pnpm_node_test_import"
_NATIVE = "const test = require('node:test'); test('contract', () => { throw Error('private-source') });"
_ROOT = {"private": True, "dependencies": {"@org/bridge": "^1"}, "devDependencies": {"helper": "2.0.0"}}
_SRI = ["sha512-" + base64.b64encode(bytes([n]) * 64).decode() for n in range(3)]
_LOCK = f"""lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false
importers:
  .:
    dependencies:
      '@org/bridge': {{specifier: ^1, version: 1.0.0}}
    devDependencies:
      helper: {{specifier: 2.0.0, version: 2.0.0}}
packages:
  '@org/bridge@1.0.0':
    resolution: {{integrity: {_SRI[0]}}}
  helper@2.0.0:
    resolution: {{integrity: {_SRI[1]}}}
  demo@1.0.0:
    resolution: {{integrity: {_SRI[2]}}}
snapshots:
  '@org/bridge@1.0.0':
    dependencies:
      demo: 1.0.0
  helper@2.0.0: {{}}
  demo@1.0.0: {{}}
"""


@pytest.fixture(autouse=True)
def forbid_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Profile selection cannot evaluate code, read tarballs or contact providers")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "runpy.run_path", "scripts.checked_pnpm.prepare_modules",
                      "scripts.pnpm_fix._release", "scripts.ci_data.NpmReleases.lookup"):
        monkeypatch.setattr(operation, forbidden)


def _project(root, *, lock=_LOCK, manifest=None, source=_NATIVE, filename="test/basic.test.cjs"):
    _file(root, "package.json", json.dumps({**_ROOT, **(manifest or {})}))
    _file(root, "pnpm-lock.yaml", lock)
    if source is not None:
        _file(root, filename, source)


@pytest.mark.parametrize("filename,source", [
    ("test/basic.cjs", _NATIVE),
    ("test/nested/test.js", "const {test} = require('node:test'); test('ok', () => {});"),
    ("src/a.test.mjs", "import test from 'node:test'; test('ok', () => {});"),
    ("src/test-example.mts", "import {it, describe} from 'node:test'; describe('x', () => it('y', () => {}));"),
    ("src/a_test.cts", "require('node:test').test('ok', () => {});"),
])
def test_pnpm_only_needs_literal_node_test_evidence(tmp_path, filename, source):
    _project(tmp_path, filename=filename, source=source)
    original = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert detect_profile(tmp_path) == _PROFILE
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == original


def test_supported_manager_node_version_and_ordinary_test_commands(tmp_path):
    _project(tmp_path, manifest={"name": "private-app", "version": "0.0.0", "type": "module",
                                 "engines": {"node": "24.22.3"}, "packageManager": "pnpm@11.25.0",
                                 "scripts": {"test": "node --test", "test:unit": "node --test"}})
    _file(tmp_path, ".github/workflows/package.json", "private-workflow")
    _file(tmp_path, ".github/workflows/pnpm-workspace.yaml", "private-workflow")
    assert detect_profile(tmp_path) == _PROFILE


@pytest.mark.parametrize("fields", [
    {"packageManager": "pnpm@11.25.1"}, {"packageManager": "pnpm@10.0.0"}, {"packageManager": "npm@11.25.0"},
    {"packageManager": "pnpm@11.25.0+sha512." + "a" * 128}, {"packageManager": None},
    {"engines": {"node": ">=25"}}, {"engines": {"pnpm": "11.25.0"}}, {"type": "private-format"},
    {"pnpm": {"overrides": {"demo": "2"}}}, {"workspaces": ["private-path"]},
    {"dependencies": {"@org/bridge": "file:private-archive"}}, {"dependencies": {"@org/bridge": "1"}},
    {"dependencies": {}}, {"devDependencies": {"@org/bridge": "^1"}},
    {"optionalDependencies": {"demo": "^1"}}, {"peerDependencies": {"demo": "*"}},
    {"scripts": {"preinstall": "private-command"}}, {"scripts": {"build": "private-command"}},
    {"scripts": {"test": "node --test && private-command"}}, {"scripts": {"test": "vitest"}},
    {"scripts": {"test:unit": "node --test --import ./private-file"}},
])
def test_unsupported_root_values_abstain_without_revealing_data(tmp_path, fields):
    _project(tmp_path, manifest=fields)
    result, reason = detect_profile(tmp_path)
    assert result is None and reason in {"unsupported_pnpm_lock", "unsupported_test_runner"}


@pytest.mark.parametrize("old,new", [
    ("lockfileVersion: '9.0'", "lockfileVersion: '6.0'"),
    ("settings:", "settings: &a"),
    ("settings:", "settings: !!map"),
    ("settings:", "settings: {}\nsettings:"),
    ("settings:", "patchedDependencies: {}\nsettings:"),
    ("  .:\n", "  services/api: {}\n  .:\n"),
    ("specifier: ^1", "specifier: ^2"),
    ("version: 1.0.0", "version: 'link:private-other'"),
    ("version: 1.0.0", "version: 'alias@1.0.0'"),
    ("version: 1.0.0", "version: '1.0.0(peer@2.0.0)'"),
    ("  demo@1.0.0: {}", "  demo@1.0.0: {optional: true}"),
    ("  demo@1.0.0: {}", "  demo@1.0.0: {dependencies: {demo: 1.0.0}}"),
    ("  demo@1.0.0: {}", ""),
    ("      demo: 1.0.0", "      demo: 1.0.1"),
    ("    dependencies:\n      demo: 1.0.0", "    dependencies: {}"),
    ("resolution: {integrity:", "engines: {node: '>=20'}\n    resolution: {integrity:"),
    ("resolution: {integrity:", "resolution: {tarball: 'https://private-url', integrity:"),
    ("resolution: {integrity:", "peerDependencies: {}\n    resolution: {integrity:"),
    (_SRI[0], _SRI[2]), (_SRI[0], "sha512-private"),
])
def test_ambiguous_or_incomplete_locks_abstain_before_reading_any_test(tmp_path, monkeypatch, old, new):
    assert old in _LOCK
    _project(tmp_path, lock=_LOCK.replace(old, new, 1))
    monkeypatch.setattr(ci_profile, "_test_files", lambda *_a, **_kw: pytest.fail("No project test reads"))
    assert detect_profile(tmp_path) == (None, "unsupported_pnpm_lock")


@pytest.mark.parametrize("source", [
    "", "const test = require('node:test');", "// " + _NATIVE, "/*\n" + _NATIVE + "\n*/",
    "const example = \x60\n" + _NATIVE + "\n\x60;",
    "import {describe} from 'node:test'; it('unrelated', () => {});",
    "import {it as execute} from 'node:test'; it('unrelated', () => {});",
    "require('node:test'); test('x', () => {});", "import {test} from 'vitest'; test('x', () => {});",
    "const test = require('node:test'); // ; test('x', () => {});",
    _NATIVE + "test.todo('later');", _NATIVE + "test.skip('later');",
    _NATIVE + "test('later', {skip:true}, () => {});",
])
def test_comments_examples_and_other_runners_do_not_count_as_native_execution(tmp_path, source):
    _project(tmp_path)
    _file(tmp_path, "test/other.js", source)
    assert detect_profile(tmp_path) == (None, "unsupported_test_runner")


@pytest.mark.parametrize("runner", ["jest", "vitest", "mocha", "cypress"])
def test_competing_runner_in_dev_dependencies_abstains(tmp_path, runner):
    _project(tmp_path, lock=_LOCK.replace("helper", runner), manifest={"devDependencies": {runner: "2.0.0"}})
    assert detect_profile(tmp_path) == (None, "unsupported_test_runner")


@pytest.mark.parametrize("name", [
    ".npmrc", ".pnpmrc", ".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.js", "pnpm-workspace.yaml",
    "pnpm-workspace.yml", "pnpm-lock.dev.yaml", "pnpm-lock.yml", "shrinkwrap.yaml", ".yarnrc.yml",
    "nested/.PNPMRC", "nested/.pnpmfile.js", "vitest.config.ts", ".mocharc.js", "nested/jest.config.cjs",
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "other/requirements.txt",
])
def test_other_managers_workspaces_or_pipeline_configuration_are_never_loaded(tmp_path, name, monkeypatch):
    _project(tmp_path)
    marker = _file(tmp_path, name, "private-config")
    original = os.open

    def guarded(path, *args, **kwargs):
        assert Path(path) != marker
        return original(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", guarded)
    profile, reason = detect_profile(tmp_path)
    assert profile is None and reason in {"unsupported_pnpm_lock", "unsafe_project", "multiple_projects"}


@pytest.mark.parametrize("filename", ["pnpm-lock.yaml", "package.json", "test/basic.test.cjs"])
@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_linked_inputs_are_not_read(tmp_path, filename, link, monkeypatch):
    _project(tmp_path)
    original = Path.lstat

    def linked(path):
        info = original(path)
        if path != tmp_path / filename:
            return info
        fields = list(info)
        if link == "symlink":
            fields[stat.ST_MODE] = stat.S_IFLNK
        else:
            fields[stat.ST_NLINK] = 2
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", linked)
    assert detect_profile(tmp_path)[0] is None


def test_oversized_missing_or_non_regular_inputs_abstain(tmp_path):
    _project(tmp_path, source=None)
    assert detect_profile(tmp_path) == (None, "no_supported_tests")
    _file(tmp_path, "test/basic.test.cjs", _NATIVE)
    _file(tmp_path, "pnpm-lock.yaml", _LOCK + "#" * (2 * 1024 * 1024))
    assert detect_profile(tmp_path) == (None, "unsupported_pnpm_lock")
    _file(tmp_path, "pnpm-lock.yaml", _LOCK)
    (tmp_path / "package.json").unlink()
    assert detect_profile(tmp_path) == (None, "unsupported_pnpm_lock")
    (tmp_path / "package.json").mkdir()
    assert detect_profile(tmp_path) == (None, "unsupported_pnpm_lock")


def test_pnpm_npm_and_python_component_set_is_atomic(tmp_path):
    _project(tmp_path / "services/web")
    _npm(tmp_path / "apps/dashboard")
    _python(tmp_path / "services/api")
    expected = {"apps/dashboard": "node:test", "services/api": "unittest", "services/web": "node:test"}
    assert detect_components(tmp_path) == (expected, "component_profiles")
    _file(tmp_path, ".github/workflows/pnpm-lock.yaml", "ignored")
    assert detect_components(tmp_path) == (expected, "component_profiles")
    _file(tmp_path, "services/web/package.json", json.dumps({**_ROOT, "packageManager": "pnpm@9.0.0"}))
    assert detect_components(tmp_path) == ({}, "unsupported_component")


@pytest.mark.parametrize("name", [".pnpmrc", "pnpmfile.js", "apps/.pnpmfile.mjs", "pnpm-lock.branch.yaml",
                                  "apps/pnpm-workspace.yaml", "apps/.npmrc", "shrinkwrap.yaml"])
def test_manager_settings_above_a_component_block_every_profile(tmp_path, name):
    _python(tmp_path / "apps/api")
    _project(tmp_path / "apps/web")
    _file(tmp_path, name, "private-configuration")
    assert detect_components(tmp_path) == ({}, "unsupported_project")


def test_manager_switch_cannot_reuse_a_matching_runner(tmp_path, monkeypatch):
    _project(tmp_path / "app")
    monkeypatch.setattr(ci_profile, "detect_profile", lambda _: ("node:test", "npm_node_test_import"))
    assert detect_components(tmp_path) == ({}, "unsupported_component")
