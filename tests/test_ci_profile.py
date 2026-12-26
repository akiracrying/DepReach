"""Profile detection is data-only. Fixtures never run as projects."""
import base64
import json
import os
import stat
from pathlib import Path

import pytest

from scripts import ci_profile
from scripts.ci_profile import detect_profile


_UNIT = """import unittest
class Checks(unittest.TestCase):
    def test_contract(self):
        raise AssertionError("this fixture must not run")
"""
_PYTEST = "def test_contract():\n    assert False\n"
_NATIVE = "const test = require('node:test'); test('contract', () => {});"
_INTEGRITY = "sha512-" + base64.b64encode(b"a" * 64).decode()


@pytest.fixture(autouse=True)
def forbid_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("profile selection must not run commands, import a test, or use the network")

    for target in ("subprocess.Popen", "os.system", "socket.socket.connect", "requests.Session.request",
                   "runpy.run_path"):
        monkeypatch.setattr(target, forbidden)


def _file(root, path, text):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def _python(root, pins="demo==1.0\n", filename="tests/test_contract.py", source=_UNIT):
    _file(root, "requirements.txt", pins)
    _file(root, filename, source)


def _npm(root, *, filename="test/basic.test.cjs", source=_NATIVE, manifest=None, package=None, name="demo",
         extra=None, version=3):
    data = {"name": "app", "private": True, "dependencies": {name: "^1.0.0"}, **(manifest or {})}
    row = {"version": "1.0.1", "resolved": f"https://registry.npmjs.org/{name}/-/{name}-1.0.1.tgz",
           "integrity": _INTEGRITY, **(package or {})}
    lock = {"lockfileVersion": version, "packages": {"": data, f"node_modules/{name}": row, **(extra or {})}}
    _file(root, "package.json", json.dumps(data))
    _file(root, "package-lock.json", json.dumps(lock))
    _file(root, filename, source)


@pytest.mark.parametrize(("filename", "source"), [
    ("test.py", _UNIT),
    ("tests/test_sample.py", _UNIT.replace("import unittest", "from unittest import TestCase")
     .replace("unittest.TestCase", "TestCase")),
    ("tests/test_a.py", _UNIT.replace("unittest.TestCase", "unittest.IsolatedAsyncioTestCase")
     .replace("def test", "async def test")),
])
def test_unittest_requires_a_visible_standard_test_case(tmp_path, filename, source):
    _python(tmp_path, filename=filename, source=source)
    assert detect_profile(tmp_path) == ("unittest", "python_unittest_import")


@pytest.mark.parametrize("filename", ["test_root.py", "tests/sub/sample_test.py", "tests/test_more.py"])
def test_pytest_requires_pin_and_supports_plain_test_functions(tmp_path, filename):
    _python(tmp_path, "\ufeffdemo==1\nPyTest == 8.3.2   # checked\n", filename, _PYTEST)
    _file(tmp_path, "pyproject.toml", "[tool.ruff]\nline-length=100\n")
    assert detect_profile(tmp_path) == ("pytest", "python_pytest_pin")


@pytest.mark.parametrize("layout", ["src/logic.py", "src/store/__init__.py"])
def test_pinned_pytest_supports_explicit_src_layout(tmp_path, layout):
    _python(tmp_path, "demo==1\npytest==8.4.0\n", source=_PYTEST)
    _file(tmp_path, layout, "raise AssertionError('never import')")
    _file(tmp_path, "pyproject.toml", '[tool.pytest.ini_options]\npythonpath=["src"]\ntestpaths=["tests"]\n')
    assert detect_profile(tmp_path) == ("pytest", "python_pytest_pin")


@pytest.mark.parametrize("case", ["missing", "collision", "root_collision", "competing", "unsafe", "unittest"])
def test_pythonpath_conflict_does_not_generate_drafts(tmp_path, case):
    if case == "unittest":
        _python(tmp_path)
    else:
        _python(tmp_path, "demo==1\npytest==8.4.0\n", source=_PYTEST)
    setting = "../src" if case == "unsafe" else "src"
    _file(tmp_path, "pyproject.toml", f'[tool.pytest.ini_options]\npythonpath=["{setting}"]\n')
    if case != "missing":
        _file(tmp_path, "src/demo.py" if case == "collision" else "src/store.py", "# data\n")
    if case == "root_collision":
        _file(tmp_path, "store.py", "# data\n")
    if case == "competing":
        _file(tmp_path, ".pytest.ini", "[pytest]\n")
    assert detect_profile(tmp_path) == (None, "unsupported_python_path")


def test_leave_room_for_an_updated_release_in_the_union(tmp_path):
    pins = "".join(f"demo{i}==1\n" for i in range(63))
    _python(tmp_path, pins)
    assert detect_profile(tmp_path)[0] == "unittest"
    _file(tmp_path, "requirements.txt", pins + "demo63==1\n")
    assert detect_profile(tmp_path) == (None, "unsupported_requirements")


@pytest.mark.parametrize("profile", ["unittest", "pytest"])
@pytest.mark.parametrize("roots", [
    "Demo>=1,<2\n", "demo[fast]~=1.0\n", "\ufeffdemo==1.* # private note\n",
    'demo; sys_platform == "linux"\nmissing; sys_platform == "win32"\n',
    'demo; python_version == "3.11"\ndemo>=9; python_version >= "3.12"\n',
    'demo; platform_system == "Linux" and os_name == "posix"\n',
    'demo; implementation_name == "cpython" and platform_python_implementation == "CPython"\n',
])
def test_paired_roots_preflight_leaves_transitive_metadata_to_the_worker(tmp_path, monkeypatch, profile, roots):
    def forbidden(*args, **kwargs):
        pytest.fail("profile selection must use only supplied roots, pins and known checker properties")

    monkeypatch.setattr("packaging.markers.default_environment", forbidden)
    monkeypatch.setattr("scripts.python_pin_graph._Graph.release", forbidden)
    pins = "demo==1.0\ntransitive==2.0\n"
    if profile == "pytest":
        pins += "pytest==8.0.0\n"
    _python(tmp_path, pins, source=_PYTEST if profile == "pytest" else _UNIT)
    _file(tmp_path, "requirements.in", roots)
    assert detect_profile(tmp_path) == (profile, "python_pytest_pin" if profile == "pytest" else "python_unittest_import")


@pytest.mark.parametrize("roots", [
    "", "# private\n", "missing>=1", "demo>=2", "demo>=1\ndemo<1", "demo==1\nmissing==2",
    "-r private.in", "-c private.txt\ndemo", "demo --hash=sha256:private", "demo>>>1",
    "demo @ https://private:token@example.invalid/demo.whl", "demo @ file:///private.whl", "demo \\\n >=1",
    'demo; sys_platform == "win32"', 'demo; python_version < "3.11"',
    'demo; python_version >= "3.12"', 'demo; extra == "private"',
    'demo; python_full_version > "3.11.4"', 'demo; platform_machine == "x86_64"',
    'demo\nmissing; platform_release == "private"', 'demo; implementation_version >= "3.11.9"',
    "demo\n" + "#" * (128 * 1024),
])
def test_unsupported_python_roots_or_unknown_target_properties_abstain(tmp_path, monkeypatch, roots):
    def forbidden(*args, **kwargs):
        pytest.fail("no fallback to host or project tests after a rejected declaration")

    monkeypatch.setattr("packaging.markers.default_environment", forbidden)
    monkeypatch.setattr(ci_profile, "_test_files", forbidden)
    _python(tmp_path, "demo==1.0\npytest==8.2.0\n")
    _file(tmp_path, "requirements.in", roots)
    assert detect_profile(tmp_path) == (None, "unsupported_python_roots")


def test_invalid_root_encoding_is_not_a_standalone_pin_file(tmp_path):
    _python(tmp_path)
    (tmp_path / "requirements.in").write_bytes(b"demo\n# \xff")
    assert detect_profile(tmp_path) == (None, "unsupported_python_roots")


@pytest.mark.parametrize("pins", [
    "", "# comment\n", "a>=1\n", "demo==01\n", "demo==1; sys_platform == 'linux'\n",
    "demo==1\ndemo==2\n", "demo==1 --hash=sha256:0123\n", "demo==1\n-r local.in\n",
    "-e ./demo\n", "demo @ file:///local/demo.whl\n", "--index-url https://secret.invalid\ndemo==1\n",
    "demo==1\n# comment \\\n",
])
def test_unavailable_or_mixed_sources_abstain(tmp_path, pins):
    _python(tmp_path, pins)
    assert detect_profile(tmp_path) == (None, "unsupported_requirements")


@pytest.mark.parametrize("source", [
    "", "import unittest\n", _PYTEST, "import pytest\n" + _PYTEST,
    _UNIT + "import pytest\n", "import unittest\n" + _PYTEST,
    _UNIT.replace("    def", "    @unittest.skip('later')\n    def"),
])
def test_unpinned_pytest_or_ambiguous_unittest_is_not_assumed(tmp_path, source):
    _python(tmp_path, source=source)
    assert detect_profile(tmp_path) == (None, "unsupported_test_runner")


def test_worker_searches_the_tests_directory_in_preference_to_root(tmp_path):
    _python(tmp_path, filename="test_contract.py")
    (tmp_path / "tests").mkdir()
    assert detect_profile(tmp_path) == (None, "no_supported_tests")


@pytest.mark.parametrize(("filename", "source"), [
    ("test/basic.js", _NATIVE),
    ("test/basic.cjs", "const {test} = require('node:test'); test('ok', () => {});"),
    ("test/basic.mjs", "import test from 'node:test'; test('ok', () => {});"),
    ("lib/demo.test.mjs", "import {it, describe} from 'node:test'; describe('d', () => it('ok', () => {}));"),
    ("unit.test.cjs", "require('node:test')('ok', () => {});"),
    ("more/demo.test.js", _NATIVE),
    ("test.js", _NATIVE),
    ("test/unit/http.js", _NATIVE),
    ("src/test/example.js", _NATIVE),
    ("test/other.ts", "import test from 'node:test'; test('ok', () => {});"),
    ("src/test-http.cts", _NATIVE),
    ("async/http-test.mts", "import test from 'node:test'; test('ok', () => {});"),
    ("src/http_test.cjs", _NATIVE),
])
def test_native_node_checks_are_suggested_for_public_deps_of_private_app(tmp_path, filename, source):
    _npm(tmp_path, filename=filename, source=source, manifest={"scripts": {"test": "node --test"}})
    assert detect_profile(tmp_path) == ("node:test", "npm_node_test_import")


@pytest.mark.parametrize("options", [
    {"version": 2}, {"package": {"resolved": "file:../project"}},
    {"package": {"resolved": "https://private.invalid/demo/-/demo-1.0.1.tgz"}},
    {"package": {"integrity": "sha1-deprecated"}}, {"package": {"private": True}},
    {"package": {"hasInstallScript": True}}, {"package": {"link": True}},
    {"package": {"dependencies": {"missing": "^1"}}}, {"package": {"engines": {"node": "<22"}}},
    {"package": {"scripts": {"prepare": "must not run"}}}, {"package": {"peerDependencies": {"alt": "1"}}},
    {"manifest": {"dependencies": {"demo": "file:vendor/demo"}}},
    {"manifest": {"scripts": {"postinstall": "must not run"}}},
    {"manifest": {"type": "unknown"}}, {"manifest": {"packageManager": "pnpm@9.0.0"}},
    {"manifest": {"workspaces": ["apps/*"]}},
])
def test_npm_v3_requires_supported_complete_public_lock(tmp_path, options):
    _npm(tmp_path, **options)
    assert detect_profile(tmp_path) == (None, "unsupported_npm_lock")


def test_conflicting_integrity_for_identical_installations_abstains(tmp_path):
    nested = {
        "version": "1.0.1", "integrity": "sha512-" + base64.b64encode(b"b" * 64).decode(),
        "resolved": "https://registry.npmjs.org/demo/-/demo-1.0.1.tgz",
    }
    _npm(tmp_path, package={"dependencies": {"demo": "^1"}}, extra={"node_modules/demo/node_modules/demo": nested})
    assert detect_profile(tmp_path) == (None, "unsupported_npm_lock")


@pytest.mark.parametrize("scripts", [
    {"test": "jest"}, {"test": "mocha"}, {"test": "node --test && arbitrary"},
    {"test": "node --test --import ./plugin"}, {"pretest": "prepare"}, {"posttest": "clean"},
])
def test_custom_test_scripts_and_hooks_are_never_translated_or_run(tmp_path, scripts):
    _npm(tmp_path, manifest={"scripts": scripts})
    assert detect_profile(tmp_path) == (None, "unsupported_test_runner")


@pytest.mark.parametrize("runner", ["jest", "mocha", "vitest"])
def test_competing_node_runners_are_ambiguous(tmp_path, runner):
    _npm(tmp_path, name=runner)
    assert detect_profile(tmp_path) == (None, "unsupported_test_runner")


@pytest.mark.parametrize("source", [
    "", "const test = require('node:test');", "// " + _NATIVE, "const test = require('node:test'); // test('x')",
    "import {it} from 'vitest'; it('x', () => {});", _NATIVE + "test.todo('later');",
    _NATIVE + "test.skip('later', () => {});", _NATIVE + "test('later', {skip:true}, () => {});",
])
def test_one_missing_native_test_signal_blocks_the_whole_suite(tmp_path, source):
    _npm(tmp_path)
    _file(tmp_path, "src/additional.test.js", source)
    assert detect_profile(tmp_path) == (None, "unsupported_test_runner")


@pytest.mark.parametrize("filename", [
    "Test/helper.js", "test/data/helper.jsx", "test/other.tsx", "src/test/example.JS", "other/untested.ts",
    "node_modules/demo/basic.test.js",
    ".hidden/basic.test.cjs", "reports/basic.test.js", "tests/basic.spec.js",
])
def test_no_fallback_to_unrecognized_or_unstaged_files(tmp_path, filename):
    _npm(tmp_path, filename=filename)
    assert detect_profile(tmp_path) == (None, "no_supported_tests")


@pytest.mark.parametrize("filename", [
    "src/test/helpers.js", "test/unit/mock.cjs", "test.ts", "test-api.mjs", "http-test.cts", "http_test.mts",
])
def test_nested_node_file_cannot_be_ignored_when_selecting_a_runner(tmp_path, filename):
    _npm(tmp_path, filename="first.test.js")
    _file(tmp_path, filename, "throw new Error('helper without a test registration');")
    assert detect_profile(tmp_path) == (None, "unsupported_test_runner")


@pytest.mark.parametrize("filename", ["package.json", "package-lock.json"])
def test_npm_missing_or_duplicate_fields_are_not_accepted(tmp_path, filename):
    _npm(tmp_path)
    _file(tmp_path, filename, '{"name":"demo","name":"second"}')
    assert detect_profile(tmp_path) == (None, "unsupported_npm_lock")
    (tmp_path / filename).unlink()
    assert detect_profile(tmp_path)[0] is None


def test_single_root_only_and_discovery_gaps(tmp_path):
    assert detect_profile(tmp_path) == (None, "unsupported_project")
    _python(tmp_path / "app")
    assert detect_profile(tmp_path) == (None, "unsupported_project")
    _python(tmp_path)
    assert detect_profile(tmp_path) == (None, "multiple_projects")
    _file(tmp_path, "nested/package.json", "{}")
    assert detect_profile(tmp_path) == (None, "discovery_gaps")


def test_mixed_manifests_are_not_interpreted_as_one_project(tmp_path):
    _npm(tmp_path)
    _python(tmp_path)
    assert detect_profile(tmp_path) == (None, "multiple_projects")


@pytest.mark.parametrize("config", [".npmrc", ".pypirc", "pip.ini", "pip.conf"])
def test_never_reads_workflows_or_registry_configuration(tmp_path, monkeypatch, config):
    _python(tmp_path)
    for filename in ["pyproject.toml", "test_secret.py", "private.yml"]:
        _file(tmp_path, ".github/workflows/" + filename, "private data")

    def guarded(original):
        def verify(path, *args, **kwargs):
            assert "workflows" not in Path(path).parts and Path(path).name != config
            return original(path, *args, **kwargs)
        return verify

    original_open = Path.open
    monkeypatch.setattr(Path, "open", guarded(Path.open))
    monkeypatch.setattr(os, "open", guarded(os.open))
    assert detect_profile(tmp_path) == ("unittest", "python_unittest_import")
    with original_open(tmp_path / config, "w", encoding="utf-8") as handle:
        handle.write("private config")
    assert detect_profile(tmp_path) == (None, "unsafe_project")


@pytest.mark.parametrize("filename", ["tests/test_contract.py", "requirements.txt", "requirements.in"])
@pytest.mark.parametrize("link", ["hard", "symbolic"])
def test_linked_inputs_are_not_read(tmp_path, monkeypatch, filename, link):
    _python(tmp_path)
    if filename == "requirements.in":
        _file(tmp_path, filename, "demo\n")
    original_lstat = Path.lstat

    def linked(path):
        info = original_lstat(path)
        if path != tmp_path / filename:
            return info
        # A Windows sandbox may deny link creation. Model the OS stat result
        # without referencing a file outside the authored project.
        values = list(info)
        if link == "hard":
            values[stat.ST_NLINK] = 2
        else:
            values[stat.ST_MODE] = stat.S_IFLNK
        return os.stat_result(values)

    monkeypatch.setattr(Path, "lstat", linked)
    assert detect_profile(tmp_path) == (None, "unsafe_project")


def test_unreadable_or_oversized_tests_never_expose_paths_or_details(tmp_path, monkeypatch):
    _python(tmp_path, source="x" * (256 * 1024 + 1))
    assert detect_profile(tmp_path) == (None, "unsafe_project")

    def fail(*args, **kwargs):
        raise PermissionError("secret repo " + str(tmp_path))

    monkeypatch.setattr(ci_profile, "discover", fail)
    assert detect_profile(tmp_path) == (None, "unsafe_project")
