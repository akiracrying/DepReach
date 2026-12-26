"""The checker runs only against authored temp fixtures, with a stub instead of pip."""
import hashlib
import json
import os
import stat
import subprocess
import sys
import textwrap
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import check_python as checker


def _wheel(folder, name="demo", version="1.0", *, tag="py3", build="", extra=None,
           metadata=None, wheel_headers=None):
    owner = name.replace("-", "_")
    filename = folder / f"{owner}-{version}{build}-{tag}-none-any.whl"
    info = f"{owner}-{version}.dist-info"
    with zipfile.ZipFile(filename, "w") as archive:
        archive.writestr(info + "/METADATA", metadata or f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\n")
        archive.writestr(info + "/WHEEL", wheel_headers or (
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\n" + "".join(f"Tag: {p}-none-any\n" for p in tag.split("."))))
        archive.writestr(info + "/RECORD", "")
        archive.writestr(owner + "/__init__.py", 'raise RuntimeError("archive must not run")')
        for path, data in (extra or {}).items():
            # Preserve the raw fixture spelling, including backslashes on Windows.
            entry = zipfile.ZipInfo()
            entry.filename = path
            archive.writestr(entry, data)
    digest = hashlib.sha256(filename.read_bytes()).hexdigest()
    return f"{name}=={version} --hash=sha256:{digest}\n"


@pytest.fixture
def wheels(tmp_path, monkeypatch):
    folder = tmp_path / "wheels"
    folder.mkdir()
    monkeypatch.setattr(checker, "_WHEELS", folder)
    return folder


def test_locked_names_and_build_tags_are_checked_without_running_wheels(wheels):
    lines = [_wheel(wheels), _wheel(wheels, "some-package", tag="py2.py3", build="-1stable")]
    (wheels / "locked.txt").write_bytes("".join(lines).encode())
    assert checker._verified_pins() == {"demo": "1.0", "some-package": "1.0"}


@pytest.mark.parametrize("case", [
    "empty", "wrong_hash", "fragment", "extra_line", "duplicate", "missing", "extra", "name", "version",
    "wrong_tag", "crlf", "unsorted", "comment", "not_wheel", "bad_build", "leading_zero", "missing_lf",
])
def test_incomplete_or_ambiguous_stage_never_reaches_pip(wheels, monkeypatch, case):
    line = _wheel(wheels)
    filename, = wheels.iterdir()
    if case == "empty":
        line = ""
    elif case == "wrong_hash":
        line = line.split(":")[0] + ":" + "f" * 64 + "\n"
    elif case == "fragment":
        line = line.strip() + " --find-links=https://private.invalid\n"
    elif case == "extra_line":
        line = "--extra-index-url https://private.invalid\n" + line
    elif case == "duplicate":
        line += line
    elif case == "missing":
        line += "other==1 --hash=sha256:" + "1" * 64 + "\n"
    elif case == "extra":
        _wheel(wheels, "other")
    elif case == "name":
        line = line.replace("demo", "alias")
    elif case == "version":
        line = line.replace("==1.0", "==1.1")
    elif case == "wrong_tag":
        filename.rename(wheels / "demo-1.0-cp311-none-any.whl")
    elif case == "crlf":
        line = line.replace("\n", "\r\n")
    elif case == "unsorted":
        line += _wheel(wheels, "a")
    elif case == "comment":
        line = "# requirements\n" + line
    elif case == "not_wheel":
        (wheels / "source.tar.gz").write_bytes(b"fixture")
    elif case == "bad_build":
        filename.rename(wheels / "demo-1.0-invalid-py3-none-any.whl")
    elif case == "leading_zero":
        line = line.replace("==1", "==01")
    elif case == "missing_lf":
        line = line.rstrip()
    (wheels / "locked.txt").write_bytes(line.encode())
    monkeypatch.setattr(checker, "_install", lambda *a: pytest.fail("unexpected installation"))
    with pytest.raises(ValueError):
        checker._verified_pins()


@pytest.mark.parametrize("change", [
    {"metadata": "Name: alias\nVersion: 1.0\n"}, {"metadata": "Name: demo\nVersion: 1.1\n"},
    {"metadata": "Name: demo\nName: demo\nVersion: 1.0\n"},
    {"wheel_headers": "Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: py3-none-any\n"},
    {"wheel_headers": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: cp311-none-any\n"},
    {"extra": {"other-1.0.dist-info/METADATA": "Name: other\nVersion: 1.0\n"}},
    {"extra": {"setup.pth": "raise SystemExit(4)"}}, {"extra": {"demo/native.so": "fixture"}},
    {"extra": {"../misplaced.py": "fixture"}}, {"extra": {"demo\\misplaced.py": "fixture"}},
])
def test_matching_digest_is_not_enough_for_invalid_archive(wheels, change):
    (wheels / "locked.txt").write_bytes(_wheel(wheels, **change).encode())
    with pytest.raises(ValueError):
        checker._verified_pins()


@pytest.mark.parametrize("case", ["ok", "missing", "wrong_version", "other", "duplicate", "pth", "failed"])
def test_fixed_install_command_and_exact_post_install_set(tmp_path, wheels, monkeypatch, case):
    target = tmp_path / "packages"

    def fake_pip(command, **kwargs):
        assert command == ["/usr/local/bin/python", "-I", "-m", "pip", "--isolated", "install",
                           "--disable-pip-version-check", "--no-cache-dir", "--ignore-installed", "--no-compile",
                           "--no-index", "--only-binary=:all:", "--require-hashes",
                           f"--find-links={wheels}", f"--target={target}", "-r", str(wheels / "locked.txt")]
        assert kwargs["check"] is True and kwargs["shell"] is False and kwargs["cwd"] == tmp_path
        assert kwargs["stdin"] == kwargs["stdout"] == kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["env"] == {"HOME": str(tmp_path), "TMPDIR": str(tmp_path), "PIP_CONFIG_FILE": os.devnull}
        if case == "failed":
            raise subprocess.CalledProcessError(1, ["pip"])
        target.mkdir()
        if case == "missing":
            return
        info = target / "demo_pkg-1.0.dist-info"
        info.mkdir()
        version = "1.1" if case == "wrong_version" else "1.0"
        (info / "METADATA").write_text(f"Name: Demo_Pkg\nVersion: {version}\n", encoding="ascii")
        if case in {"other", "duplicate"}:
            extra = target / "extra-1.0.dist-info"
            extra.mkdir()
            name = "other" if case == "other" else "demo.pkg"
            (extra / "METADATA").write_text(f"Name: {name}\nVersion: 1.0\n", encoding="ascii")
        if case == "pth":
            (target / "import.pth").write_text("raise SystemExit(5)")

    monkeypatch.setattr(subprocess, "run", fake_pip)
    if case == "ok":
        assert checker._install(tmp_path, {"demo-pkg": "1.0"}) == target
    else:
        with pytest.raises((ValueError, subprocess.CalledProcessError)):
            checker._install(tmp_path, {"demo-pkg": "1.0"})


def _metadata(requirement):
    return f"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\nRequires-Dist: {requirement}\n\n"


_HELPER = ("Metadata-Version: 2.1\nName: helper\nVersion: 1.0\n"
           "Provides-Extra: feature\nProvides-Extra: other\nProvides-Extra: fast\n\n")


@pytest.mark.parametrize("requirement", [
    "helper @ https://private.invalid/wheel.whl", "helper @ file:///tmp/helper.whl",
    "helper @ git+https://private.invalid/x", "helper @ ../helper", "helper@file:x; extra == 'disabled'",
    "helper\n @ file:local", "helper>=1\n ; python_version < '3'", "helper#fragment",
    "helper <=invalid", "helper>=1.*", "helper==1,,<3", "helper~=2", "helper (>=1",
    "helper[x,,y]", "helper[]", "helper; unknown == 'enabled'", "helper; sys_platform = linux",
    "helper; __import__('os')", "helper; extra == 'dev' or True", "helper; ", "not a requirement", "",
    "absent", "absent[feature] >= 1", "helper%40file", "--index-url http://invalid",
    "helper[missing]", "helper[missing]; sys_platform == 'linux'",
])
def test_unsafe_or_unparseable_dependency_in_verified_metadata_aborts_before_pip(wheels, requirement, monkeypatch):
    lines = [_wheel(wheels, metadata=_metadata(requirement)), _wheel(wheels, "helper")]
    (wheels / "locked.txt").write_bytes("".join(lines).encode())
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unexpected pip invocation"))
    with pytest.raises(ValueError):
        checker._verified_pins()


@pytest.mark.parametrize("requirement", [
    "helper>=1", "helper (>=1.0,<2)", "helper[feature, other]~=1.0", "helper==1.*",
    'helper; extra == "testing"', 'absent; sys_platform == "win32"',
    'absent>=1.0rc8; python_version < "3.11"', 'helper!=2.0.*; "linux" in sys_platform',
    "helper[fast]; (python_version >= '3.10' and extra == 'fast') or os_name not in 'nt'",
])
def test_named_dependencies_and_marker_syntax_are_preserved_for_pip(wheels, requirement):
    lines = [_wheel(wheels, metadata=_metadata(requirement)), _wheel(wheels, "helper", metadata=_HELPER)]
    (wheels / "locked.txt").write_bytes("".join(lines).encode())
    assert checker._verified_pins() == {"demo": "1.0", "helper": "1.0"}


@pytest.mark.parametrize("requirement", [
    'absent==2.0; sys_platform == "linux"', "helper>=2", 'helper[feature]>=2; python_version >= "3"',
])
def test_resolver_rejection_stops_checks_before_discovery(wheels, tmp_path, monkeypatch, requirement):
    lines = [_wheel(wheels, metadata=_metadata(requirement)), _wheel(wheels, "helper", metadata=_HELPER)]
    (wheels / "locked.txt").write_bytes("".join(lines).encode())
    monkeypatch.setattr(checker, "_TMP", tmp_path)
    calls = []

    def reject(command, **kwargs):
        calls.append(command)
        assert "--no-deps" not in command and kwargs["check"]
        assert {"--no-index", "--require-hashes", "--only-binary=:all:", "--ignore-installed"} <= set(command)
        raise subprocess.CalledProcessError(1, ["pip"])

    monkeypatch.setattr(subprocess, "run", reject)
    monkeypatch.setattr(checker, "_unittest", lambda *a: pytest.fail("ran tests after resolver failure"))
    with pytest.raises(subprocess.CalledProcessError):
        checker._check("unittest")
    assert len(calls) == 1


# Run the stdout / shutdown and import-path tests in an isolated interpreter.
# This harness is the only code loaded before the synthetic fixture. It stubs
# installation and refuses every other subprocess, DNS lookup or connection.
_HARNESS = """
import importlib.util, os, socket, subprocess, sys
from pathlib import Path
base = Path.cwd().parent
spec = importlib.util.spec_from_file_location('fixture_checker', base / 'checker.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
assert not check._container()
check._container = lambda: True
check._WHEELS, check._WORK, check._TMP = base / 'wheels', base / 'work', base / 'tmp'
def deny(*args, **kwargs):
    raise AssertionError('external call')
socket.getaddrinfo = socket.socket.connect = subprocess.Popen = deny
def fake_install(directory, pins):
    target = directory / 'packages'
    target.mkdir()
    (target / 'demo.py').write_text('MARK = 42')
    if 'pytest' in pins:
        (target / 'pytest.py').write_bytes((base / 'stub_runner.py').read_bytes())
    return target
check._install = fake_install
raise SystemExit(check.main())
"""


def _isolated(tmp_path, wheels, source, *, profile="unittest", folder="tests", pytest_stub=None, project=None):
    work = tmp_path / "work"
    (work / folder).mkdir(parents=True)
    (tmp_path / "tmp").mkdir()
    (tmp_path / "checker.py").write_bytes(Path(checker.__file__).read_bytes())
    (work / folder / "test_fixture.py").write_text(textwrap.dedent(source), encoding="utf-8")
    if project is None:
        (work / "pytest.ini").write_text("[pytest]\naddopts = -k ignore\n", encoding="ascii")
    else:
        for name, body in project.items():
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
    (work / "pytest.py").write_text("raise SystemExit(44)", encoding="ascii")
    pins = _wheel(wheels)
    if pytest_stub is not None:
        pins += _wheel(wheels, "pytest")
        (tmp_path / "stub_runner.py").write_text(textwrap.dedent(pytest_stub), encoding="utf-8")
    (wheels / "locked.txt").write_bytes(pins.encode())
    env = {"PYTEST_ADDOPTS": "--collect-only", "PYTEST_PLUGINS": "not_available"}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    result = subprocess.run([sys.executable, "-I", "-B", "-S", "-c", _HARNESS, profile],
                            cwd=work, env=env, capture_output=True, timeout=20)
    assert result.stderr == b""
    return result


def _success(result, expected):
    assert result.returncode == 0
    digest = hashlib.sha256(json.dumps(sorted(expected), separators=(",", ":")).encode("ascii")).hexdigest()
    assert len(result.stdout.splitlines()) == 1
    assert json.loads(result.stdout) == {"tests": len(expected), "suite_sha256": digest}
    assert b"private" not in result.stdout


@pytest.mark.parametrize("folder", ["tests", "."])
def test_discovery_digest_and_descriptor_silence(tmp_path, wheels, folder):
    result = _isolated(tmp_path, wheels, """
        import atexit, demo, os, sys, unittest
        atexit.register(print, "private shutdown")
        os.write(1, b'private stdout')
        os.write(2, b'private stderr')
        class Checks(unittest.TestCase):
            def test_private_b(self):
                print("private message")
                self.assertEqual(demo.MARK, 42)
            def test_private_a(self):
                print("private error", file=sys.stderr)
                self.assertNotIn("PYTEST_ADDOPTS", os.environ)
    """, folder=folder)
    _success(result, ["test_fixture.Checks.test_private_b", "test_fixture.Checks.test_private_a"])


@pytest.mark.parametrize("source", [
    "", "raise ImportError('private')", "raise SystemExit(0)", "import unittest; raise unittest.SkipTest('private')",
    "class Broken(unittest.TestCase):\n    def test_bad(self): self.fail('private')",
    "class Broken(unittest.TestCase):\n    def test_bad(self): raise RuntimeError('private')",
    "class Broken(unittest.TestCase):\n    @unittest.skip('private')\n    def test_skip(self): pass",
    "class Broken(unittest.TestCase):\n    @unittest.expectedFailure\n    def test_expected(self): self.fail()",
    "class Broken(unittest.TestCase):\n    @unittest.expectedFailure\n    def test_xpass(self): pass",
    "class Broken(unittest.TestCase):\n    def test_bad(self): pass\n    def tearDown(self): self.fail()",
    "class Broken(unittest.TestCase):\n    def test_sub(self):\n        with self.subTest(): self.skipTest('private')",
    "class Broken(unittest.TestCase):\n    def test_stop(self): raise SystemExit(0)",
    "class Broken(unittest.TestCase):\n    def test_bad(self): pass\n    def id(self): return 'test_fixture.Ok.test_ok'",
])
def test_unittest_partial_success_or_no_execution_returns_no_evidence(tmp_path, wheels, source):
    prefix = "import unittest\nclass Ok(unittest.TestCase):\n    def test_ok(self): pass\n"
    result = _isolated(tmp_path, wheels, prefix + source if source else "")
    assert result.returncode == 1 and not result.stdout


def test_explicit_pytest_from_target_with_no_autoload_or_project_options(tmp_path, wheels):
    result = _isolated(tmp_path, wheels, "", profile="pytest", pytest_stub="""
        import os
        from pathlib import Path
        from types import SimpleNamespace
        def main(args, plugins):
            assert os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] == "1"
            assert not {"PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONPATH"}.intersection(os.environ)
            assert Path(args[args.index("-c") + 1]).read_text() == "[pytest]\\n"
            assert Path(args[-1]) == Path.cwd() / "tests"
            assert "no:cacheprovider" in args and "--import-mode=importlib" in args
            plugin, = plugins
            item = SimpleNamespace(nodeid="tests/test_fixture.py::test_private")
            plugin.pytest_collectreport(SimpleNamespace(outcome="passed"))
            plugin.pytest_itemcollected(item)
            for when in ("setup", "call", "teardown"):
                plugin.pytest_runtest_logreport(SimpleNamespace(nodeid=item.nodeid, when=when, outcome="passed"))
            print("private pytest output")
            return 0
    """)
    _success(result, ["tests/test_fixture.py::test_private"])


_SRC = '[tool.pytest.ini_options]\npythonpath = ["src"]\n'


@pytest.fixture
def layout(tmp_path):
    root = tmp_path / "work"
    (root / "src").mkdir(parents=True)
    (root / "pyproject.toml").write_text(_SRC, encoding="ascii")
    return root


@pytest.mark.parametrize("module", ["app.py", "my_app/__init__.py", "lib1/__init__.py"])
def test_source_selection_never_imports_project_modules(layout, module):
    path = layout / "src" / module
    path.parent.mkdir(exist_ok=True)
    path.write_text("raise AssertionError('no project imports')", encoding="ascii")
    (layout / "tests").mkdir()
    (layout / "pyproject.toml").write_text(
        _SRC + 'testpaths = ["tests"]\n[tool.ruff]\nline-length=100\n', encoding="utf-8")
    before = sys.path.copy()
    assert checker.pytest_source(layout, {"pytest": "8"}) == layout / "src"
    assert sys.path == before


@pytest.mark.parametrize("contents", [
    None, "[tool.black]\n", "[tool.pytest]\naddopts = '--collect-only'\n",
    "[tool.pytest.ini_options]\naddopts='--collect-only'\ntestpaths=['other']\n",
])
def test_no_explicit_path_does_not_opt_in_or_honor_addopts(tmp_path, contents):
    (tmp_path / "pytest.ini").write_text("[pytest]\naddopts = -k none\n", encoding="ascii")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "os.py").touch()
    if contents is not None:
        (tmp_path / "pyproject.toml").write_text(contents, encoding="utf-8")
    assert checker.pytest_source(tmp_path, {"pytest": "8.0"}) is None


@pytest.mark.parametrize("body", [
    _SRC + "addopts='--collect-only'\n", _SRC + "testpaths=['other']\n", _SRC + "python_files=['foo']\n",
    _SRC + "[build-system]\n", _SRC + "[project]\n", _SRC + "[tool.uv]\n", _SRC + "[tool.pytest.other]\n",
    _SRC + "pythonpath=['src']\n", "[tool.pytest]\npythonpath=['src']\n",
    "[tool.pytest]\npythonpath=['other']\n" + _SRC, _SRC + "foo=invalid-secret", _SRC + "#" * (256 * 1024),
    *["[tool.pytest.ini_options]\npythonpath=" + value for value in (
        "'src'", "['../src']", "['src/']", "['SRC']", "['/work/src']", "['.']", "['src', 'lib']",
        "['src', 'src']", "['./src']", "['src', 0]", "[]", "false", "{src=true}",
    )],
])
def test_unsupported_import_path_or_conflicting_project_configuration(layout, body):
    (layout / "tests").mkdir()
    (layout / "src" / "app.py").touch()
    (layout / "pyproject.toml").write_bytes(body.encode())
    with pytest.raises(ValueError) as exc:
        checker.pytest_source(layout, {"pytest": "8"})
    assert "secret" not in str(exc.value)


@pytest.mark.parametrize("filename", [
    "pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "setup.cfg", "tox.ini", "PYTEST.INI",
])
def test_src_never_coexists_with_another_runner_config(layout, filename):
    (layout / "src" / "app.py").touch()
    (layout / filename).write_text("[pytest]\n", encoding="utf-8")
    with pytest.raises(ValueError):
        checker.pytest_source(layout, {"pytest": "8"})


@pytest.mark.parametrize("case", [
    "missing", "file", "empty", "namespace", "testpaths_missing", "initializer_case",
    "bytecode", "native", "pth", "limit", "collision",
])
def test_incomplete_or_ambiguous_source_layout(layout, case):
    src = layout / "src"
    if case in {"missing", "file"}:
        src.rmdir()
        if case == "file":
            src.touch()
    elif case == "empty":
        (src / "README.md").touch()
    else:
        (src / "app.py").touch()
        if case in {"namespace", "initializer_case", "collision"}:
            package = src / ("APP" if case == "collision" else "other")
            package.mkdir()
            (package / {"namespace": "lib.py", "initializer_case": "__INIT__.PY",
                        "collision": "__init__.py"}[case]).touch()
        elif case == "testpaths_missing":
            (layout / "pyproject.toml").write_text(_SRC + 'testpaths=["tests"]\n', encoding="ascii")
        elif case == "limit":
            package = src / "app2"
            package.mkdir()
            (package / "__init__.py").touch()
            (package / Path(*["d"] * 47)).mkdir(parents=True)
        else:
            package = src / "other"
            package.mkdir()
            (package / "__init__.py").touch()
            (package / {"bytecode": "app.pyc", "native": "native.so", "pth": "config.pth"}[case]).touch()
    with pytest.raises((OSError, ValueError)):
        checker.pytest_source(layout, {"pytest": "8"})


@pytest.mark.parametrize("module", [
    "__init__", "__main__", "class", "pytest", "_pytest", "OS", "sYs", "json", "sitecustomize",
    "usercustomize", "setup", "conftest", "bad-name", "foo.bar", "1app", "demo_pkg", "tests", "src",
    "enTrY", "APP", "Other", "aliased",
])
def test_import_names_cannot_shadow_the_project_stdlib_or_an_installed_wheel(layout, module):
    (layout / "entry.py").touch()
    (layout / "tests").mkdir()
    (layout / "app").mkdir()
    target = layout.parent / "packages"
    (target / "other").mkdir(parents=True)
    (target / "aliased.py").touch()
    (layout / "src" / f"{module}.py").touch()
    with pytest.raises(ValueError):
        checker.pytest_source(layout, {"pytest": "8", "demo-pkg": "1"}, target=target)


@pytest.mark.parametrize("kind,name", [
    (kind, name) for kind in ("symlink", "reparse", "hardlink")
    for name in ("src", "src/app.py", "pyproject.toml") if kind != "hardlink" or name != "src"
])
def test_redirected_configuration_or_source_is_rejected(layout, name, kind, monkeypatch):
    (layout / "src" / "app.py").touch()
    linked, actual = layout / name, layout.parent / "real"
    if kind == "reparse" or os.name == "nt":
        # Windows sandbox accounts may not create links. Supply only the
        # lstat evidence here and exercise real symlinks/hardlinks on POSIX.
        original = Path.lstat

        def redirected(path):
            info = original(path)
            if path != linked:
                return info
            return SimpleNamespace(st_mode=stat.S_IFLNK if kind == "symlink" else info.st_mode,
                                   st_nlink=2 if kind == "hardlink" else 1,
                                   st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT if kind == "reparse" else 0)

        monkeypatch.setattr(Path, "lstat", redirected)
    elif kind == "symlink":
        linked.rename(actual)
        linked.symlink_to(actual, target_is_directory=actual.is_dir())
    else:
        os.link(linked, actual)
    with pytest.raises(ValueError):
        checker.pytest_source(layout, {"pytest": "8"})


@pytest.mark.skipif(sys.version_info < (3, 11), reason="The standalone checker uses stdlib tomllib")
@pytest.mark.parametrize("module", ["app.py", "app/__init__.py"])
def test_pytest_loads_target_runner_before_explicit_src_and_keeps_clean_config(tmp_path, wheels, module):
    project = {"pyproject.toml": _SRC, "src/" + module: "import demo\nMARK = demo.MARK + 1\n"}
    result = _isolated(tmp_path, wheels, "", profile="pytest", project=project, pytest_stub="""
        import sys, os
        from pathlib import Path
        from types import SimpleNamespace
        root = Path.cwd()
        assert not {str(root), str(root / "src")}.intersection(sys.path)
        def main(args, plugins):
            assert os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] == "1"
            assert not {"PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONPATH"}.intersection(os.environ)
            assert Path(args[args.index("-c") + 1]).read_text() == "[pytest]\\n"
            assert sys.path[-3:] == [str(Path(__file__).parent), str(root), str(root / "src")]
            import app
            assert app.MARK == 43 and Path(app.__file__).is_relative_to(root / "src")
            plugin, = plugins
            item = SimpleNamespace(nodeid="tests/test_fixture.py::test_src")
            plugin.pytest_itemcollected(item)
            for when in ("setup", "call", "teardown"):
                plugin.pytest_runtest_logreport(SimpleNamespace(nodeid=item.nodeid, when=when, outcome="passed"))
            return 0
    """)
    _success(result, ["tests/test_fixture.py::test_src"])


@pytest.mark.skipif(sys.version_info < (3, 11), reason="The standalone checker uses stdlib tomllib")
def test_src_cannot_silently_run_under_unittest(tmp_path, wheels):
    result = _isolated(tmp_path, wheels, """
        import unittest
        class Checks(unittest.TestCase):
            def test_me(self): pass
    """, project={"pyproject.toml": _SRC, "src/app.py": "MARK = 43\n"})
    assert result.returncode == 1 and not result.stdout


@pytest.mark.parametrize("case", ["missing_pin", "unknown", "zero", "exit", "failed"])
def test_invalid_or_empty_runner_cannot_report_success(tmp_path, wheels, case):
    stub = {"zero": "return 0", "exit": "raise SystemExit(0)", "failed": "return 1"}.get(case)
    result = _isolated(tmp_path, wheels, "", profile="--help" if case == "unknown" else "pytest",
                       pytest_stub=f"def main(args, plugins): {stub}" if stub else None)
    assert result.returncode == 1 and not result.stdout


@pytest.mark.parametrize("case", ["skipped", "failed", "xfail", "xpass", "collect_skip", "deselected",
                                  "no_call", "no_teardown", "setup_failed", "teardown_failed",
                                  "duplicate", "extra", "missing", "different"])
def test_pytest_rejects_skips_unexpected_success_and_incomplete_phases(case):
    plugin = checker._PytestResults()
    item = SimpleNamespace(nodeid="test_fixture.py::test_case")
    plugin.pytest_itemcollected(item)
    if case == "collect_skip":
        plugin.pytest_collectreport(SimpleNamespace(outcome="skipped"))
    if case == "deselected":
        plugin.pytest_deselected([item])
    if case == "missing":
        plugin.pytest_itemcollected(SimpleNamespace(nodeid="missing"))
    if case == "duplicate":
        plugin.pytest_itemcollected(item)
    for when in ("setup", "call", "teardown"):
        if case == f"no_{when}":
            continue
        report = SimpleNamespace(nodeid="unknown" if case == "different" else item.nodeid, outcome="passed", when=when)
        if case == f"{when}_failed" or when == "call" and case == "failed":
            report.outcome = "failed"
        if when == "call" and case in {"skipped", "xfail"}:
            report.outcome = "skipped"
        if when == "call" and case in {"xfail", "xpass"}:
            report.wasxfail = "expected"
        plugin.pytest_runtest_logreport(report)
        if case == "extra":
            plugin.pytest_runtest_logreport(report)
    with pytest.raises(ValueError):
        plugin.passed()
