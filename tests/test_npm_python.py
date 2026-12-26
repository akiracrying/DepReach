"""Run the private npm launcher with an authored wheel and an isolated venv, without pip or uv."""
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shutil
import subprocess
import sys
from types import SimpleNamespace
import venv
import zipfile

import pytest

from scripts import npm_bundle
from tests import test_release_check as artifacts


_APP = b"""
import json, os, sys
from pathlib import Path
from scripts import ci

def main():
    print(json.dumps({
        'args': sys.argv, 'value': ci.VALUE, 'prefix': sys.prefix,
        'isolated': sys.flags.isolated, 'no_site': sys.flags.no_site, 'bytecode': sys.dont_write_bytecode,
        'cwd': any(Path(p).resolve() == Path.cwd() for p in sys.path),
        'env': [k for k in ('PYTHONPATH', 'VIRTUAL_ENV', 'DEPREACH_PYTHON') if k in os.environ],
    }))
    return 37
"""

# Always intercept process creation first. Only the trusted test interpreter can be invoked.
_HARNESS = r"""
const fs = require('node:fs');
const cp = require('node:child_process');
const original = cp.spawnSync;
const deny = () => { throw new Error('prohibited runtime operation'); };
for (const name of ['spawn', 'execSync', 'exec', 'execFileSync', 'execFile', 'fork']) cp[name] = deny;
require('node:net').Socket.prototype.connect = deny;
globalThis.fetch = deny;
cp.spawnSync = (command, args, options) => {
  fs.appendFileSync(process.env.TEST_CALLS, JSON.stringify(command) + '\n');
  if (command !== process.env.TEST_PYTHON || options.shell !== false || options.stdio !== 'inherit' ||
      args.slice(0, 4).join(' ') !== '-I -B -S -c') deny();
  if (process.env.TEST_CHANGE_WHEEL) fs.appendFileSync(args[5], 'changed');
  return original(command, args, options);
};
require(process.argv[1]);
"""


@pytest.fixture(scope="module")
def node():
    program = shutil.which("node")
    if program:
        result = subprocess.run([program, "--version"], text=True, capture_output=True, timeout=10,
                                env={k: v for k, v in os.environ.items() if not k.upper().startswith("NODE_")})
        if result.stdout.split(".")[0] in ("v22", "v24"):
            return program
    if os.getenv("DEPREACH_REQUIRE_NODE_ORACLE"):
        pytest.fail("Node runtime needed for launcher checks")
    pytest.skip("Node 22 or 24 required for authored launcher checks")


@pytest.fixture(scope="module")
def environment(tmp_path_factory, node, request):
    root = tmp_path_factory.mktemp("synthetic-npm")
    prefix = root / "trusted venv"
    windows = os.name == "nt"
    venv.EnvBuilder(with_pip=False, symlinks=not windows).create(prefix)
    site = prefix / ("Lib" if windows else "lib/python%d.%d" % sys.version_info[:2]) / "site-packages"
    package = root / "node_modules" / "preview"
    extra = {"depreach.py": _APP, "scripts/ci.py": b"VALUE = 42\n"}
    if getattr(request, "param", False):
        extra[artifacts.PIN] = artifacts.STAMP
    artifacts.wheel(root, extra=extra)
    npm_bundle.build(root / artifacts.WHEEL, package)
    wheel = package / artifacts.WHEEL
    # Copy only this test's known synthetic files. Never consult a package index.
    with zipfile.ZipFile(wheel) as archive:
        for name in archive.namelist():
            file = site / name
            file.parent.mkdir(exist_ok=True, parents=True)
            file.write_bytes(archive.read(name))
    (site / "other.pth").write_bytes(b"import sys; sys.exit(54)\n")
    (site / "scripts/unrelated.py").write_bytes(b"raise SystemExit(55)\n")
    return prefix, site, package


@pytest.fixture
def installed(tmp_path, environment, node):
    source, packages, bundle = environment
    prefix = tmp_path / source.name
    shutil.copytree(source, prefix, symlinks=True)
    site = prefix / packages.relative_to(source)
    python = prefix / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    package = tmp_path / "node_modules" / "preview"
    shutil.copytree(bundle, package)
    wheel = package / artifacts.WHEEL
    project = tmp_path / "private-project"
    project.mkdir()
    (project / "depreach.py").write_bytes(b"raise SystemExit(51)\n")
    (project / "sitecustomize.py").write_bytes(b"raise SystemExit(52)\n")
    (project / "scripts").mkdir()
    (project / "scripts/__init__.py").write_bytes(b"raise SystemExit(53)\n")
    uv = python.parent / ("uv.exe" if os.name == "nt" else "uv")
    uv.write_bytes(b"placeholder for PATH lookup only")
    uv.chmod(0o755)
    calls = tmp_path / "calls.jsonl"

    def run(*args, value=python, offline=False, change_wheel=False):
        env = {k: v for k, v in os.environ.items() if k.upper() in {
            "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "HOME", "USERPROFILE", "LD_LIBRARY_PATH", "LANG",
        }}
        env.update(DEPREACH_PYTHON=str(value), TEST_PYTHON=str(python), TEST_CALLS=str(calls),
                   PYTHONHOME=str(project), PYTHONPATH=str(project), VIRTUAL_ENV=str(project), PATH=str(python.parent))
        if offline:
            env["UV_OFFLINE"] = "1"
        if change_wheel:
            env["TEST_CHANGE_WHEEL"] = "1"
        return subprocess.run([node, "-e", _HARNESS, "--", str(package / "cli.cjs"), *args],
                              env=env, cwd=project, text=True, capture_output=True, timeout=20)

    return SimpleNamespace(run=run, project=project, calls=calls, python=python, site=site, prefix=prefix, wheel=wheel)


@pytest.mark.parametrize("args,offline,expected", [
    ([], False, ["ci"]), ([], True, ["ci", "--offline"]), (["--offline"], False, ["ci", "--offline"]),
    (["watch", "saved run"], True, ["watch", "saved run", "--offline"]),
    (["doctor", "space & $(confidential)"], False, ["doctor", "space & $(confidential)"]),
    (["ci", "--npm-reviewed-targets", "catalog.json"], False, ["ci", "--npm-reviewed-targets", "catalog.json"]),
])
def test_installed_venv_isolated_without_uv_preserves_arguments_and_exit(installed, args, offline, expected):
    result = installed.run(*args, offline=offline)
    assert result.returncode == 37 and result.stderr == "", result.stderr
    assert json.loads(result.stdout) == {
        "args": ["depreach", *expected], "value": 42, "prefix": str(installed.prefix),
        "isolated": 1, "no_site": 1, "bytecode": True, "cwd": False, "env": [],
    }
    assert not (installed.site / "scripts/__pycache__").exists()
    assert json.loads(installed.calls.read_text(encoding="utf-8")) == str(installed.python)
    if os.name != "nt":
        assert installed.python.is_symlink()


def test_stale_bytecode_and_shadow_package_cannot_replace_the_checked_modules(installed):
    rogue = installed.site / "scripts/unrelated.py"
    source = installed.site / "scripts/ci.py"
    py_compile.compile(str(rogue), cfile=importlib.util.cache_from_source(str(source)), doraise=True,
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    (source.parent / "ci").mkdir()
    (source.parent / "ci/__init__.py").write_bytes(b"raise SystemExit(56)\n")
    result = installed.run("ci")
    assert result.returncode == 37 and json.loads(result.stdout)["value"] == 42


@pytest.mark.parametrize("name", [
    "depreach.py", "scripts/__init__.py", "scripts/ci.py", "scripts/ai_review.py",
    "scripts/checked_go.py", "scripts/check_go.go", "scripts/go_calls.go",
    "scripts/gradle_build.py", "scripts/gradle_graph.py", "scripts/gradle_capture.gradle",
    "scripts/il_capture.cs", "scripts/il_capture.csproj.in",
    "scripts/vulnerability_models.json", "scripts/check_node.cjs", "scripts/npm_cli.cjs", artifacts.INFO + "METADATA",
])
def test_installed_bytes_match_even_for_unimported_runtime_files(installed, name):
    path = installed.site / name
    before = path.read_bytes()
    path.write_bytes(b"x" * max(1, len(before)))
    result = installed.run("ci", "--offline", "confidential")
    assert result.returncode == 4 and not result.stdout
    assert "DEPREACH_PYTHON" in result.stderr and "exact wheel" in result.stderr
    assert "confidential" not in result.stderr and str(installed.prefix) not in result.stderr
    assert json.loads(installed.calls.read_text(encoding="utf-8")) == str(installed.python)


@pytest.mark.parametrize("filename", ["check_node.cjs", "check_go.go", "go_calls.go",
                                      "gradle_capture.gradle",
                                      "il_capture.cs", "il_capture.csproj.in"])
def test_missing_installed_resource_fails_before_main(installed, filename):
    (installed.site / "scripts" / filename).rename(installed.prefix / "removed")
    result = installed.run("demo")
    assert result.returncode == 4 and not result.stdout and "exact wheel" in result.stderr


@pytest.mark.parametrize("environment,venv_pin,expected", [
    pytest.param(False, artifacts.STAMP, 4, id="extra-pin"),
    pytest.param(True, None, 4, id="missing-pin"),
    pytest.param(True, artifacts.STAMP.replace(artifacts.SHA.encode(), b"b" * 40), 4, id="different-pin"),
    pytest.param(True, artifacts.STAMP, 37, id="matching-pin"),
], indirect=["environment"])
def test_action_revision_must_agree_in_the_wheel_and_venv(installed, venv_pin, expected):
    pin = installed.site / artifacts.PIN
    if venv_pin is None:
        pin.unlink()
    else:
        pin.write_bytes(venv_pin)
    result = installed.run("init")
    assert result.returncode == expected, result.stderr
    if expected == 37:
        assert json.loads(result.stdout)["args"] == ["depreach", "init"] and not result.stderr
    else:
        assert not result.stdout and "exact wheel" in result.stderr
        assert artifacts.SHA not in result.stderr and str(installed.prefix) not in result.stderr
    assert json.loads(installed.calls.read_text(encoding="utf-8")) == str(installed.python)


@pytest.mark.parametrize("when", ["before_node", "before_python"])
def test_verify_the_same_wheel_again_inside_python(installed, when):
    if when == "before_node":
        installed.wheel.write_bytes(installed.wheel.read_bytes() + b"changed")
    result = installed.run(change_wheel=when == "before_python")
    assert result.returncode == 4 and not result.stdout
    assert installed.calls.exists() == (when == "before_python")


@pytest.mark.parametrize("value", [
    "", " ", "python", "relative/python", "confidential.cmd", "confidential.bat", "missing", "cwd", "modules", "parent",
])
def test_bad_explicit_interpreter_never_uses_uv_or_a_shell(installed, value):
    if value in ("cwd", "modules") or value.endswith((".cmd", ".bat")):
        folder = installed.project if value == "cwd" else installed.prefix
        if value == "modules":
            folder /= "node_modules"
        (folder / "bin").mkdir(parents=True, exist_ok=True)
        (folder / "pyvenv.cfg").touch()
        name = installed.python.name if value in ("cwd", "modules") else value
        value = folder / "bin" / name
        value.write_bytes(b"inert")
        value.chmod(0o755)
        if os.name == "nt" and "node_modules" in value.parts:
            value = value.as_posix()
    elif value == "missing":
        value = installed.prefix / "confidential" / installed.python.name
    elif value == "parent":
        value = installed.prefix / ".." / installed.prefix.name / installed.python.parent.name / installed.python.name
    result = installed.run("ci", value=value)
    assert result.returncode == 4 and "DEPREACH_PYTHON" in result.stderr and not result.stdout
    assert "confidential" not in result.stderr and str(installed.project) not in result.stderr
    assert not installed.calls.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX interpreter symlinks")
@pytest.mark.parametrize("target", ["project", "modules"])
def test_linked_interpreter_target_must_be_outside_the_checkout_and_node_modules(installed, target):
    folder = installed.project if target == "project" else installed.prefix / "node_modules"
    folder.mkdir(exist_ok=True)
    file = folder / "python"
    file.write_bytes(b"inert")
    file.chmod(0o755)
    link = installed.python.parent / "python3.99"
    link.symlink_to(file)
    result = installed.run(value=link)
    assert result.returncode == 4 and not installed.calls.exists()
