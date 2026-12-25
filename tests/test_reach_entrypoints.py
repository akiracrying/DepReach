"""Entry discovery over authored metadata and source bytes, without package execution."""
import os

import pytest

from scripts import python_reviewed, python_witness
from scripts.reach_entrypoints import discover, script_only_project
from tests.test_node_entrypoints import report_for
from tests.test_node_resolution import Fixture, write
from tests.test_python_witness import _BODY, _DIRECT, _LIB, _TARGET, _snapshot


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package execution or shell commands")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)


def _reject(root, ecosystem, code=None):
    with pytest.raises(ValueError) as error:
        discover(root, ecosystem)
    assert str(error.value) in {
        "entrypoint_missing", "entrypoint_invalid", "entrypoint_limit", "entrypoint_unsafe",
        "entrypoint_unsupported", "entrypoint_ambiguous",
    }
    if code:
        assert str(error.value) == "entrypoint_" + code


@pytest.mark.parametrize("manifest,path", [
    ({"main": "./src/start.cjs"}, "src/start.cjs"),
    ({"bin": "bin/tool.js"}, "bin/tool.js"),
    ({"bin": {"tool": "tool.mjs"}}, "tool.mjs"),
    ({"bin": {"tool": "./start.js"}, "main": "start.js"}, "start.js"),
    ({"scripts": {"test": "ignored"}}, "index.js"),
    ({}, "main.cjs"), ({}, "main.mjs"), ({}, "main.js"),
])
def test_npm_normalized_entry_point(tmp_path, manifest, path):
    write(tmp_path / "package.json", manifest)
    write(tmp_path / path, 'throw Error("Never run the project")')
    assert discover(tmp_path, "npm") == [path]


@pytest.mark.parametrize("called", [True, False])
def test_discovery_does_not_transfer_evidence_between_identical_copies(tmp_path, called):
    fixture = Fixture(tmp_path)
    nested = "node_modules/outer/node_modules/inner"
    fixture.package("node_modules/outer", name="outer", files={
        "index.js": "const lib = require('inner'); function start(){lib.run()} module.exports = {start};"
    })
    for name in (nested, "node_modules/inner"):
        fixture.package(name, name="inner", files={"index.js": "function run(){} module.exports = {run};"})
    program = "const outer = require('outer'); const inner = require('inner');"
    write(tmp_path / "main.cjs", program + (" outer.start();" if called else ""))
    report = report_for(fixture, *discover(tmp_path, "npm"))
    targets = [path["steps"][-1]["target"] for path in report["paths"]]
    assert [t["instance"] for t in targets if t["qualified_name"] == "run"] == ([nested] if called else [])
    assert not any(t["instance"] == "node_modules/inner" for t in targets)
    assert report["is_reachable"] is None and not report["target_is_runtime_proven"]


@pytest.mark.parametrize("declaration", [
    {"main": "src/../index.js"}, {"main": "..\\private.js"}, {"main": "/index.js"},
    {"main": "C:/index.js"}, {"main": "//share/index.js"}, {"main": "node_modules/tool/index.js"},
    {"main": "src/NUL.js"}, {"main": "file.js:stream"}, {"main": ".git/index.js"},
    {"main": "src//index.js"}, {"main": 1}, {"main": "./main.ts"}, {"main": "./MISSING.js"},
    {"bin": {}}, {"bin": {"one": "index.js", "two": "index.js"}}, {"bin": True},
    {"main": "index.js", "bin": "tool.js"}, {"scripts": {"start": "node run.js"}},
    {"module": "index.js"}, {"exports": "./index.js"}, {"type": "custom"},
    {"scripts": False}, {"main": "./\ud800.js"},
])
def test_unsupported_declarations_never_fall_back_to_index(tmp_path, declaration):
    write(tmp_path / "package.json", declaration)
    write(tmp_path / "index.js", "throw Error('default')")
    _reject(tmp_path, "npm")


def test_npm_ambiguous_and_missing_inputs(tmp_path):
    _reject(tmp_path, "npm", "missing")
    write(tmp_path / "package.json", {})
    _reject(tmp_path, "npm", "missing")
    write(tmp_path / "index.js", "")
    write(tmp_path / "main.cjs", "")
    _reject(tmp_path, "npm", "ambiguous")
    write(tmp_path / "package.json", {"main": "index.js"})
    assert discover(tmp_path, "npm") == ["index.js"]


@pytest.mark.parametrize("raw", [
    b'{"main":"index.js","main":"index.js"}', b'{"a":NaN}', b"{}" + b" " * (256 * 1024),
    b"[", b"[]", b"\xff", b"[" * 2000 + b"]" * 2000,
], ids=["duplicate", "nonfinite", "oversize", "malformed", "array", "encoding", "depth"])
def test_npm_config_limits(tmp_path, raw):
    (tmp_path / "package.json").write_bytes(raw)
    write(tmp_path / "index.js", "")
    _reject(tmp_path, "npm")


def _python(root, *, source="app.py", body=_DIRECT, config=None):
    write(root / "requirements.txt", "vision==1.2.3\n")
    write(root / source, body)
    if config is not None:
        write(root / "pyproject.toml", config)


@pytest.mark.parametrize("source,symbol,config", [
    ("app.py", "app.main", None),
    ("main.py", "main.main", None),
    ("src/app.py", "app.main", "[tool.pytest.ini_options]\n"),
    ("src/main.py", "main.main", None),
    ("src/package/cli.py", "package.cli.run_cli",
     '[project]\nname = "app-cli"\nversion = "1.0"\n[project.scripts]\napp = "package.cli:run_cli"'),
    ("cli.py", "cli.run_cli", '[project.scripts]\napp = "cli:run_cli"'),
])
@pytest.mark.parametrize("called", [True, False])
def test_inferred_python_candidate_reaches_only_directly_called_code(tmp_path, source, symbol, config, called):
    name = symbol.rpartition(".")[2]
    body = _DIRECT.replace("def main(", "def " + name + "(")
    if not called:
        body = body.replace("return run(1)", "return 1")
    _python(tmp_path, source=source, body=body, config=config)
    expected_script = bool(config and "project.scripts" in config)
    assert script_only_project(tmp_path) is expected_script
    entries = discover(tmp_path, "pypi")
    assert entries == [symbol]
    app = python_reviewed._capture(tmp_path, None)
    wheel = _snapshot({"vision/__init__.py": "", "vision/core.py": _BODY}, "wheel")
    paths, gaps = python_witness.analyze(app, {_LIB: wheel}, entries, [_TARGET])
    assert not gaps
    assert (_TARGET in paths) is called
    if called:
        path, = paths[_TARGET]
        assert path["entry"] == symbol
        assert path["steps"][0]["caller"]["relative_file"] == source


@pytest.mark.parametrize("source", [
    "def unrelated(): pass", "async def main(): pass", "def main(): yield 1", "def main(user): pass",
    "def main(*,user): pass", "@override\ndef main(): pass", "def main(): pass\nmain = 1",
    "def main(): pass\ndef main(): pass", "from demo import main",
    "def main(): pass\nif __name__ == '__main__': run()",
    "def main(): pass\nif __name__ == '__main__': main(); main()",
    "def main(): pass\nif __name__ == '__main__': pass",
    "def main(): pass\nif __name__ == '__main__': alias.main()",
    "if __name__ == '__main__': main()\ndef main(): pass",
    "def main(): pass\nif __name__ == '__main__': main()\nelse: pass",
    "def main(): pass\nif __name__ == '__main__': main()\nif __name__ == '__main__': main()",
    "def main(): pass\nif True: main()",
    "def main(): pass\nif enabled: value = 42",
    "# coding: private-codec\ndef main(): pass", "raise Exception('private')\ndef main(): pass", "def (",
])
def test_invalid_or_unmodeled_python_entry(tmp_path, source):
    _python(tmp_path, body=source)
    _reject(tmp_path, "pypi")


def test_python_fallback_requires_a_unique_conventional_script(tmp_path):
    _python(tmp_path, body="def main(): pass\nif __name__ == '__main__': main()")
    assert discover(tmp_path, "pypi") == ["app.main"]
    write(tmp_path / "main.py", _DIRECT)
    _reject(tmp_path, "pypi", "ambiguous")
    write(tmp_path / "pyproject.toml", '[project.scripts]\napp="app:main"')
    assert discover(tmp_path, "pypi") == ["app.main"]
    write(tmp_path / "src/app.py", _DIRECT)
    _reject(tmp_path, "pypi")


@pytest.mark.parametrize("data", [
    "invalid", "[project]", "[project.scripts]", '[project.scripts]\napp = "app.main"',
    '[project.scripts]\napp = "app:main"\nsecond = "app:main"',
    '[project.scripts]\napp = "app:main"\napp = "app:main"',
    '[project.scripts]\napp = 23', '[project.scripts]\napp = "app:main.extra"',
    '[project.scripts]\napp = "pkg/cli:main"', '[project.scripts]\napp = "app:main [extra]"',
    '[project.scripts]\napp = "app:class"', '[project]\nname = ""\nscripts.app="app:main"',
    '[project]\nversion = false\nscripts.app="app:main"', '[project]\nversion="bad"\nscripts.app="app:main"',
    '[project]\ndependencies=[]\nscripts.app="app:main"',
    '[project]\ndynamic=["version"]\nscripts.app="app:main"',
    '[project]\noptional-dependencies.test=[]\nscripts.app="app:main"',
    '[project.scripts]\napp="app:main"\n[build-system]\nrequires=[]',
    '[project.scripts]\napp="app:main"\n[tool.poetry]', '[tool.some_packager]\n',
    '[project.scripts]\napp="app:main"\n' + " " * (256 * 1024),
], ids=lambda data: data[:40])
def test_supplement_does_not_hide_unmodeled_inputs(tmp_path, data):
    _python(tmp_path, config=data)
    assert not script_only_project(tmp_path)
    _reject(tmp_path, "pypi")


def test_missing_python_files_do_not_seed_a_candidate(tmp_path):
    _reject(tmp_path, "pypi", "missing")
    write(tmp_path / "requirements.txt", "vision==1.2.3\n")
    _reject(tmp_path, "pypi", "missing")
    write(tmp_path / "pyproject.toml", '[project.scripts]\ncli="absent:main"')
    _reject(tmp_path, "pypi")
    _reject(tmp_path, "other", "unsupported")


def test_rediscovery_uses_current_declaration_and_source(tmp_path):
    _python(tmp_path, body="def main(): pass\ndef task(): pass")
    assert discover(tmp_path, "pypi") == ["app.main"]
    write(tmp_path / "pyproject.toml", '[project.scripts]\nlaunch = "app:task"')
    assert discover(tmp_path, "pypi") == ["app.task"]
    write(tmp_path / "app.py", "def main(): pass\ndef dead(): pass")
    _reject(tmp_path, "pypi", "unsupported")


def test_entrypoints_bound_reads_before_open_and_hide_private_diagnostics(tmp_path, monkeypatch):
    _python(tmp_path)
    write(tmp_path / "package.json", {"main": "index.cjs"})
    (tmp_path / "index.cjs").write_bytes(b"// private")
    monkeypatch.setattr("scripts.node_resolution.MAX_SOURCE_FILE_BYTES", 4)
    _reject(tmp_path, "npm", "limit")

    def too_large(*args):
        raise python_witness._Gap("private-source-input")

    monkeypatch.setattr(python_witness._Graph, "capture", too_large)
    _reject(tmp_path, "pypi", "unsupported")


@pytest.mark.parametrize("path", ["package.json", "main.cjs", "app.py", "pyproject.toml", "requirements.txt"])
@pytest.mark.parametrize("kind", ["hardlink", "symlink"])
def test_linked_inputs_are_not_accepted(tmp_path, path, kind):
    _python(tmp_path, config='[project.scripts]\ncli="app:main"')
    write(tmp_path / "package.json", {})
    write(tmp_path / "main.cjs", "")
    source = tmp_path / path
    target = tmp_path / "private-target"
    source.rename(target)
    try:
        if kind == "hardlink":
            os.link(target, source)
        else:
            source.symlink_to(target)
    except OSError:
        pytest.skip("Filesystem link support required")
    if path == "pyproject.toml":
        assert not script_only_project(tmp_path)
    _reject(tmp_path, "npm" if path in {"package.json", "main.cjs"} else "pypi")
