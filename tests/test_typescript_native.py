"""Compare Node 24 type stripping with static call paths on authored fixtures only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

from tests.test_node_resolution import Fixture, write


_NODE = Path(os.environ.get("DEPREACH_TYPESCRIPT_NODE_BINARY", ""))
pytestmark = pytest.mark.skipif(not _NODE.is_absolute(), reason="requires explicitly provisioned Node 24")
_VALUE = "π 🟢"
_PREFIX = f"const label: string = '{_VALUE}'; "
_FORWARD = "function forward(value: string): void { sink(value); }"
_IMPORT = "import { sink } from 'dep';"
_REQUIRE = "const { sink } = require('dep');"
_SINK = "function sink(value) { console.log(value); }"


def _fixture(root, kind, entry, code, *, dep_file="index.js", bridge=None):
    fixture = Fixture(root, package={"type": kind})
    module = "export " + _SINK if kind == "module" else _SINK + "\nmodule.exports = {sink};"
    if dep_file == "index.ts":
        module = "export function sink(value: string): void { console.log(value); }"
    fixture.package("node_modules/dep", manifest={"type": kind, "main": dep_file}, files={dep_file: module})
    if bridge:
        write(root / "bridge.mts", bridge)
    write(root / entry, code)
    return fixture


def _node(tmp_path, kind, entry, code, **options):
    # This copy contains only the strings in this file. Never execute a scan
    # directory, a downloaded archive or a script supplied by a project.
    root = tmp_path / "oracle"
    _fixture(root, kind, entry, code, **options)
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "SYSTEMDRIVE") if k in os.environ}
    version = subprocess.run([_NODE, "--version"], env=env, cwd=root, capture_output=True,
                             stdin=subprocess.DEVNULL, check=True, timeout=10)
    assert version.stdout.startswith(b"v24.")
    return subprocess.run([_NODE, "--no-global-search-paths", entry], env=env, cwd=root,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=15)


def _paths(tmp_path, kind, entry, code, **options):
    from scripts.node_imports import audit_node_imports

    fixture = _fixture(tmp_path / "scan", kind, entry, code, **options)
    inventory = {"root": str(fixture.root), "project_name": "fixture-app", "instances": fixture.instances}
    output = tmp_path / "report"
    audit_node_imports(inventory, {"sources": fixture.sources, "complete": True}, output,
                       entry_files=[entry], typescript="node24-strip")
    report = json.loads((output / "symbols/entrypoints.json").read_text(encoding="utf-8"))
    assert report["status"] == "unsupported" and report["is_reachable"] is None
    assert report["target_is_runtime_proven"] is False
    return report, [p["steps"] for p in report["paths"] if p["steps"][-1]["target"]["instance"] == "node_modules/dep"]


@pytest.mark.parametrize("entry,kind", [
    ("main.mts", "module"), ("main.cts", "commonjs"), ("main.ts", "module"), ("main.ts", "commonjs"),
])
@pytest.mark.parametrize("forward", [True, False])
def test_native_typescript_calls_preserve_original_utf8_spans(tmp_path, entry, kind, forward):
    prelude = _IMPORT if kind == "module" else _REQUIRE
    call = "forward(label)" if forward else "sink(label)"
    code = prelude + "\r\n" + (_FORWARD + "\r\n" if forward else "") + _PREFIX + call + ";\r\n"
    observed = _node(tmp_path, kind, entry, code)
    assert observed.returncode == 0 and observed.stdout.decode().splitlines() == [_VALUE]
    report, paths = _paths(tmp_path, kind, entry, code)
    assert report["resolved"] == [entry]
    steps, = paths
    assert [s["target"]["qualified_name"] for s in steps] == (["forward", "sink"] if forward else ["sink"])
    assert steps[-1]["target"]["purl"] == "pkg:npm/dep@1.0.0"
    raw = code.encode()
    assert steps[0]["column"] == len(_PREFIX.encode())
    assert steps[0]["line"] == (3 if forward else 2)
    assert raw[steps[0]["start_byte"]:steps[0]["end_byte"]] == call.encode()
    assert all(s["caller"]["module_source_sha256"] == hashlib.sha256(raw).hexdigest() for s in steps)
    if forward:
        assert steps[0]["target"]["source_sha256"] == hashlib.sha256(_FORWARD.encode()).hexdigest()
        assert raw[steps[1]["start_byte"]:steps[1]["end_byte"]] == b"sink(value)"


def test_native_strip_types_across_first_party_modules(tmp_path):
    code = "import { forward } from './bridge.mts';\n" + _PREFIX + "forward(label);"
    bridge = (
        "import type { Foo as Input } from './absent.mts';\n"
        "interface Result { x: Input; }\n"
        f"{_IMPORT}\nexport {_FORWARD}"
    )
    observed = _node(tmp_path, "module", "main.mts", code, bridge=bridge)
    assert observed.returncode == 0 and observed.stdout.decode().splitlines() == [_VALUE]
    _, paths = _paths(tmp_path, "module", "main.mts", code, bridge=bridge)
    steps, = paths
    assert [s["caller"]["relative_file"] for s in steps] == ["main.mts", "bridge.mts"]
    assert steps[1]["caller"]["module_source_sha256"] == hashlib.sha256(bridge.encode()).hexdigest()


def test_native_node_modules_typescript_is_never_an_application_module(tmp_path):
    code = _IMPORT + "\n" + _PREFIX + "sink(label);"
    observed = _node(tmp_path, "module", "main.mts", code, dep_file="index.ts")
    assert observed.returncode != 0 and b"ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING" in observed.stderr
    report, paths = _paths(tmp_path, "module", "main.mts", code, dep_file="index.ts")
    assert report["reasons"] and not paths


@pytest.mark.parametrize("code", [
    "import type { Missing } from './absent.mts';\nconst n: number = 1;",
    _IMPORT + "\n" + _FORWARD,
    _IMPORT + "\nfunction local(): void { function sink(): void {} sink(); }\nlocal();",
])
def test_native_typescript_no_package_call(tmp_path, code):
    observed = _node(tmp_path, "module", "main.mts", code)
    assert observed.returncode == 0 and not observed.stdout
    report, paths = _paths(tmp_path, "module", "main.mts", code)
    assert report["resolved"] == ["main.mts"] and not paths


@pytest.mark.parametrize("entry,syntax,error", [
    ("main.mts", "enum Kind { Start }", b"ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX"),
    ("main.mts", "class Item { constructor(public name: string) {} }", b"ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX"),
    # Both tree-sitter grammars can accept the remaining code after type erasure.
    # Node rejects the original module before any of its calls run.
    ("main.mts", "interface number { x: string; }", b"ERR_INVALID_TYPESCRIPT_SYNTAX"),
    ("main.mts", "import type new from 'dep';", b"ERR_INVALID_TYPESCRIPT_SYNTAX"),
    ("main.mts", "import type * as new from 'dep';", b"ERR_INVALID_TYPESCRIPT_SYNTAX"),
    ("main.mts", "import type { Foo as new } from 'dep';", b"ERR_INVALID_TYPESCRIPT_SYNTAX"),
    ("main.mts", "const x: number = -1 ** 2;", b"ERR_INVALID_TYPESCRIPT_SYNTAX"),
    ("main.mts", "let []: number[];", b"ERR_INVALID_TYPESCRIPT_SYNTAX"),
    ("main.mts", "const o = { get x(a: number) { return 1; } };", b"ERR_INVALID_TYPESCRIPT_SYNTAX"),
    ("main.tsx", "const value: number = 42;", b"ERR_UNKNOWN_FILE_EXTENSION"),
])
def test_native_strip_only_rejections_cannot_create_witnesses(tmp_path, entry, syntax, error):
    from scripts.typescript_strip import project

    code = _IMPORT + "\n" + syntax + "\nsink(1);"
    observed = _node(tmp_path, "module", entry, code)
    assert observed.returncode != 0 and error in observed.stderr and not observed.stdout
    with pytest.raises(ValueError):
        project(tmp_path / entry, code.encode())
    report, paths = _paths(tmp_path, "module", entry, code)
    assert report["reasons"] and not paths
