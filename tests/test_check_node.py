"""Use only authored, dependency-free projects in temporary directories."""
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


_CHECKER = Path(__file__).resolve().parents[1] / "scripts" / "check_node.cjs"
_ENV = {key: os.environ[key] for key in ("SystemRoot", "TMP", "TEMP") if key in os.environ}
_HARNESS = """
process.exitCode = 1;
const {check} = require(process.argv[2]);
check(process.cwd()).then(result => {
  process.stdout.write(JSON.stringify(result) + '\\n');
  process.exitCode = 0;
}).catch(() => { process.exitCode = 1; });
"""
_PASS = "require('node:test')('works', () => {});"


@pytest.fixture(scope="module")
def node():
    executable = shutil.which("node")
    if not executable:
        pytest.skip("Node is not installed")
    version = subprocess.run([executable, "--version"], env=_ENV, capture_output=True, timeout=10, check=True)
    if version.stdout.strip() != b"v24.22.3":
        pytest.skip("The pinned test event contract requires Node 24.22.3")
    return executable


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "package.json").write_text('{"name":"demo","scripts":{"test":"must-not-run"}}', encoding="utf-8")
    return root


def _file(root, name, content):
    path = root / name
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(content, encoding="utf-8")


def _run(node, root, *, direct=False):
    # Keep the launcher outside the project. Even node -e uses the working
    # directory's package configuration before the checker can validate it.
    harness = root.parent / "launcher.cjs"
    harness.write_text(_HARNESS, encoding="utf-8")
    args = [node, str(_CHECKER)] if direct else [node, str(harness), str(_CHECKER)]
    return subprocess.run(args, cwd=root, env=_ENV, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=20)


def _receipt(node, root, ids):
    result = _run(node, root)
    assert result.returncode == 0 and result.stderr == b""
    encoded = sorted(json.dumps(parts, ensure_ascii=False, separators=(",", ":")) for parts in ids)
    raw = ("[" + ",".join(encoded) + "]").encode()
    expected = {"tests": len(ids), "suite_sha256": hashlib.sha256(raw).hexdigest()}
    assert result.stdout == json.dumps(expected, separators=(",", ":")).encode() + b"\n"
    return expected["suite_sha256"]


def _blocked(result):
    assert result.returncode == 1
    assert result.stdout == result.stderr == b""


def test_entrypoint_refuses_host_even_with_valid_tests(node, project):
    _file(project, "a.test.cjs", _PASS)
    _blocked(_run(node, project, direct=True))


def test_nested_suites_subtests_and_entry_files_have_unambiguous_names(node, project):
    _file(project, "test/one.js", """
        const {describe, it} = require('node:test');
        describe('outer.inner', () => it('works', () => {}));
        describe('outer', () => describe('inner', () => it('works', () => {})));
        console.log('{"tests": 321}');
        console.error('private log');
    """)
    _file(project, "src/other.test.mjs", """
        import {test} from 'node:test';
        test('works', async t => await t.test('вложенный', () => {}));
    """)
    _file(project, "one.test.cjs", _PASS)
    _file(project, "test/two.mjs", "import {it} from 'node:test'; it('works', () => {});")
    _file(project, "src/nested/basic.test.js", _PASS)
    _receipt(node, project, [
        ["test/one.js", "outer.inner", "works"], ["test/one.js", "outer", "inner", "works"],
        ["src/other.test.mjs", "works"], ["src/other.test.mjs", "works", "вложенный"],
        ["one.test.cjs", "works"], ["test/two.mjs", "works"], ["src/nested/basic.test.js", "works"],
    ])


def test_mixed_node24_discovery_and_native_type_stripping(node, project):
    typed = "const name: string = 'works'; test(name, () => {});"
    files = {
        "test.js": _PASS,
        "src/test-client.mjs": "import test from 'node:test'; test('works', () => {});",
        "src/a.b.test.cjs": _PASS,
        "src/client-test.ts": "const test = require('node:test');" + typed,
        "client_test.cts": "const test = require('node:test');" + typed,
        "pkg/test/subdir/helper.mts": "import test from 'node:test';" + typed,
        "test/data/helper.js": _PASS,
        "src/test/helper.js": _PASS,
    }
    for name, body in files.items():
        _file(project, name, body)
    for name in ["tests/example.js", "other/Test/helper.js", "test.spec.cjs", "test_user.ts", "contest.js",
                 "test/other.tsx", "test/other.jsx", "sample.test.d.ts", "sample.test.JS", "other.Test.js",
                 "node_modules/demo/bad.test.js", ".cache/hidden.test.js", "test/.hidden.ts",
                 "src/test/.data/helper.js", "test/node_modules/demo/index.mts"]:
        _file(project, name, "throw new Error('not a test entry');")
    _receipt(node, project, [[name, "works"] for name in files])


@pytest.mark.parametrize("name, body", [
    ("pkg/test/deep/broken.js", "require('node:test')('broken', () => { throw Error('private'); });"),
    ("test/data/helper.cjs", "module.exports = {};"),
    ("src/test-child.ts", "const value: number = 1;"),
    ("client_test.cts", "enum Mode { Busy } " + _PASS),
])
def test_additional_discovered_entry_must_have_real_passing_tests(node, project, name, body):
    _file(project, "a.test.js", _PASS)
    _file(project, name, body)
    _blocked(_run(node, project))


def test_fingerprint_is_stable_across_order_and_line_changes_but_tracks_rename(node, project):
    _file(project, "package.json", '{"type":"module"}')

    def run(names, suite):
        body = "".join(f"it('{name}', () => {{}});\n" for name in names)
        code = f"import {{describe,it}} from 'node:test';describe('{suite}',{{concurrency:true}},()=>{{{body}}});"
        _file(project, "a.test.js", code)
        return _receipt(node, project, [["a.test.js", suite, name] for name in names])

    assert run(["a", "b"], "same") == run(["b", "a"], "same") != run(["b", "a"], "renamed")


@pytest.mark.parametrize("source", [
    "",
    "console.log('fake successful output');",
    "process.exit(0);",
    "test('hidden', () => process.exit(0));",
    "throw new Error('private failure');",
    "test('bad', () => { throw new Error('not logged'); });",
    "test('async', async () => { throw new Error('failed'); });",
    "test('ok', () => {}); process.exitCode = 1;",
    "test.skip('skipped', () => {});",
    "test.todo('unfinished');",
    "test('works', t => t.skip('reason'));",
    "test('works', t => t.todo('reason'));",
    "describe('empty', () => {}); test('ok', () => {});",
    "describe('suite', () => { test('same', () => {}); test('same', () => {}); });",
    "describe('same', () => test('a',()=>{})); describe('same', () => test('b',()=>{}));",
    "test('timeout', {timeout: 5}, () => new Promise(done => setTimeout(done, 100)));",
    "test('ok', () => {}); test.after(() => {throw Error('hook');});",
])
def test_invalid_file_blocks_receipt_even_with_other_passing_files(node, project, source):
    _file(project, "a.test.js", _PASS)
    _file(project, "b.test.js", "const {test,describe} = require('node:test');" + source)
    _blocked(_run(node, project))


@pytest.mark.parametrize("manifest", [None, "{", "[]", "null", '{"type":null}', '{"type":"guess"}'])
def test_package_metadata_is_required_before_running_any_file(node, project, manifest):
    if manifest is None:
        (project / "package.json").unlink()
    else:
        _file(project, "package.json", manifest)
    _file(project, "a.test.js", "require('node:fs').writeFileSync('ran', '1');" + _PASS)
    _blocked(_run(node, project))
    assert not (project / "ran").exists()


def test_no_recognized_files_does_not_trigger_nodes_default_discovery(node, project):
    _file(project, "test.spec.cjs", _PASS)
    _file(project, "node_modules/demo/a.test.js", _PASS)
    _blocked(_run(node, project))


def test_tests_must_be_registered_in_the_entry_file(node, project):
    _file(project, "src/helper.js", _PASS)
    _file(project, "a.test.js", "require('./src/helper.js');")
    _blocked(_run(node, project))
