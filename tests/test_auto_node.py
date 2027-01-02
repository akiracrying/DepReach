"""Application call sites use authored bytes only. No package is loaded."""
import pytest

from scripts import auto_node

pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")


@pytest.mark.parametrize("file,source,symbol", [
    ("index.cjs", "const api = require('pkg');\napi.open();", "pkg.open"),
    ("index.js", "const {open: invoke} = require('pkg');\nfunction unused() { invoke(); }", "pkg.open"),
    ("main.js", "// No aliases\nrequire('pkg')();", "pkg"),
    ("main.js", "// Explicit property\nrequire('pkg/codec').open();", "pkg/codec.open"),
    ("app.mjs", "import {open as run} from 'pkg';\nrun(1);", "pkg.open"),
    ("app.js", "import api from 'pkg';\napi();", "pkg.default"),
    ("src/a.jsx", "import * as api from 'pkg';\nconst x = <p>{api.open()}</p>;", "pkg.open"),
    ("src/a.ts", "import { open as run } from 'pkg';\nfunction go(v: number): void { run(v) }", "pkg.open"),
    ("app.mts", "import * as api from 'pkg';\nnew api.Client();", "pkg.Client"),
    ("app.cts", "const api = require('pkg');\nfunction use(v: string) { api.open(v) }", "pkg.open"),
    ("ui/test.tsx", "import api from 'pkg';\nconst x = <p>{api.open()}</p>;", "pkg.default.open"),
])
def test_syntactic_package_calls(file, source, symbol):
    assert auto_node.analyze({file: source.encode()}) == (
        [{"package": "pkg", "symbol": symbol, "file": file, "line": 2}], [])


def test_scoped_name_preserves_unicode_alias_and_lexical_identity():
    source = """import {parse as δ} from '@team/pkg';
function local(δ) { δ() }
const a = δ;
a();
"""
    calls, gaps = auto_node.analyze({"src/世界.ts": source.encode()})
    assert calls == [{"package": "@team/pkg", "symbol": "@team/pkg.parse", "file": "src/世界.ts", "line": 4}]
    assert gaps == ["node_call_unresolved"]


@pytest.mark.parametrize("source", [
    "import api from 'pkg';",
    "const x = require('pkg'); x.open;",
    "require('pkg');",
    "import * as api from 'pkg'; const x = api.open;",
    """const x = "require('pkg').open()"; // require('pkg').open()""",
])
def test_import_alone_is_not_a_call(source):
    assert auto_node.analyze({"app.js": source.encode()})[0] == []


@pytest.mark.parametrize("source", [
    "function load(require) { require('pkg').open(); }",
    "require('pkg').open(); function require() {return {}}",
    "require('pkg').open(); require = other;",
    "require('pkg').open(); eval('replacement');",
    "import {open} from 'pkg'; function local(open) {open()}",
    "import api from 'pkg'; { const api = other; api.open(); }",
    "const p = require('pkg'); p.open = other; p.open();",
    "const p = require('pkg'); const q = require('pkg'); q.open = other; p.open();",
    "let p = require('pkg'); p = other; p();",
    "let p = require('pkg'); p[key]();",
    "let p = require('pkg'); with (other) { p(); }",
    "p(); const p = require('pkg');",
    "const {run = other} = require('pkg'); run();",
    "import * as ns from 'pkg'; ns();",
    "import {run} from 'pkg'; import {run} from 'other'; run()",
    "const x = require(name); x.open();",
    "import('pkg').then(x => x.open());",
    "const x = require('pkg'); x.open(); function () {",
])
def test_inconclusive_bindings(source):
    calls, gaps = auto_node.analyze({"app.js": source.encode()})
    assert not calls and gaps


@pytest.mark.parametrize("specifier", [
    "node:fs", "fs", "fs/promises", "assert/strict", "./pkg", "../pkg", "#alias", "/p", "pkg/../escape",
    "pkg/node_modules/other", "data:text/javascript,foo", "https://example.test/x", "@scope", "pkg%2Fname",
])
def test_skip_non_package_names(specifier):
    source = f"import x from '{specifier}'; x();"
    assert not auto_node.analyze({"a.ts": source.encode()})[0]


@pytest.mark.parametrize("path, source", [
    ("app.mjs", "require('pkg').open()"),
    ("app.cjs", "import x from 'pkg'; x()"),
    ("types.d.ts", "import * as api from 'pkg'; api.open()"),
    ("types.ts", "import type {run} from 'pkg'; run()"),
    ("types.ts", "import {type run} from 'pkg'; run()"),
    ("types.ts", "import * as x from 'pkg'; namespace A { export enum x {} x.open(); }"),
    ("types.ts", "import {run} from 'pkg'; { abstract class run {} run(); }"),
])
def test_unsupported_bindings_and_file_types(path, source):
    assert not auto_node.analyze({path: source.encode()})[0]


def test_limits_order_and_file_isolation():
    files = {"z.js": b"api.open();", "a.js": b"const api = require('pkg');\n" + b"api.open();\n" * 257}
    calls, gaps = auto_node.analyze(files)
    assert len(calls) == 256 and calls[-1]["line"] == 257
    assert gaps == ["node_call_limit", "node_call_unresolved"]
    assert auto_node.analyze({"z.js": files["z.js"], "a.js": b"const api = require('pkg');"})[0] == []
    assert auto_node.analyze({"deep.js": b"(" * 150 + b"require('pkg')()" + b")" * 150}) == (
        [], ["node_syntax_limit"])


def test_bad_file_preserves_other_sources():
    calls, gaps = auto_node.analyze({"b.js": b"require('pkg')()", "a.js": b"\xff"})
    assert [c["file"] for c in calls] == ["b.js"]
    assert gaps == ["node_source_invalid"]


def test_missing_parser(monkeypatch):
    def missing(*_):
        raise RuntimeError("no node extra")
    monkeypatch.setattr(auto_node, "parse_javascript", missing)
    assert auto_node.analyze({"app.js": b"require('pkg')()"}) == ([], ["node_parser_unavailable"])
