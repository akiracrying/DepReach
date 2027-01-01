import json
from pathlib import Path
import subprocess
import sys

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from scripts import express_entries as api


JS = '''const express = require("express");
const app = express();
function list(req, res) { res.end(); }
app.get("/items", list);
'''
TS = '''import makeApp from "express";
const api = makeApp();
export async function submit(req: Request, res: Response) {}
api.post("/items/:id", submit);
'''


def _scan(root, text):
    (root / "api.js").write_text(text, encoding="utf-8")
    return api.discover(root, "api.js", "app")


@pytest.mark.parametrize("filename,app,source,verb,route,handler", [
    ("api.js", "app", JS, "GET", "/items", "list"),
    ("api.ts", "api", TS, "POST", "/items/:id", "submit"),
])
def test_module_cli_offline(tmp_path, filename, app, source, verb, route, handler):
    sentinel = tmp_path / "executed"
    source += "require('fs').writeFileSync(" + json.dumps(str(sentinel)) + ", 'bad');\n"
    (tmp_path / filename).write_text(source, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-B", "-m", "scripts.express_entries", str(tmp_path),
         "--source", filename, "--app", app],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, (result.stderr, result.stdout)
    assert not sentinel.exists() and str(tmp_path) not in result.stdout
    report = json.loads(result.stdout)
    assert report["status"] == "candidates" and report["runtime_proven"] is False
    assert report["entries"] == [dict(verb=verb, route=route, handler=handler,
                                      registration_line=4, definition_line=3)]
    assert not report["reasons"] and report["limitations"]


@pytest.mark.parametrize("change", [
    "app = fake;", "express = other;", "require = fake;", "function require() {}",
    "list = other;", "(list) = other;", "function list() {}", "app.get = fake;", "const alias = app; alias.get = fake;",
    "if (flag) { function list() {} }", "eval('list = other');",
])
def test_ambiguous_names_are_withheld(tmp_path, change):
    result = _scan(tmp_path, JS + change)
    assert result["status"] == "unknown" and result["reasons"] and not result["entries"]


@pytest.mark.parametrize("statement,reason", [
    ("app.post(path, list);", "unsupported_route"),
    ("app.get('/x', () => {});", "unsupported_callback"),
    ("app.get('/x', auth, list);", "unsupported_callback"),
    ("app.get('/x', missing);", "unsupported_callback"),
    ("if (flag) app.get('/x', list);", "unsupported_registration"),
    ("function setup(list) { app.get('/x', list); }", "unsupported_registration"),
])
def test_partial_results_exit_three(tmp_path, statement, reason, capsys):
    report = _scan(tmp_path, JS + statement)
    assert report["status"] == "partial" and report["reasons"] == [reason]
    assert [row["route"] for row in report["entries"]] == ["/items"]
    assert api.main([str(tmp_path), "--source", "api.js", "--app", "app"]) == 3
    assert json.loads(capsys.readouterr().out) == report


def test_direct_require_and_duplicate_route(tmp_path):
    source = "const app = require('express')();\nfunction show() {}\n"
    report = _scan(tmp_path, source + "app.get('/a', show); app.get('/a', show); app.delete('/a', show);")
    assert report["reasons"] == ["ambiguous_route"]
    assert [row["verb"] for row in report["entries"]] == ["DELETE"]


def test_unsupported_sources_and_limits(tmp_path):
    for text in [JS.replace('"express"', '"other"'), JS + "function broken(", JS + " " * 262144,
                 JS + "".join(f"app.get('/{i}', list);\n" for i in range(512))]:
        assert _scan(tmp_path, text)["status"] == "unknown"
    for path in ["../api.js", "node_modules/api.js", "absent.ts", "api.d.ts", str(tmp_path / "api.js")]:
        assert not api.discover(tmp_path, path, "app")["entries"]


def test_type_only_import_and_shadowed_app(tmp_path):
    (tmp_path / "api.ts").write_text(TS.replace("import makeApp", "import type makeApp"))
    assert not api.discover(tmp_path, "api.ts", "api")["entries"]
    result = _scan(tmp_path, JS.split("app.get")[0] + "function setup(app) { app.get('/x', list); }")
    assert result["status"] == "unknown" and not result["entries"]


def test_parser_failure_has_fixed_diagnostic(tmp_path, monkeypatch):
    def unavailable(*args):
        raise RuntimeError("private path")

    monkeypatch.setattr(api, "parse_javascript", unavailable)
    assert _scan(tmp_path, JS)["reasons"] == ["parser_unavailable"]


@pytest.mark.parametrize("source", [
    TS.replace("api.post(", "api.post?.("),
    TS + "namespace submit {}",
    TS + "enum submit {item}",
])
def test_unsupported_ts_registration_and_value_bindings(tmp_path, source):
    (tmp_path / "api.ts").write_text(source)
    assert not api.discover(tmp_path, "api.ts", "api")["entries"]


def test_unsupported_callback_still_competes_for_same_route(tmp_path):
    report = _scan(tmp_path, JS + "app.get('/items', () => {});")
    assert report["status"] == "unknown" and not report["entries"]
    assert report["reasons"] == ["ambiguous_route", "unsupported_callback"]


@pytest.mark.parametrize("filename,app,source,handler", [
    ("api.js", "app", JS, "list"),
    ("api.ts", "api", TS, "submit"),
])
@pytest.mark.parametrize("callee,direct", [
    ("(eval)", True),
    ("(eval /* note */)", True),
    ("(/* before */ (eval) // after\n)", True),
    ("(0, eval /* note */)", False),
])
def test_comments_preserve_eval_binding_semantics(tmp_path, filename, app, source, handler, callee, direct):
    setup, registration = source.rstrip().rsplit("\n", 1)
    call = f'{callee}("{handler} = replacement");'
    (tmp_path / filename).write_text(f"{setup}\n{call}\n{registration}\n", encoding="utf-8")
    report = api.discover(tmp_path, filename, app)
    if direct:
        assert report["status"] == "unknown" and report["reasons"] == ["ambiguous_binding"]
        assert not report["entries"]
    else:
        assert report["status"] == "candidates"
        assert [row["handler"] for row in report["entries"]] == [handler]


CHAIN_JS = '''const express = require("express");
const app = express();
function submit() { validate(); }
function validate() { parse(); }
function parse() {}
app.post("/items", submit);
app.put("/items", submit);
'''
CHAIN_TS = '''import express from "express";
const app = express();
export async function submit(req: Request) { validate(req); }
function validate(req: Request) { parse(req); }
function parse(req: Request) {}
app.post("/items", submit);
app.put("/items", submit);
'''


def _path_cli(root, text, *, filename="api.js", handler="submit", target="parse", code=3):
    (root / filename).write_text(text, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-B", "-m", "scripts.express_entries", str(root), "--source", filename,
         "--app", "app", "--handler", handler, "--target", target],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == code, (result.stderr, result.stdout)
    assert not result.stderr and str(root) not in result.stdout
    return json.loads(result.stdout)


@pytest.mark.parametrize("filename,source", [("api.js", CHAIN_JS), ("api.ts", CHAIN_TS)])
def test_cli_reviews_one_registered_definition_for_two_routes(tmp_path, filename, source):
    report = _path_cli(tmp_path, source + "throw Error('never run');", filename=filename, code=0)
    review = report["path_review"]
    assert report["status"] == "candidates" and review["status"] == "path_found"
    assert review["runtime_proven"] is False and review["routes"] == report["entries"]
    assert [(row["verb"], row["route"]) for row in review["routes"]] == [("POST", "/items"), ("PUT", "/items")]
    assert [row["name"] for row in review["path"]] == ["submit", "validate", "parse"]
    assert [row["line"] for row in review["calls"]] == [3, 4]
    raw = (tmp_path / filename).read_bytes()
    assert review["path"][0]["start_byte"] == raw.index(b"async" if filename == "api.ts" else b"function submit")


@pytest.mark.parametrize("source,handler,reason", [
    (CHAIN_JS + "function spare() { parse(); }", "spare", "handler_not_discovered"),
    (CHAIN_JS + "submit = other;", "submit", "handler_not_discovered"),
    (CHAIN_JS.replace("submit()", "submit(validate)"), "submit", "shadowed_call"),
    (CHAIN_JS.replace("validate();", "register(validate);"), "submit", "no_direct_path_observed"),
])
def test_cli_uncertain_selection_never_produces_a_negative_verdict(tmp_path, source, handler, reason):
    report = _path_cli(tmp_path, source, handler=handler)
    review = report["path_review"]
    assert review["status"] == "unknown" and reason in review["reasons"]
    assert not review["path"] and not review["calls"]
    if reason == "handler_not_discovered":
        assert not review["routes"]


def test_partial_discovery_preserves_path_but_exits_three(tmp_path):
    report = _path_cli(tmp_path, CHAIN_JS + "app.get(path, submit);")
    assert report["status"] == "partial" and report["reasons"] == ["unsupported_route"]
    assert report["path_review"]["status"] == "path_found"


def test_same_line_selection_reuses_one_capture_and_parse(tmp_path, monkeypatch):
    from unittest.mock import Mock

    source = CHAIN_JS.replace("function submit", "/* \u96ea */ function spare() {} function submit")
    (tmp_path / "api.js").write_text(source, encoding="utf-8")
    plain = api.discover(tmp_path, "api.js", "app")
    assert "path_review" not in plain
    for name in ("_config", "parse_javascript", "JavaScriptBindings", "trace_path"):
        monkeypatch.setattr(api, name, Mock(wraps=getattr(api, name)))
    report = api.discover(tmp_path, "api.js", "app", handler="submit", target="parse")
    for name in ("_config", "parse_javascript", "JavaScriptBindings", "trace_path"):
        getattr(api, name).assert_called_once()
    assert report["entries"] == plain["entries"]
    raw = (tmp_path / "api.js").read_bytes()
    assert report["path_review"]["path"][0]["start_byte"] == raw.index(b"function submit")
    assert api.trace_path.call_args.args[0].syntax.raw == raw


@pytest.mark.parametrize("selectors", [
    ["--target", "parse"], ["--handler", "submit"],
    ["--handler", "submit", "--handler", "other", "--target", "parse"],
    ["--handler", "submit", "--target", "parse", "--target", "other"],
])
def test_path_selectors_must_be_paired_once(tmp_path, selectors):
    with pytest.raises(SystemExit) as exc:
        api.main([str(tmp_path), "--source", "api.js", "--app", "app", *selectors])
    assert exc.value.code == 2
