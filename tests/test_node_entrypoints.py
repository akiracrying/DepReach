import hashlib
import json

import pytest

from scripts import node_entrypoints
from scripts.node_entrypoints import entrypoint_report, validate_entry_files
from tests.test_node_resolution import Fixture, write


@pytest.mark.parametrize("name", [
    "", ".", "..", "src//main.cjs", "./../app.js", "main.js/", "/main.js",
    "C:/main.js", "a\\main.js", "a/main.js:stream", "a/../main.js",
    "node_modules/lib/index.js", "vendor/Node_Modules/a.js", "bad\x00file",
    "bad\nfile", "я" * 257, None, 123,
])
def test_entry_keys_cannot_select_external_paths_or_dependencies(name):
    with pytest.raises(ValueError):
        validate_entry_files([name])


def test_entry_keys_are_explicit_sorted_unique_and_bounded():
    assert validate_entry_files(["./z.js", "src/app.js", "z.js"]) == ["src/app.js", "z.js"]
    assert validate_entry_files([]) == []
    with pytest.raises(ValueError):
        validate_entry_files(["a.js"] * 33)
    with pytest.raises(ValueError):
        validate_entry_files("a.js")


def engine_for(fixture):
    # Reuse the production syntax, bindings, value lowering and resolver. These
    # fixtures are bytes only, including files that would throw when executed.
    from tests.test_node_symbols import analyze
    return analyze(fixture)


def report_for(fixture, *files, complete=True):
    report = entrypoint_report(engine_for(fixture), files, complete=complete)
    assert report["status"] == "unsupported"
    assert report["is_reachable"] is None
    assert report["entrypoint_reachable"] is None
    assert report["vulnerability_reachable"] is None
    assert report["target_is_runtime_proven"] is False
    assert report["counts"]["paths"] == len(report["paths"])
    assert json.loads(json.dumps(report)) == report
    return report


def names(report):
    return [[step["target"]["qualified_name"] for step in path["steps"]] for path in report["paths"]]


def test_commonjs_paths_keep_nested_installation_and_exact_caller(tmp_path):
    f = Fixture(tmp_path)
    outer, inner = "node_modules/outer", "node_modules/outer/node_modules/inner"
    f.package(outer, name="outer", files={"index.js": """
        const inner = require('inner');
        function unused(){ inner.other(); }
        function start(){ inner.end(); }
        module.exports = {start,unused};
    """})
    nested = "function end(secretArgument){} function other(){} module.exports = {end, other};"
    f.package(inner, name="inner", files={"index.js": nested})
    # Same PURL, relative file and symbol, but a separate installation.
    f.package("node_modules/inner", name="inner", files={"index.js": nested})
    write(tmp_path / "main.cjs", """
        const outer = require('outer');
        const inner = require('inner');
        outer.start(); inner.end('secretValue');
    """)
    report = report_for(f, "main.cjs")
    assert not report["reasons"] and not report["truncated"]
    assert names(report) == [["start"], ["end"], ["start", "end"]]
    top, leaf = report["paths"][-1]["steps"]
    assert top["caller"]["symbol"] == "<module>"
    assert top["target"]["instance"] == leaf["caller"]["instance"] == outer
    assert top["target"]["symbol"] == leaf["caller"]["symbol"]
    assert top["target"]["module_source_sha256"] == leaf["caller"]["module_source_sha256"]
    assert leaf["target"]["instance"] == inner
    assert leaf["target"]["relative_file"] == "index.js"
    assert leaf["target"]["module_source_sha256"] == hashlib.sha256(nested.encode()).hexdigest()
    direct = report["paths"][1]["steps"][0]["target"]
    assert direct["instance"] == "node_modules/inner"
    assert direct["purl"] == leaf["target"]["purl"] == "pkg:npm/inner@1.0.0"
    assert "secret" not in json.dumps(report)


def test_esm_reexport_and_two_modules_reached_from_selected_file_only(tmp_path):
    f = Fixture(tmp_path)
    f.package("node_modules/outer", name="outer", manifest={"type": "module"}, files={
        "index.js": "export {route as handle} from './impl.js';",
        "impl.js": "import {run} from 'inner'; export function route(){run()}",
    })
    f.package("node_modules/inner", name="inner", manifest={"type": "module"}, files={
        "index.js": "export function run(){}; function surprise(){}; surprise();",
    })
    write(tmp_path / "main.mjs", "import {handle as go} from 'outer'; function boot(){ go(); } boot();")
    write(tmp_path / "other.mjs", "import {handle} from 'outer'; handle();")
    report = report_for(f, "main.mjs")
    assert names(report) == [["boot"], ["boot", "route"], ["boot", "route", "run"]]
    assert report["paths"][1]["steps"][-1]["target"]["relative_file"] == "impl.js"
    assert all(path["entry"] == "main.mjs" for path in report["paths"])
    both = report_for(f, "other.mjs", "main.mjs")
    assert both["resolved"] == ["main.mjs", "other.mjs"]
    assert {p["entry"] for p in both["paths"] if p["steps"][-1]["target"]["qualified_name"] == "run"} == {
        "main.mjs", "other.mjs",
    }


@pytest.mark.parametrize(("file", "source"), [
    ("main.cjs", "const dep = require('dep');"),
    ("main.cjs", "const dep = require('dep'); function never(){ dep.run(); }"),
    ("main.cjs", "const dep = require('dep'); process.nextTick(() => dep.run());"),
    ("main.mjs", "import dep from 'dep';"),
    ("main.mjs", "import dep from 'dep'; export function never(){ dep.run(); }"),
])
def test_import_and_uninvoked_functions_do_not_enter_a_body(tmp_path, file, source):
    f = Fixture(tmp_path)
    f.package("node_modules/dep", files={
        "index.js": "function run(){}; function onLoad(){}; onLoad(); module.exports = {run};",
    })
    write(tmp_path / file, source)
    assert report_for(f, file)["paths"] == []


@pytest.mark.parametrize(("source", "expected", "reason"), [
    ("function f(require){require('dep').run();} f();", [["f"]], "lexical_require_declaration"),
    ("const dep=require('dep'); dep[key]();", [], "computed_property_value_not_modeled"),
    ("const f=require('dep').run; let go=f; go=other; go();", [], "binding_may_be_reassigned"),
    ("const dep=require('dep'); function* g(){dep.run();} g();", [], "generator_resumption_not_modeled"),
    ("function accept(cb){cb();} const {run}=require('dep'); accept(run);",
     [["accept"]], "declaration_value_not_modeled"),
    ("const dep=require('dep'); class Never { field = dep.run(); }",
     [], "instance_field_initialization_not_modeled"),
])
def test_unmodeled_operations_stop_at_the_actual_caller(tmp_path, source, expected, reason):
    f = Fixture(tmp_path)
    f.package("node_modules/dep", files={"index.js": "function run(){} module.exports={run};"})
    write(tmp_path / "main.cjs", source)
    report = report_for(f, "main.cjs")
    assert names(report) == expected
    assert reason in report["reasons"]


def test_static_initializer_and_ordinary_constructor_are_distinct(tmp_path):
    f = Fixture(tmp_path)
    write(tmp_path / "main.cjs", """
        function now(){} function later(){} function initialize(){}
        class X { static x = now(); y = [later()]; }
        function Box(){initialize()} new Box();
    """)
    report = report_for(f, "main.cjs")
    assert names(report) == [["now"], ["Box"], ["Box", "initialize"]]
    assert report["paths"][1]["steps"][0]["invocation_semantics"] == "constructor_call"
    assert "instance_field_initialization_not_modeled" in report["reasons"]


def test_ts_source_is_not_the_emitted_js_and_missing_entry_stays_unknown(tmp_path):
    f = Fixture(tmp_path)
    write(tmp_path / "src/main.ts", "function src(x: number){} src(1);")
    write(tmp_path / "dist/main.cjs", "function emitted(){} emitted();")
    report = report_for(f, "src/main.ts", "missing.js")
    assert not report["resolved"] and not report["paths"]
    assert "compiler_or_typescript_runtime_profile_not_modeled" in report["reasons"]
    assert "entry_file_outside_symbol_scope" in report["reasons"]
    output = report_for(f, "./dist/main.cjs", complete=False)
    assert names(output) == [["emitted"]]
    assert output["reasons"] == ["upstream_module_audit_incomplete"]


def test_bad_parse_gives_no_candidate_and_empty_selection_does_not_infer_defaults(tmp_path):
    f = Fixture(tmp_path)
    write(tmp_path / "main.js", "function ok(){}; ok(); if (")
    bad = report_for(f, "main.js")
    assert not bad["paths"] and not bad["resolved"]
    assert "importer_syntax_or_binding_incomplete" in bad["reasons"]
    assert report_for(f)["reasons"] == ["no_entry_files"]


def test_recursive_calls_terminate_and_shortest_witness_wins(tmp_path):
    f = Fixture(tmp_path)
    write(tmp_path / "main.cjs", "function start(){end()} function end(){start()} start(); end();")
    engine = engine_for(f)
    report = entrypoint_report(engine, ["main.cjs"])
    assert names(report) == [["start"], ["end"]]
    assert report["counts"]["repeated_targets"] == 2
    assert report["counts"]["visited"] == 3
    assert not report["truncated"]
    assert report == entrypoint_report(engine, ["main.cjs", "main.cjs"])


@pytest.mark.parametrize(("limit", "reason", "paths"), [
    ("MAX_DEPTH", "entrypoint_depth_limit", 1),
    ("MAX_PATHS", "entrypoint_path_count_limit", 1),
    ("MAX_EXAMINED_CALLS", "entrypoint_call_count_limit", 1),
    ("MAX_INDEXED_CALLS", "entrypoint_call_index_limit", 0),
    ("MAX_PATH_BYTES", "entrypoint_path_byte_limit", 0),
])
def test_resource_limits_are_visible_and_keep_partial_witnesses(tmp_path, monkeypatch, limit, reason, paths):
    f = Fixture(tmp_path)
    write(tmp_path / "main.cjs", "function start(){end()} function end(){} start();")
    monkeypatch.setattr(node_entrypoints, limit, 1)
    report = report_for(f, "main.cjs")
    assert report["truncated"] and reason in report["reasons"]
    assert len(report["paths"]) == paths


def test_excessive_identifiers_do_not_expand_the_evidence_report(tmp_path):
    f = Fixture(tmp_path)
    name = "x" * 20000
    write(tmp_path / "main.cjs", f"function {name}(){{}} {name}();")
    report = report_for(f, "main.cjs")
    assert report["truncated"] and report["reasons"] == ["entrypoint_step_text_limit"]
    assert len(json.dumps(report)) < 4096
