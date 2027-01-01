from pathlib import Path

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from scripts.express_paths import MAX_CALLS, MAX_DEPTH, trace_path
from scripts.javascript_bindings import JavaScriptBindings
from scripts.javascript_syntax import parse_javascript


JS = """function submit() { helper(); }
function helper() { parse(); }
function parse() {}
"""
TS = """export async function submit(req: Request) { helper(req); }
function helper(req: Request) { parse(req); }
function parse(req: Request) {}
"""


def _capture(text=JS, suffix="js"):
    return JavaScriptBindings(parse_javascript("api." + suffix, text.encode()))


def _trace(text=JS, **options):
    return trace_path(_capture(text), handler="submit", definition_start_byte=0, target="parse", **options)


def _unknown(result, reason):
    assert result["status"] == "unknown" and reason in result["reasons"]
    assert result["runtime_proven"] is False and not result["path"] and not result["calls"]


@pytest.mark.parametrize("text,suffix,start", [(JS, "js", 0), (TS, "ts", 7)])
def test_direct_path_and_exact_byte_positions(text, suffix, start, monkeypatch):
    bindings = _capture(text, suffix)

    def no_reads(*args, **kwargs):
        pytest.fail("The review must only use the captured bindings")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", no_reads)
        result = trace_path(bindings, handler="submit", definition_start_byte=start, target="parse")
    assert result["status"] == "path_found" and result["runtime_proven"] is False
    assert [row["name"] for row in result["path"]] == ["submit", "helper", "parse"]
    assert [row["line"] for row in result["path"]] == [1, 2, 3]
    assert result["path"][0]["start_byte"] == start
    assert [(row["caller"], row["callee"]) for row in result["calls"]] == [
        ("submit", "helper"), ("helper", "parse"),
    ]
    for line, call in enumerate(result["calls"], 1):
        assert call["line"] == line
        assert text.splitlines()[line - 1][call["column"]:].startswith(call["callee"] + "(")
        assert text[call["start_byte"]:].startswith(call["callee"] + "(")


@pytest.mark.parametrize("body,reason", [
    ("const helper = other; helper();", "shadowed_call"),
    ("function helper() {} helper();", "shadowed_call"),
    ("try {} catch (helper) { helper(); }", "shadowed_call"),
    ("if (flag) { function helper() {} } helper();", "shadowed_call"),
    ("register(helper);", "unresolved_call"),
    ("register(() => helper());", "unresolved_call"),
    ("function inner() { helper(); }", "no_direct_path_observed"),
    ("obj.helper();", "indirect_call"),
    ("helper?.();", "indirect_call"),
    ("eval('helper()');", "unsupported_binding"),
    ("const alias = helper; alias();", "unresolved_call"),
])
def test_dynamic_nested_and_shadowed_calls_have_no_witness(body, reason):
    _unknown(_trace(JS.replace("helper();", body)), reason)


@pytest.mark.parametrize("change,reason", [
    ("helper = other;", "unresolved_call"),
    ("function helper() {}", "unresolved_call"),
    ("function change() { helper = other; }", "unresolved_call"),
    ("({helper} = obj);", "unresolved_call"),
    ("(helper) = other;", "unsupported_write"),
    ("submit = other;", "unverified_handler"),
    ("parse = other;", "unverified_target"),
])
def test_unstable_declarations_are_excluded(change, reason):
    _unknown(_trace(JS + change), reason)


def test_typescript_parameter_scope_and_optional_call():
    for text, reason in [(TS.replace("submit(req:", "submit(helper: Function, req:"), "shadowed_call"),
                         (TS.replace("helper(req);", "helper?.(req);"), "indirect_call")]:
        result = trace_path(_capture(text, "ts"), handler="submit", definition_start_byte=7, target="parse")
        _unknown(result, reason)


def test_selection_identity_and_capture_integrity():
    bindings = _capture()
    for handler, position, target, reason in [
        ("submit", 1, "parse", "handler_position_mismatch"),
        ("submit", False, "parse", "invalid_selection"),
        ("submit", 0, "submit", "invalid_selection"),
        ("submit", 0, "absent", "unverified_target"),
    ]:
        _unknown(trace_path(bindings, handler=handler, definition_start_byte=position, target=target), reason)
    bindings.syntax.raw = b"changed"
    _unknown(trace_path(bindings, handler="submit", definition_start_byte=0, target="parse"), "source_mismatch")


def test_cycles_and_explicit_limits():
    recursive = JS.replace("parse();", "submit(); helper(); parse();")
    assert _trace(recursive, max_calls=4, max_depth=2)["status"] == "path_found"
    _unknown(_trace(recursive, max_calls=3), "call_limit")
    _unknown(_trace(recursive, max_depth=1), "depth_limit")
    _unknown(_trace(recursive.replace("parse();", "")), "no_direct_path_observed")
    _unknown(_trace(max_calls=MAX_CALLS + 1), "invalid_budget")
    _unknown(_trace(max_depth=MAX_DEPTH + 1), "invalid_budget")
    _unknown(_trace(max_calls=True), "invalid_budget")
    _unknown(_trace(JS + " " * 262144), "source_limit")
    _unknown(_trace(JS + "function broken("), "incomplete_bindings")


def test_implicit_arguments_identifier_and_scope_bound():
    _unknown(_trace(JS.replace("helper", "arguments")), "shadowed_call")
    deep = JS.replace("helper();", "{" * 130 + "helper();" + "}" * 130)
    _unknown(_trace(deep), "scope_limit")


def test_utf8_positions_use_bytes_and_match_the_selected_declaration():
    prefix = "/* \u96ea */ "
    text = prefix + JS.replace("helper();", prefix + "helper();")
    result = trace_path(_capture(text), handler="submit", definition_start_byte=len(prefix.encode()), target="parse")
    assert result["path"][0]["column"] == len(prefix.encode())
    assert result["calls"][0]["column"] == text.encode().index(b"helper()")
