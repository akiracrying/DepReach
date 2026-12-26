"""Static Rust checks using authored, in-memory sources only."""
import pytest

from scripts import rust_calls
from scripts.build_calls import walk


pytest.importorskip("tree_sitter_rust")

_OLD = "pkg:cargo/codec@1.2.3"
_NEW = "pkg:cargo/codec@2.0.0"
_BRIDGE = "pkg:cargo/bridge@1.0.0"
_MAIN = ("root", "main")
_TARGET = (_OLD, "decode")


def _crate(source, features=(), **aliases):
    return {"source": source.encode(), "features": frozenset(features), "aliases": aliases}


def _app(source, features=(), leaf="pub fn decode() {} pub fn skip() {}"):
    return rust_calls.analyze({
        "root": _crate(source, features, old=_OLD, new=_NEW),
        _OLD: _crate(leaf),
        _NEW: _crate("pub fn decode() {}"),
    })


def _reachable(graph):
    return walk(_MAIN, lambda key: (graph[key]["calls"], graph[key]["gaps"]))


@pytest.mark.parametrize("body", ["loop {}", "stop();", "panic!()", "inner();"])
def test_cannot_infer_a_later_call_after_an_unresolved_continuation(body):
    source = ("fn main() { stop(); old::decode(); } fn inner() { loop {} } "
              "fn stop() { " + body + " }")
    reached, gaps = _reachable(_app(source))
    assert ("root", "stop") in reached and _TARGET not in reached
    assert "rust_uncertain_completion" in gaps


def test_following_call_survives_nested_returning_helpers():
    source = "fn main() { ready(); old::decode(); } fn ready() { ok(); ok(); } fn ok() {}"
    reached, gaps = _reachable(_app(source))
    assert _TARGET in reached and not gaps


@pytest.mark.parametrize("features,chosen,line", [(["fast"], _OLD, 4), ([], _NEW, 6)])
def test_only_the_enabled_definition_calls_the_selected_version(features, chosen, line):
    graph = rust_calls.analyze({
        "root": _crate("fn main() {\n facade::run();\n}", facade=_BRIDGE),
        _BRIDGE: _crate("""
use legacy::decode as unpack;
#[cfg(feature = "fast")]
pub fn run() { unpack(); }
#[cfg(not(feature="fast"))]
pub fn run() { current::decode(); }
""", features, legacy=_OLD, current=_NEW),
        _OLD: _crate("pub fn decode() {}"),
        _NEW: _crate("pub fn decode() {}"),
    })
    entry = (_BRIDGE, "run")
    assert graph[_MAIN] == {"line": 1, "calls": [(entry, 2)], "gaps": []}
    assert graph[entry] == {"line": line, "calls": [((chosen, "decode"), line)], "gaps": []}
    reached, gaps = _reachable(graph)
    assert set(reached) == {_MAIN, entry, (chosen, "decode")} and not gaps


def test_nested_modules_local_alias_return_and_exact_declaration_lines():
    graph = _app("""
fn main() { crate::tools::go(); }
mod tools {
    pub fn go() { self::helper(); }
    fn helper() {
        use old::decode as invoke;
        return invoke();
        new::decode();
    }
}
""")
    reached, gaps = _reachable(graph)
    assert not gaps and set(reached) == {_MAIN, ("root", "tools::go"), ("root", "tools::helper"), _TARGET}
    assert reached[_TARGET] == (("root", "tools::helper"), 7)


def test_dependency_inline_module_and_non_ascii_names_are_preserved():
    graph = _app("use old as prior; fn main() { prior::api::décoder(); }",
                 leaf="pub mod api { pub fn décoder() {} }")
    reached, gaps = _reachable(graph)
    assert not gaps and set(reached) == {_MAIN, (_OLD, "api::décoder")}


@pytest.mark.parametrize("body", [
    "use old::decode;",
    "let _ = old::decode;",
    'let _ = "old::decode()"; /* old::decode(); */',
    "new::decode();",
    "return; old::decode();",
    "if true { return; } old::decode();",
    "if false { old::decode(); } else { old::skip(); }",
    '#[cfg(feature = "absent")] old::decode();',
    '#[cfg(not(feature = "enabled"))] { old::decode(); }',
    '#[cfg(test)] old::decode();',
])
def test_import_identifier_comment_inactive_and_dead_calls_are_not_witnesses(body):
    graph = _app("fn main() {" + body + "} fn unused() { unknown!(); }", ["enabled"])
    reached, gaps = _reachable(graph)
    assert _TARGET not in reached and not gaps


def test_block_shadowing_cannot_override_a_later_unshadowed_call():
    graph = _app("use old::decode; fn main() { { let decode = 1; } decode(); }")
    reached, gaps = _reachable(graph)
    assert _TARGET in reached and not gaps


@pytest.mark.parametrize("body, reason", [
    ("let decode = old::skip; decode();", "rust_indirect_call"),
    ("let decode = || old::skip(); decode();", "rust_indirect_call"),
    ("let _ = || old::decode();", "rust_closure"),
    ("ptr.decode();", "rust_unresolved_dispatch"),
    ("call!(old::decode);", "rust_macro_expansion"),
    ("(old::decode)();", "rust_indirect_call"),
    ("old::decode(1);", "rust_call_signature"),
    ("unknown::decode();", "rust_unresolved_call"),
    ('#[cfg(target_os = "linux")] old::decode();', "rust_unknown_configuration"),
    ("if runtime_flag() { old::decode(); }", "rust_conditional"),
    ("let (decode, _) = pair(); decode();", "rust_unresolved_call"),
    ("use old::*; decode();", "rust_unresolved_import"),
    ("decode(); fn decode() {}", "rust_local_item"),
    ("loop {} old::decode();", "rust_unmodeled_expression"),
])
def test_unresolved_calls_are_coverage_gaps(body, reason):
    graph = _app("use old::decode; fn main() {" + body + "}")
    reached, gaps = _reachable(graph)
    assert _TARGET not in reached and reason in gaps


def test_parameter_shadows_an_import():
    graph = _app("use old::decode; fn main() { run(old::skip); } fn run(decode: fn()) { decode(); }")
    reached, gaps = _reachable(graph)
    assert _TARGET not in reached and "rust_indirect_call" in gaps


def test_macro_generated_item_can_shadow_an_import_before_the_invocation():
    graph = _app("""
use old::decode;
macro_rules! define { () => { fn decode() {} } }
fn main() { decode(); define!(); }
""")
    reached, gaps = _reachable(graph)
    assert _TARGET not in reached and "rust_macro_expansion" in gaps


@pytest.mark.parametrize("source", [
    "use new as old; use old::decode; fn main() { decode(); }",
    "use old::Run; fn run<old: Run>() { old::decode(); } fn main() { run::<()>(); }",
])
def test_alias_chains_and_generic_types_do_not_resolve_to_external_names(source):
    reached, gaps = _reachable(_app(source))
    assert _TARGET not in reached and "rust_indirect_call" in gaps


@pytest.mark.parametrize("value", ["old::Trigger", "Trigger"])
def test_unit_struct_could_have_an_implicit_drop_call(value):
    graph = _app("use old::Trigger; fn main() { let _ = " + value + "; }",
                 leaf="pub struct Trigger; impl Drop for Trigger { fn drop(&mut self) { decode(); } }"
                      "pub fn decode() {}")
    reached, gaps = _reachable(graph)
    assert _TARGET not in reached and "rust_implicit_value" in gaps


@pytest.mark.parametrize("before", ["let _ = old::Trigger;", "{ let _value = old::Trigger; }",
                                     "consume(old::Trigger);"])
def test_implicit_drop_might_not_return_before_a_later_call(before):
    graph = _app("fn main() { " + before + " old::decode(); } fn consume(_: old::Trigger) {}",
                 leaf="pub struct Trigger; impl Drop for Trigger { fn drop(&mut self) { loop {} } }"
                      "pub fn decode() {}")
    reached, gaps = _reachable(graph)
    assert _TARGET not in reached and "rust_implicit_value" in gaps


def test_function_item_does_not_prevent_later_calls():
    reached, gaps = _reachable(_app("fn main() { let _ = old::skip; old::decode(); }"))
    assert _TARGET in reached and not gaps


def test_local_scalar_argument_is_distinct_from_a_unit_constructor():
    graph = _app("fn main() { let x = 1; old::decode(x); }", leaf="pub fn decode(_: i32) {}")
    reached, gaps = _reachable(graph)
    assert _TARGET in reached and not gaps


@pytest.mark.parametrize("source", [
    "fn main() { old::de\u0301code(); }",
    "fn main() {} fn de\u0301code() {}",
    "use old::decode as de\u0301code; fn main() {}",
])
def test_reject_non_normalized_identifiers(source):
    with pytest.raises(ValueError):
        _app(source)


def test_local_module_shadows_the_external_crate_in_module_paths():
    graph = _app("mod old { pub fn decode() {} } fn main() { old::decode(); }")
    reached, gaps = _reachable(graph)
    assert not gaps and set(reached) == {_MAIN, ("root", "old::decode")}


@pytest.mark.parametrize("leaf, gap", [
    ("fn decode() {}", "rust_unresolved_call"),
    ("pub(crate) fn decode() {}", "rust_unresolved_call"),
    ("pub async fn decode() {}", "rust_async_dispatch"),
    ('#[cfg(feature="off")] pub fn decode() {}', "rust_unresolved_call"),
])
def test_only_pub_active_synchronous_dependency_functions_can_be_called(leaf, gap):
    graph = _app("fn main() { old::decode(); }", leaf=leaf)
    reached, gaps = _reachable(graph)
    assert _TARGET not in reached and gap in gaps


def test_nested_argument_call_precedes_parent_call_and_never_returning_argument_stops_evaluation():
    graph = _app("fn main() { run(old::decode()); } fn run(_: ()) {}")
    assert graph[_MAIN]["calls"] == [(_TARGET, 1), (("root", "run"), 1)]
    graph = _app("fn main() { run(stop()); } fn run(_: ()) { old::decode(); } fn stop() -> ! { loop {} }")
    reached, gaps = _reachable(graph)
    assert ("root", "run") not in reached and _TARGET not in reached and gaps


@pytest.mark.parametrize("src", [
    b"fn main(",
    b"fn main() {} fn main() {}",
    b"fn main() { \0 }",
    b"fn main() { // \xff\n }",
    b"fn helper() {}",
    b"#[cfg(foo)] fn main() {}",
    b"async fn main() {}",
    b"fn main() {" + b"(" * 300 + b"1" + b")" * 300 + b"}",
    b"fn main() {}" + b" " * (1024 * 1024),
])
def test_invalid_ambiguous_or_over_bound_sources_are_rejected(src):
    with pytest.raises(ValueError):
        rust_calls.analyze({"root": {**_crate(""), "source": src}})


def test_node_and_function_budgets_are_enforced(monkeypatch):
    monkeypatch.setattr(rust_calls, "_MAX_FUNCTIONS", 2)
    with pytest.raises(ValueError):
        _app("fn main() {}")
    monkeypatch.setattr(rust_calls, "_MAX_NODES", 3)
    with pytest.raises(ValueError):
        _app("fn main() {}")
