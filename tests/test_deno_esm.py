"""Static call prefixes in authored modules. No imports are resolved or executed."""
import pytest

from scripts import deno_esm as esm


pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")


def _entry(source, extension="ts"):
    return esm.read(source.encode(), "main." + extension, entry=True)


def _init(source, extension="ts"):
    return _entry(source, extension)["functions"]["@init"]


@pytest.mark.parametrize("ext", ["js", "mjs", "ts", "mts"])
def test_direct_import_alias_and_call_lines_are_distinct(ext):
    source = ('// decode() is not a call\r\n'
              'import { send as relay, stop, } from "npm:@scope/gateway@^2";\r\n'
              'function first(input){ return relay(/*雪*/input); }\r\n'
              'first("雪");\r\n'
              'stop /* another comment */ ();')
    assert _entry(source, ext) == {
        "imports": {"relay": ("npm:@scope/gateway@^2", "send"), "stop": ("npm:@scope/gateway@^2", "stop")},
        "functions": {
            "first": {"line": 3, "exported": False, "calls": [("relay", 3)], "gaps": []},
            "@init": {"line": 1, "exported": False, "calls": [("first", 4), ("stop", 5)], "gaps": []},
        },
    }


@pytest.mark.parametrize("ext", ["js", "mjs"])
def test_package_uses_only_declared_exports_and_reports_no_initializer(ext):
    src = b'''"use strict";
import { decode as decode$1 } from "alias";

export function send(key) {
  return forward(key);
}
function forward(value) { return decode$1(value); }
'''
    assert esm.read(src, "dist/index." + ext, entry=False) == {
        "imports": {"decode$1": ("alias", "decode")},
        "functions": {
            "send": {"line": 4, "exported": True, "calls": [("forward", 5)], "gaps": []},
            "forward": {"line": 7, "exported": False, "calls": [("decode$1", 7)], "gaps": []},
        },
    }


def test_typescript_annotations_and_type_only_specifiers():
    source = ('import type { Options } from "only-types";\n'
              'import { type Result, send as run } from "active";\n'
              'function first(value: string, index: number): void { run(value, index); }\n'
              'first("a", 1);')
    parsed = _entry(source)
    assert parsed["imports"] == {"run": ("active", "send")}
    assert parsed["functions"]["first"]["calls"] == [("run", 3)]
    assert parsed["functions"]["@init"]["calls"] == [("first", 4)]
    for name in ("Options", "Result"):
        result = _init(source + f"\n{name}();")
        assert result["calls"] == [("first", 4)] and result["gaps"]


@pytest.mark.parametrize("code", [
    "", ";", "// secret()", '"secret()";', "function unused() { missing(); }",
    "function *unused() { yield missing(); }", "async function unused() { await missing(); }",
    "import { unused } from 'example';", "import type { onlyType } from 'test';",
])
def test_presence_is_not_a_call(code):
    assert _init(code) == {"line": 1, "exported": False, "calls": [], "gaps": []}


@pytest.mark.parametrize("expression", [
    "1", "'call()'", "false", "true", "null", "0", "12.5", "1, 2, null, /*empty*/", "",
])
def test_scalar_and_empty_arguments(expression):
    result = _init(f"import {{ run }} from 'alias'; run({expression});")
    assert result["calls"] == [("run", 1)] and not result["gaps"]


@pytest.mark.parametrize("ret", ["return", "return 0", "return false", "return\n", "return 'call()'"])
def test_return_cuts_off_unreachable_suffix(ret):
    source = f"function g() {{}} function f() {{ g(); {ret}; g(); }}"
    assert _entry(source)["functions"]["f"] == {
        "line": 1, "exported": False, "calls": [("g", 1)], "gaps": []}


@pytest.mark.parametrize("ext", ["js", "ts"])
@pytest.mark.parametrize("separator,called", [
    (" /* inline */ ", True), ("\n", False), (" // line\n", False), (" /* two\nlines */ ", False),
    (" /* two\r\nlines */ ", False),
])
def test_line_terminator_inside_comment_ends_return(ext, separator, called):
    source = "import {decode} from 'alias'; function f() { return" + separator + "decode(); }"
    fn = _entry(source, ext)["functions"]["f"]
    assert fn["calls"] == ([("decode", 1)] if called else [])
    assert not fn["gaps"]


@pytest.mark.parametrize("statement,reason", [
    ('import("npm:other");', "dynamic_import"),
    ('await import(name);', "dynamic_import"),
    ("const loader = await import(name);", "dynamic_import"),
    ("await import(name).then(decode);", "dynamic_import"),
    ("decode?.();", "dynamic_dispatch"),
    ('module["decode"]();', "dynamic_dispatch"),
    ("obj.decode();", "dynamic_dispatch"),
    ("decode.call(null);", "dynamic_dispatch"),
    ('eval("decode()");', "dynamic_dispatch"),
    ('require("alias")();', "dynamic_dispatch"),
    ("(decode)();", "dynamic_dispatch"),
    ("new decode();", "dynamic_dispatch"),
    ("decode = other;", "unsupported_expression"),
    ("decode(...items);", "unsupported_expression"),
    ("decode(new Item());", "unsupported_expression"),
    ("decode(x);", "unsupported_expression"),
    ("decode(other());", "unsupported_expression"),
    ("decode(() => 1);", "unsupported_expression"),
    ("if (false) decode();", "control_flow"),
    ("while (ok) decode();", "control_flow"),
    ("for (;;) decode();", "control_flow"),
    ("throw 0;", "control_flow"),
    ("x && decode();", "control_flow"),
    ("x ? decode() : other();", "control_flow"),
])
def test_uncertain_call_or_effect_withholds_itself_and_later_calls(statement, reason):
    result = _init(f"import {{decode}} from 'alias'; {statement} decode();")
    assert result["calls"] == []
    assert result["gaps"] == [reason] and reason in esm.GAPS


@pytest.mark.parametrize("expression", ["if (x) f();", "target?.();", "f = undefined;", "g();"])
def test_straight_line_prefix_before_unsupported_effect(expression):
    result = _init(f"function f() {{}} f(); {expression} f();")
    assert result["calls"] == [("f", 1)] and result["gaps"]


@pytest.mark.parametrize("declaration", [
    "var decode;", "const decode = 0;", "let decode;", "function decode() {}",
    "if (false) {var decode;}", "for (var decode of list) {}", "class decode {}",
])
@pytest.mark.parametrize("ext", ["js", "ts"])
def test_late_declaration_can_shadow_earlier_name(declaration, ext):
    code = "import { decode } from 'alias'; function f() { decode(); " + declaration + " }"
    function = _entry(code, ext)["functions"]["f"]
    assert function["gaps"] == ["shadowed_binding"] and not function["calls"]


@pytest.mark.parametrize("ext", ["js", "ts", "mts"])
@pytest.mark.parametrize("declaration", [
    "using test = null;", "using other = null, test = null;",
    "using /* binding */ test = null;",
])
def test_using_binding_after_return_shadows_import(ext, declaration):
    source = ('import {send as test} from "npm:gateway@2.0.0";'
              'function f(){ return test(); ' + declaration + ' } f();')
    fn = _entry(source, ext)["functions"]["f"]
    assert fn["calls"] == [] and fn["gaps"] == ["shadowed_binding"]


@pytest.mark.parametrize("declaration", ["module test {}", "function test():void;", "abstract class test {}"])
def test_typescript_local_declarations_cannot_create_a_call_to_a_same_named_import(declaration):
    source = "import {test} from 'alias'; function f() { return test(); " + declaration + " }"
    fn = _entry(source)["functions"]["f"]
    assert fn["calls"] == [] and fn["gaps"] == ["shadowed_binding"]


@pytest.mark.parametrize("ext", ["js", "ts"])
@pytest.mark.parametrize("invalid", [
    "import {test} from 'other';", "export default 1;", "if (x) { import 'other'; }",
    "if (x) { export {test}; }", "continue;", "break;", "with(x) {}", "super();",
    "await test();", "yield test();", "for await (const x of results) {}", "await using test = null;",
])
def test_invalid_statements_after_return_do_not_leave_a_witness(ext, invalid):
    source = "import {test} from 'alias'; function f() { return test(); " + invalid + " } f();"
    with pytest.raises(ValueError):
        _entry(source, ext)


@pytest.mark.parametrize("control", [
    "while (x) { if (x) break; continue; }", "switch (x) { case 1: break; }",
])
def test_legal_loop_or_switch_remains_a_gap(control):
    assert _init(control)["gaps"] == ["control_flow"]


@pytest.mark.parametrize("params", ["decode", "decode: string", "decode = other()", "{ decode }", "...decode"])
def test_parameter_can_shadow_import(params):
    source = f"import {{decode}} from 'alias'; function f({params}) {{ decode(); }}"
    function = _entry(source)["functions"]["f"]
    assert function["gaps"] and not function["calls"]


@pytest.mark.parametrize("statement", [
    'import * as other from "unknown";',
    'import Default from "unknown";',
    'import "not-reviewed";',
    'export * from "unknown";',
    'export default function unknown() {}',
    'export {other} from "unknown";',
    'import {decode} from "test" with {type:"json"};',
])
def test_unsupported_static_link_blocks_all_entry_effects(statement):
    init = _init("function run() {} run(); " + statement)
    assert not init["calls"] and init["gaps"] == ["unsupported_module"]


@pytest.mark.parametrize("statement", [
    "run();", "throw new Error();", "const value = load();", "await import('other');",
    "import 'other';", "export * from 'other';", "export default function decode() {}",
    "class C { static { run(); } }", "globalThis.value=1;", "let a;", "require('other');",
])
def test_package_must_not_have_initialization_or_reexport_effects(statement):
    with pytest.raises(ValueError):
        esm.read(statement.encode(), "index.js", entry=False)


@pytest.mark.parametrize("source", [
    b"function private() {}", b"export function f(a, a) {}", b"function f( {}",
    b"import {decode, decode} from 'private';", b"import {x as y} from 'private'; function y(){}",
    b"function f(){} function f(){}", b"import {x} from 'private\\x2fmod';",
    b"import {\\u0061} from 'private';", b"function f(){} f(,);", b"function f(){} f(1,,2);",
    b"return;", b"\xef\xbb\xbfprivate", b"\xff", b"\x00", b"\r", "\u2028".encode(), "\u2029".encode(),
    b" " * ((256 << 10) + 1), b";" * 51_000, None, "private",
])
def test_ambiguous_malformed_or_oversized_inputs_do_not_leak(source):
    with pytest.raises(ValueError, match="Invalid or unsupported Deno source") as exc:
        esm.read(source, "private.ts", entry=True)
    assert "private" not in str(exc.value)


@pytest.mark.parametrize("name", ["eval", "arguments", "import", "function", "yield", "class", "await",
                                  "@init", "a" * 129, r"\u0061", "a.b", "a[1]", "", "a\n", True, None, "雪"])
def test_invalid_binding_names(name):
    assert esm.valid_name(name) is False


@pytest.mark.parametrize("name", ["f", "$", "_", "load_2", "value$1", "a" * 128])
def test_plain_binding_names(name):
    assert esm.valid_name(name) is True


@pytest.mark.parametrize("name,entry", [("a.ts", False), ("a.mts", False), ("a.cjs", True), ("a.jsx", True),
                                        ("a.tsx", True), ("a.js", 1), (None, True)])
def test_wrong_profile(name, entry):
    with pytest.raises(ValueError):
        esm.read(b"", name, entry=entry)


def test_missing_parser_does_not_count_as_an_empty_module(monkeypatch):
    def missing(suffix):
        raise RuntimeError("private parser failure")

    monkeypatch.setattr(esm, "_parser", missing)
    with pytest.raises(ValueError, match="^Invalid or unsupported Deno source$"):
        _entry("function run() {}")
