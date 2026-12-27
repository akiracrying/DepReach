"""Authored R terminal records and an optional independent R 4.5 parser."""
import json
import os
from pathlib import Path

import pytest

from scripts import r_syntax as syntax


_KIND = {
    "run": "SYMBOL", "aux": "SYMBOL", "<-": "LEFT_ASSIGN", "function": "FUNCTION", "x": "SYMBOL",
    "Codec": "SYMBOL_PACKAGE", "::": "NS_GET", ":::": "NS_GET_INT", "encode": "SYMBOL_FUNCTION_CALL",
    "helper": "SYMBOL_FUNCTION_CALL", "ignore": "SYMBOL_FUNCTION_CALL", "return": "SYMBOL_FUNCTION_CALL",
    "UseMethod": "SYMBOL_FUNCTION_CALL", "source": "SYMBOL_FUNCTION_CALL", "do.call": "SYMBOL_FUNCTION_CALL",
    "if": "IF", "TRUE": "NUM_CONST", "NULL": "NULL_CONST", "1L": "NUM_CONST", "1.25e+2": "NUM_CONST",
    "|>": "PIPE", "FALSE": "NUM_CONST", "'tag'": "STR_CONST", "stop": "SYMBOL_FUNCTION_CALL",
}
_HEAD = ["run", "<-", "function", "(", ("x", "SYMBOL_FORMALS"), ")"]
_CALL = ["Codec", "::", "encode", "(", "x", ")"]
_LOCAL = ["helper", "(", ")"]


def _export(items):
    """Keep token roles explicit. R coordinates are inclusive with tab stops at eight."""
    records, source = [], []
    line = col = 1
    for item in items:
        if type(item) is tuple:
            data, kind = item
        else:
            data, kind = item, _KIND.get(item, repr(item))
        source.append(data)
        if data == "\n" or data == "\r\n":
            line, col = line + 1, 1
            continue
        if data == "\t":
            col = ((col - 1) // 8 + 1) * 8 + 1
            continue
        if data != " ":
            records.append([line, col, line, col + len(data) - 1, kind])
        col += len(data)
    return "".join(source).encode(), records


def _body(*items):
    return syntax.parse(*_export([*_HEAD, "{", *items, "}"]))["run"]


@pytest.mark.parametrize("name", ["run", "f.g_1", ".helper", "z" * 128])
def test_named_functions(name):
    assert syntax.valid_symbol(name) and syntax.static_call_symbol(name)


@pytest.mark.parametrize("name", [
    True, None, [], {}, "a" * 129, "a\n", "a::b", "..1", ".1", "...", "function", "if", "while", "_x",
    "NULL", "TRUE", "NA_real_", "x()", "1x", "'f'", "α",
])
def test_invalid_or_reserved_names(name):
    assert not syntax.valid_symbol(name) and not syntax.static_call_symbol(name)


def test_ordered_calls_keep_sites_and_comments_dont_become_calls():
    text = [("# α", "COMMENT"), "\r\n", *_HEAD, "{", "\n", "\t", *_LOCAL, ";",
            ("'Codec::encode(x)'", "STR_CONST"), ("# ☀", "COMMENT"), "\n", *_CALL, "}", "\n",
            "aux", *_HEAD[1:], "x", "\n"]
    assert syntax.parse(*_export(text)) == {
        "run": syntax.Definition(2, ("x",), (syntax.Call(None, "helper", 0, 3),
                                             syntax.Call("Codec", "encode", 1, 4)), ()),
        "aux": syntax.Definition(5, ("x",), (), ()),
    }


@pytest.mark.parametrize("literal", [r"'a\'#b'", r'"a\"#b"', r"""'a"b\\'"""])
def test_escaped_quotes_do_not_change_expression_boundaries(literal):
    assert _body((literal, "STR_CONST"), ";", *_CALL).calls == (syntax.Call("Codec", "encode", 1, 1),)


@pytest.mark.parametrize("literal", ["x", "NULL", "TRUE", "FALSE", "1L", "1.25e+2", "'tag'"])
def test_values_and_positional_arguments(literal):
    assert _body(literal) == syntax.Definition(1, ("x",), (), ())
    assert _body("Codec", "::", "encode", "(", literal, ",", "\n", "x", ")").calls == (
        syntax.Call("Codec", "encode", 2, 1),)


@pytest.mark.parametrize("body,gap", [
    (["ignore", "(", *_CALL, ")"], "lazy_argument"),
    (["if", "(", "FALSE", ")", *_CALL], "control_flow"),
    (["return", "(", "x", ")", ";", *_CALL], "control_flow"),
    ([*_LOCAL, ";", "stop", "(", ")", "\n", *_CALL], "control_flow"),
    (["Codec", ":::", "encode", "(", "x", ")"], "dynamic_dispatch"),
    (["do.call", "(", "'tag'", ",", "x", ")"], "dynamic_dispatch"),
    (["UseMethod", "(", "'tag'", ")"], "dynamic_dispatch"),
    (["source", "(", "'tag'", ")", ";", *_CALL], "dynamic_dispatch"),
    ([("x", "SYMBOL_FUNCTION_CALL"), "(", ")"], "dynamic_dispatch"),
    (["x", "$", "encode", "(", ")"], "dynamic_dispatch"),
    ([("helper", "SYMBOL"), "<-", "x", ";", *_LOCAL], "binding_change"),
    (["x", "|>", *_CALL], "unsupported_expression"),
    (["Codec", "::", ("encode", "SYMBOL")], "unsupported_expression"),
    (["Codec", "::", ("encode", "SYMBOL"), "\n", "(", "x", ")"], "unsupported_expression"),
    ([*_CALL, "+", *_CALL], "unsupported_expression"),
    ([("missing", "SYMBOL")], "unsupported_expression"),
    (["helper", "(", ("key", "SYMBOL_SUB"), ("=", "EQ_SUB"), "x", ")"], "unsupported_expression"),
])
def test_incomplete_bodies_do_not_supply_witnesses(body, gap):
    definition = _body(*body)
    assert definition.gaps == (gap,) and gap in syntax.GAPS
    assert not definition.calls


def test_nested_arg_gap_is_local_to_its_declaration():
    source = [*_HEAD, "ignore", "(", *_CALL, ")", "\n", "aux", *_HEAD[1:], *_CALL]
    parsed = syntax.parse(*_export(source))
    assert parsed["run"].gaps == ("lazy_argument",)
    assert parsed["aux"].calls == (syntax.Call("Codec", "encode", 1, 2),)


@pytest.mark.parametrize("bad", [
    [*_CALL], [*_HEAD], [*_HEAD, "x", ";", *_CALL], [*_HEAD, "x", "\n", *_HEAD, "x"],
    [*_HEAD, "{", *_CALL], [*_HEAD, "(", *_CALL, "}"], [*_HEAD, "(", ")"],
    [*_HEAD, "if", "(", "FALSE", ")", "\n", "aux", *_HEAD[1:], *_CALL],
    [*_HEAD, "x", "+", "\n", "aux", *_HEAD[1:], *_CALL],
    [*_HEAD[:-1], ("=", "EQ_FORMALS"), *_CALL, ")", "x"],
    [*_HEAD[:-1], ",", ("x", "SYMBOL_FORMALS"), ")", "x"],
    [*_HEAD[:4], ("...", "SYMBOL_FORMALS"), ")", "x"],
    [*_HEAD] + ["("] * 257 + _CALL + [")"] * 257,
    [*_HEAD, ("# start", "COMMENT"), *_CALL],
    [*_HEAD, ("'tag';Codec::encode(x);'tag'", "STR_CONST")],
    [*_HEAD, ("'abc", "STR_CONST")],
    [*_HEAD, ("x", "SYMBOL"), ("a", "SYMBOL")],
    [*_HEAD, ("1", "NUM_CONST"), ("5", "NUM_CONST")],
    [*_HEAD, ("..1", "SYMBOL")],
])
def test_unmodeled_declarations_and_false_boundaries_rejected(bad):
    with pytest.raises(ValueError):
        syntax.parse(*_export(bad))


@pytest.mark.parametrize("field,value", [
    (0, True), (1, 1.0), (2, 2), (3, 0), (4, None), (4, {}), (4, "SYMBOL_FUNCTION_CALL"),
])
def test_every_token_matches_both_coordinates_and_roles(field, value):
    raw, records = _export([*_HEAD, *_CALL])
    for index in range(len(records)):
        if field == 4 and records[index][field] == value:
            continue
        changed = [list(row) for row in records]
        changed[index][field] = value
        with pytest.raises(ValueError):
            syntax.parse(raw, changed)


def test_truncated_duplicated_or_uncovered_input_rejected():
    raw, records = _export([*_HEAD, *_CALL])
    for i in range(len(records)):
        with pytest.raises(ValueError):
            syntax.parse(raw, records[:i] + records[i+1:])
    for bad in (None, {}, [None], [("x",)], records + [records[-1]], [records[0]] * 100001):
        with pytest.raises(ValueError):
            syntax.parse(raw, bad)
    assert syntax.parse(raw + b" ", records) == syntax.parse(raw, records)
    for bad in (bytearray(raw), raw + b"\r", raw + b"\xff", b"\xef\xbb\xbf" + raw,
                raw + b"\x00", raw + b" " * (1 << 20)):
        with pytest.raises(ValueError):
            syntax.parse(bad, records)


_RSCRIPT = Path(os.environ.get("DEPREACH_RSCRIPT_BINARY", ""))


@pytest.mark.skipif(not _RSCRIPT.is_absolute(), reason="requires explicitly provisioned Rscript")
def test_real_parser_distinguishes_direct_calls_from_promises_and_dispatch(tmp_path):
    from tools.r_capture.capture import capture

    sources = tmp_path / "source"
    sources.mkdir()
    # Each example is parsed as text only.
    cases = {
        "Direct": "Codec::encode(x)",
        "Local": "{ helper(); Codec::encode(1) }",
        "Quoted": r"""'Codec::encode(\"tag\")'""",
        "Comment": "x # Codec::encode(x)",
        "Promised": "ignore(Codec::encode(x))",
        "Dispatch": "UseMethod('run')",
        "Indirect": "do.call(Codec::encode, list(x))",
        "Early": "{ return(x); Codec::encode(x) }",
        "Shadow": "{ helper <- x; helper() }",
        "Continuation": "{ x +\nCodec::encode(x) }",
        "Pipe": "x |> Codec::encode()",
        "Conditional": "if (FALSE) Codec::encode(x)",
        "Function": "x(1)",
    }
    units = []
    for name, body in cases.items():
        file = name + ".R"
        units.append({"file": file, "purl": None, "exports": []})
        (sources / file).write_bytes(f"# α\r\n{name} <- function(x)\r\n\t{body}\r\n".encode())
    units.append({"file": "Codec.R", "purl": "pkg:cran/Codec@1.2-3", "exports": ["encode"]})
    (sources / "Codec.R").write_bytes(b"encode <- function(x) x\n")
    manifest, output = tmp_path / "selected.json", tmp_path / "calls.json"
    manifest.write_text(json.dumps({"schema": 1, "units": units}), encoding="ascii")
    capture(_RSCRIPT, sources, manifest, output)
    found = {}
    for record in json.loads(output.read_bytes())["units"]:
        found.update(syntax.parse((sources / record["file"]).read_bytes(), record["tokens"]))
    direct = syntax.Call("Codec", "encode", 1, 3)
    assert found["Direct"].calls == (direct,)
    assert found["Local"].calls == (syntax.Call(None, "helper", 0, 3), direct)
    for name in ("Quoted", "Comment", "encode"):
        assert not found[name].calls and not found[name].gaps
    for name in cases.keys() - {"Quoted", "Comment", "Direct", "Local"}:
        assert found[name].gaps and not found[name].calls
