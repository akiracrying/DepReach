"""Static rewriting on authored strings only. Never import or execute the inputs."""
import ast
import json
import re
import sys

import pytest

from scripts import python_migrate as migration


_RULE = {"module": "demo", "old": "old", "new": "new", "wrapper": "convert"}
_IMPORT = "import demo as d\n"
_WRAPPER = "def convert(x):\n    return d.old(x)\n"
_BASE = _IMPORT + _WRAPPER


def _edit(text, **changes):
    source = text.encode("utf-8") if isinstance(text, str) else text
    data, edits = migration.rename_calls(source, **{**_RULE, **changes})
    assert edits and "private" not in json.dumps(edits)
    segments, cursor = [], 0
    for edit in edits:
        assert set(edit) == {"line", "column", "start_byte", "end_byte", "before", "after"}
        start, stop = edit["start_byte"], edit["end_byte"]
        assert cursor <= start < stop and source[start:stop] == edit["before"].encode()
        assert edit["line"] == source.count(b"\n", 0, start) + 1
        assert edit["column"] == start - source.rfind(b"\n", 0, start)
        segments += [source[cursor:start], edit["after"].encode()]
        cursor = stop
    assert data == b"".join([*segments, source[cursor:]])
    return data, edits


def _reject(text, reason=None, **changes):
    source = text.encode("utf-8") if isinstance(text, str) else text
    with pytest.raises(ValueError) as error:
        migration.rename_calls(source, **{**_RULE, **changes})
    code = str(error.value)
    assert re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) and "private" not in code
    if reason:
        assert code == reason


def test_plain_direct_call_returns_exact_byte_coordinates_without_io(monkeypatch):
    raw = b"import demo\n\ndef convert(x):\n    return demo.old(x)  # private demo.old(x)\n"

    def forbidden(*args, **kwargs):
        pytest.fail("no external side effects")

    with monkeypatch.context() as guards:
        guards.setitem(sys.modules, "demo", None)
        guards.setattr("socket.socket.connect", forbidden)
        guards.setattr("subprocess.Popen", forbidden)
        guards.setattr("builtins.open", forbidden)
        updated, edits = _edit(raw)
    assert updated == raw.replace(b"old", b"new", 1)
    assert edits == [{"line": 4, "column": 17, "start_byte": 45, "end_byte": 48,
                      "before": "old", "after": "new"}]
    _reject(updated)


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"])
@pytest.mark.parametrize("ending", ["\n", "\r\n"])
@pytest.mark.parametrize("new", ["x", "modern_api", "api_version_2"])
def test_bom_utf8_byte_columns_and_original_positions_are_stable_across_edits(bom, ending, new):
    source = (
        "# coding: utf-8\n"
        '"""d.old(x) – private""" \n'
        "import demo as d\n"
        'PREFIX = "d.old"\n'
        "def unchanged(x): return x\n"
        "def convert(данные):\n"
        "    текст = '私' + PREFIX; итог = d.old(данные) # d.old(private)\n"
        "    return (d.old(итог), d.old(value=d.old(текст)))"
    )
    raw = bom + source.replace("\n", ending).encode()
    updated, edits = _edit(raw, new=new)
    assert len(edits) == 4
    expected = source.replace("d.old(данные)", f"d.{new}(данные)").replace(
        "return (d.old(итог), d.old(value=d.old(текст)))", f"return (d.{new}(итог), d.{new}(value=d.{new}(текст)))")
    assert updated == bom + expected.replace("\n", ending).encode()
    assert edits[0]["column"] == 1 + len("    текст = '私' + PREFIX; итог = d.".encode())
    assert edits[0]["start_byte"] == raw.index(b"old(", raw.index("итог".encode()))
    assert [e["line"] for e in edits] == [7, 8, 8, 8]
    assert _edit(raw, new=new) == (updated, edits)


@pytest.mark.parametrize("call", [
    "d.old()", "d . old (x)", "(d.old)(x)", "d.old(x[:2], y=-3)", "d.old([x, 2])",
    "(d.\n        old(  # private\n            x\n        ))", "d.\\\n        old(x)", "d.old(x) + 1",
])
def test_only_the_attribute_token_changes_across_layouts(call):
    raw = f"{_IMPORT}def convert(x):\n\treturn {call}\n"
    updated, edits = _edit(raw)
    assert len(edits) == 1 and updated == raw.replace("old", "new").encode()


def test_selected_name_is_not_assumed_and_identical_keyword_spelling_is_preserved():
    raw = "import my_lib as api\ndef prepare(old): return api.previous(previous=old)"
    updated, edits = _edit(raw, module="my_lib", old="previous", new="replacement", wrapper="prepare")
    assert updated == b"import my_lib as api\ndef prepare(old): return api.replacement(previous=old)"
    assert len(edits) == 1


@pytest.mark.parametrize("raw", [
    _WRAPPER, "from demo import old\ndef convert(x): return old(x)",
    "from demo import *\ndef convert(x): return old(x)",
    "import demo.sub as d\n" + _WRAPPER, "import other as d\n" + _WRAPPER,
    "import demo as d, other\n" + _WRAPPER, "import other\n" + _BASE,
    _IMPORT + _BASE, _BASE + _IMPORT, _BASE + "import demo as alias\n",
    _BASE + "from demo import old\n", "def convert(x):\n    import demo as d\n    return d.old(x)",
    "if available:\n    import demo as d\n" + _WRAPPER,
    "import demo as convert\n" + _WRAPPER, _BASE + _WRAPPER,
    _BASE + "def d(x): return x", _BASE + "class d: pass", _BASE + "d = 1",
    _BASE + "convert = None", _BASE + "def __getattr__(name): return d",
    _BASE + "if flag: d = other\n", _BASE + "setattr(d, 'old', replacement)",
    _BASE + "alias = d", _BASE + "d.old = fake", _BASE + "del d.old",
    _BASE + "d.__dict__['old'] = replacement", _BASE + "callback = d.old",
    _BASE + "def helper(x): return d.old(x)", _BASE + "def helper(): return d",
    _BASE + "def helper(d): return d.old(1)", _BASE + "def helper(x): return x.old(1)",
    _BASE + "def helper():\n    global d\n    d = fake", _BASE + "def helper(): del d",
    _BASE + "if __name__ == '__main__': d.old(0)", _BASE + "demo.old(0)",
    _BASE + "d.old(0)", _BASE + "def side(x): return getattr(d, 'old')(x)",
])
def test_unmodeled_imports_rebinding_and_uses_elsewhere_cancel_every_edit(raw):
    _reject(raw)


@pytest.mark.parametrize("fn", [
    "def convert(d): return d.old(1)", "def convert(x, *, d): return d.old(x)",
    "def convert(x, d, /): return d.old(x)", "def convert(x, x): return d.old(x)",
    "def convert(x=d.old): return d.old(x)", "def convert(x: d.old): return d.old(x)",
    "def convert(*d): return d.old(1)", "def convert(**d): return d.old(1)",
    "async def convert(x): return d.old(x)", "@wrap\ndef convert(x): return d.old(x)",
    "class X:\n    def convert(x): return d.old(x)",
    "def convert(x):\n    def inner(): return d.old(x)\n    return inner()",
    "def not_convert(x): return d.old(x)", "def convert(x): return fake.old(x)",
    "def convert(x): return 'd.old(x)'", "def convert(x): return d", "def convert(x): return d.old",
    "def convert(x): return (d.old(x), d.old)", "def convert(x): return d.old(d)",
    "def convert(x): return d.old(callback=d.old)", "def convert(x): return d.old(f=x,f=x)",
    "def convert(x): return d.old(*x)", "def convert(x): return d.old(**x)",
    "def convert(x): return d.old(missing)", "def convert(x): return d.old(convert)",
    "def convert(x): return d.old(x).upper()", "def convert(x): return d.old(x)()",
    "def convert(x): return (d.old(x), d.new(x))", "def convert(x): return d.old(x) if x else 1",
    "def convert(x): return x and d.old(x)", "def convert(x): yield d.old(x)",
    "def convert(x): return lambda: d.old(x)", "def convert(x): return [d.old(x) for d in x]",
    "def convert(x): return (d := other).old(x)", "def convert(x): return d.old((d := 0))",
    "def convert(x): return getattr(d,'old')(x)", "def convert(x): return globals()['d'].old(x)",
    "def convert(x): return d.__dict__['old'](x)", "def convert(x): return __import__('demo').old(x)",
    "def convert(x): return f'{d.old(x)}'", "def convert(x): return consume(d.old)",
    "def convert(x):\n    return 42\n    d.old(x)", "def convert(x):\n    return d.old(x)\n    d=other",
    "def convert(x):\n    d.old(x)\n    d = fake", "def convert(x):\n    d.old(x)\n    d.old = fake",
    "def convert(x):\n    call = d.old\n    return call(x)", "def convert(x):\n    global d\n    return d.old(x)",
    "def convert(x):\n    if condition: d = fake\n    return d.old(x)",
    "def convert(x):\n    import fake as d\n    return d.old(x)",
    "def convert(x):\n    callback = d.old\n    return d.old(x)",
    "def convert(x):\n    exec('d = fake')\n    return d.old(x)",
    "def convert(x):\n    for d in x: d.old(x)",
])
def test_one_unsupported_construct_blocks_the_whole_wrapper(fn):
    _reject(_IMPORT + fn)


@pytest.mark.parametrize(("field", "value"), [
    ("old", "new"), ("module", "demo.core"), ("module", "__import__"), ("wrapper", "convert()"),
    ("new", "new;private"), ("new", "private\n"), ("new", "with"), ("new", "__class__"),
    ("new", "1abc"), ("old", "a" * 129), ("new", "ｎｅｗ"), ("new", ""), ("old", {}), ("module", None),
])
def test_selectors_are_single_identifiers_and_cannot_inject_source(field, value):
    _reject(_BASE, "invalid_selector", **{field: value})


@pytest.mark.parametrize(("raw", "reason"), [
    (b"\xff\xfe", "invalid_encoding"), ("# coding: private-codec\n" + _BASE, "invalid_encoding"),
    ("#!/usr/bin/env python\n# coding=latin-1\n" + _BASE, "invalid_encoding"),
    ("# coding: ascii\n# naïve\n" + _BASE, "invalid_encoding"),
    (_BASE.replace("\n", "\r"), "invalid_encoding"), (_BASE.replace("old", "ｏｌｄ"), "invalid_source_span"),
    (_BASE.replace("demo", "ｄｅｍｏ"), "invalid_source_span"),
    ("def private(:\n", "invalid_python"), (_BASE + "\x00", "invalid_python"),
    (_BASE + "private = '''secret", "invalid_python"), (_BASE + "(", "invalid_python"),
    (_IMPORT + "def other(): return 42", "wrapper_not_found"),
    (_IMPORT + "def convert(x): return x", "no_matching_call"),
    (_BASE + "def other(x): return d.old(x)", "api_outside_wrapper"),
    (_BASE + "\n" * 17000, "source_limit"), (_BASE + "#" + "x" * (256 * 1024), "source_limit"),
    (_BASE + "pass\n" * 16_380, "source_limit"), (_IMPORT + "def convert(x): return " + "-" * 70 + "d.old(x)",
                                                  "source_limit"),
])
def test_failures_are_bounded_and_do_not_leak_the_source(raw, reason):
    _reject(raw, reason)


@pytest.mark.parametrize("data", [b"\x00", _BASE.encode() + b"\x00", b"\xef\xbb\xbf#\x00\n" + _BASE.encode()])
def test_nul_bytes_are_rejected_before_tokenization(data, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(migration.tokenize, "generate_tokens", lambda *_: pytest.fail("unexpected tokenizer"))
        _reject(data, "invalid_python")


def test_no_partial_success_after_the_edit_budget_is_exhausted():
    header = _IMPORT + "def convert(x):\n"
    body = "    d.old(x)\n"
    assert len(_edit(header + body * 128)[1]) == 128
    _reject(header + body * 129, "edit_limit")


def test_second_parse_must_have_exactly_the_intended_syntax(monkeypatch):
    original = migration._parse
    inputs = []

    def altered(raw):
        inputs.append(raw)
        tree = original(raw)
        if len(inputs) == 2:
            tree.body.append(ast.Pass())
        return tree

    monkeypatch.setattr(migration, "_parse", altered)
    _reject(_BASE, "rewrite_validation_failed")
    assert inputs == [_BASE.encode(), _BASE.replace("old", "new").encode()]
