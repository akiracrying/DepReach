"""Static Lua subset controls. The fixtures are bytes and are never evaluated."""
import pytest

from scripts import lua_syntax as lua


_IMPORT = 'local c = require("team.codec")\n'
_PRELUDE = _IMPORT + "local M = {}\n"


def _entry(source):
    return lua.read(source.encode(), entry=True)["functions"]["@init"]


def _package(source):
    return lua.read(source.encode(), entry=False)


@pytest.mark.parametrize("module", ["a", "team.codec", "a.b.version_2", "my_module", "_p", "x" * 128])
def test_valid_module(module):
    assert lua.valid_module(module)


@pytest.mark.parametrize("module", ["", None, True, 2, "math", "io", "utf8", "debug", "_G", "_ENV", "os",
                                    "os.path", "package", "table", "string", "coroutine", "1a", "a..b",
                                    "a/codec", "a.end", ".a", "a.", "foo\n", "a-b", "a" * 129, "a." * 32 + "b"])
def test_invalid_module(module):
    assert not lua.valid_module(module)


@pytest.mark.parametrize("name", ["end", "local", "if", "in", "goto", "then", "function", "false", "true",
                                  "nil", "and", "return", "repeat", "break", "do", "while", "not", "until",
                                  "x:y", "x.y", "α", "λ", None, 1, {}, ""])
def test_names(name):
    assert not lua.valid_name(name)


@pytest.mark.parametrize("form", ['("team.codec")', '"team.codec"', "('team.codec')", " 'team.codec'"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_import_and_calls(form, newline):
    source = newline.join(["-- comment", "local c = require" + form, "c.before();", "return c.run(2, 'x', nil)"])
    assert lua.read(source.encode(), entry=True) == {
        "imports": {"c": "team.codec"},
        "functions": {"@init": {"line": 1, "calls": [("c", "before", 3), ("c", "run", 4)], "gaps": []}},
    }


def test_packages_and_sites():
    module = _package(_PRELUDE + "function M.send(x)\n c.begin(); return c.decode(x, true, false) end\n"
                      "function M.noop() return 7 end\nreturn M;")
    assert module == {
        "imports": {"c": "team.codec"},
        "functions": {
            "send": {"line": 3, "calls": [("c", "begin", 4), ("c", "decode", 4)], "gaps": []},
            "noop": {"line": 5, "calls": [], "gaps": []},
        },
    }


@pytest.mark.parametrize("noise", ["-- c.decode()", "--[[ c.decode() ]]", "--[=[ ]] c.decode() ]=]",
                                   "--[==[ ]=] c.decode() ]==]", "return 'c.decode()'", 'return "-- c.decode()"',
                                   "return 'λ→α'", ";;;", ""])
def test_comments_strings_and_imports_do_not_call(noise):
    assert _entry(_IMPORT + noise) == {"line": 1, "calls": [], "gaps": []}


def test_long_comment_locations():
    assert _entry(_IMPORT + "--[[\nc.decode()\n]] c.other()")["calls"] == [("c", "other", 4)]


@pytest.mark.parametrize("body", [
    "c:send()", "c['send']()", "c.send(fn())", "c.send(...)", "x = c.send", "other.send()",
    "if ok then c.send() end", "c = other; c.send()", "c.send = other; c.send()",
    "local c = {}; c.send()", "local function c() end", "c.send()();", "c.send{}",
])
def test_dynamic_dispatch_drops_calls(body):
    fn = _entry(_IMPORT + "c.first(); " + body)
    assert fn["calls"] == [] and fn["gaps"] == ["dynamic_dispatch"]


@pytest.mark.parametrize("source", ["require(name)", "local c = require(name); c.decode()",
                                    "local c = require('team.' .. name); c.decode()",
                                    "local c = require 'os'; c.exit()", "local require = other; require('team.codec')",
                                    "local c = require('team.codec'); local c = require('other'); c.decode()"])
def test_dynamic_imports_have_no_witness(source):
    fn = _entry(source)
    assert fn["calls"] == [] and fn["gaps"] == ["dynamic_import"]


@pytest.mark.parametrize("override", ["package.path='?.lua'", "package.searchers[1] = custom",
                                      "package.preload.codec = other", "package.loaded.codec = other",
                                      "package.cpath='x'", "_ENV = other", "local _ENV = other", "_G.require = custom"])
def test_search_overrides(override):
    fn = _entry(override + "\n" + _IMPORT + "c.decode()")
    assert fn["calls"] == [] and fn["gaps"] == ["search_path_override"]


@pytest.mark.parametrize("declaration", [
    "function M.send(c) return c.decode() end",
    "function M.send() local c = {}; c.decode() end",
    "function M.send() c.decode = other; return c.decode() end",
    "function M.send() return c:decode() end",
    "function M.send() return c.decode(nonlocalvalue) end",
])
def test_local_bindings_and_unknown_arguments_do_not_link(declaration):
    fn = _package(_PRELUDE + declaration + "\nreturn M")["functions"]["send"]
    assert fn["calls"] == [] and fn["gaps"] == ["dynamic_dispatch"]


@pytest.mark.parametrize("source", [
    "return {}", "local M = {}; return other", "local M = {}; return M; return M",
    "local M = {}; local M = {}; return M", "local M = {}; local M = require('other'); return M",
    "local c = require(name); local M = {}; return M", "package.path='x'; local M = {}; return M",
    _PRELUDE + "function c.send() return c.decode() end return M",
    _PRELUDE + "function M.a() end function M.a() end return M",
    _PRELUDE + "function M.a(x,x) end return M",
    _PRELUDE + "function M.a(_ENV) return c.decode() end return M",
    _PRELUDE + "function M.a() if x then return c.decode() end end return M",
    _PRELUDE + "function M.a() return 7end return M",
    _PRELUDE + "function M.a() return 7; c.decode() end return M",
    _PRELUDE + "function M.a() return function() end end return M",
    _PRELUDE + "function M.a() c.decode() return M",
    _PRELUDE + "c.decode(); return M",
    _PRELUDE + "setmetatable(M, other); return M",
    "local M = {}; return M()", "local _ENV = {}; return _ENV",
])
def test_package_rejections(source):
    with pytest.raises(ValueError):
        _package(source)


@pytest.mark.parametrize("raw", [b"\xff", b"\x00", b"\r", b"'", b"'\n'", b"'\\x41'", b"[[text]]", b"--[==[",
                                 b"(", b"[)", b")", b";" * 50_001, b" " * (1 + (256 << 10)),
                                 b"(" * 129 + b")" * 129, b"local = require('a')", b"end",
                                 b"return 1; return 2", b"\xef\xbb\xbf", b"\xe2\x80\xa8", b"require('$')\0"])
def test_reject_malformed_or_out_of_budget(raw):
    with pytest.raises(ValueError):
        lua.read(raw, entry=True)


def test_bytes_and_modes_are_strict():
    with pytest.raises(ValueError):
        lua.read(_IMPORT, entry=True)
    with pytest.raises(ValueError):
        lua.read(b"", entry=1)
    assert _entry(" " * (256 << 10)) == {"line": 1, "calls": [], "gaps": []}
