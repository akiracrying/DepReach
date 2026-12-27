"""Authored token exports for conventional Julia methods. No interpreter required."""
import re

import pytest

from scripts import julia_syntax as syntax


def _tokens(raw: bytes):
    """Emit the byte ranges used by the Julia 1.13 fixture producer."""
    keywords = {"module", "end", "function", "return", "import", "export"}
    result = []
    for token in re.finditer(rb"#[^\r\n]*|[A-Za-z_]\w*!?|\d+|::|\S", raw):
        if token[0].startswith(b"#"):
            continue
        word = token[0].decode("utf-8", errors="replace")
        kind = word
        if word.isdigit():
            kind = "Integer"
        elif word not in keywords and (word[0].isalpha() or word.startswith("_")):
            kind = "Identifier"
        result.append([kind, token.start() + 1, token.end()])
    return result


def _parse(text):
    raw = text.encode("utf-8")
    return syntax.parse(raw, _tokens(raw))


def _unit(text):
    return _parse("module Demo\nimport Gateway\n" + text + "\nend")


@pytest.mark.parametrize("name", ["Z", "Gateway", "Codec_jll", "X" * 63, "Package_37"])
def test_module_names(name):
    assert syntax.valid_module(name)


@pytest.mark.parametrize("name", ["", "A" * 64, "a", "One.Two", "../Gateway", "Core", "Base", "Main", "CON",
                                  "Con", "LPT5", "Nul", "Aux", "PrN", "Com9", "Int!", "_T", "X\n", "Δ", 1, None, {}])
def test_module_names_outside_profile(name):
    assert not syntax.valid_module(name)


@pytest.mark.parametrize("name", ["z", "z" * 63 + "!", "helper01", "encode!", "with_name"])
def test_symbol_names(name):
    assert syntax.valid_symbol(name)


@pytest.mark.parametrize("name", ["", "a" * 64, "A", "A.x", "1a", "f!!", "_run", "f?", "x\n", "α", "module", "new",
                                  "return", "function", "macro", "as", "public", "local", "let", "include", "eval",
                                  "ccall", "llvmcall", "in", None, True, 0, []])
def test_reserved_or_invalid_symbol_names(name):
    assert not syntax.valid_symbol(name)


def test_native_offsets_count_original_bytes_including_unicode_and_crlf():
    raw = "module Demo\r\nimport Codec_jll\r\n# α 😎\r\nexport codec!, apply\r\ncodec!(x) = Codec_jll.encode(x)\napply() = 0\nend".encode()
    records = _tokens(raw)
    assert records[4:8] == [["export", 43, 48], ["Identifier", 50, 55], [",", 56, 56], ["Identifier", 58, 62]]
    module = syntax.parse(raw, records)
    assert module.name == "Demo" and module.imports == {"Codec_jll"} and module.exports == {"codec!", "apply"}
    assert module.functions == (
        syntax.Definition("codec!", 5, ("x",), False, (syntax.Call("Codec_jll", "encode", 5, 1),), ()),
        syntax.Definition("apply", 6, (), False, (), ()),
    )
    records[4][1] -= 1
    with pytest.raises(ValueError):
        syntax.parse(raw, records)


def test_local_calls_qualified_calls_and_overloaded_heads_keep_exact_sites():
    module = _unit("""import Alpha, Beta
export send!
function send!(value, opts)
    local_step(value) # Codec.encode(value)
    Gateway.forward!(value, opts)
    return local_step(100)
end
local_step(y::Int) = y
local_step(y::String) = y
local_step() = 0
""")
    assert module.imports == {"Alpha", "Beta", "Gateway"}
    direct, integer, string, other = module.functions
    assert (direct.line, direct.formals, direct.typed, direct.gaps) == (5, ("value", "opts"), False, ())
    assert direct.calls == (syntax.Call(None, "local_step", 6, 1), syntax.Call("Gateway", "forward!", 7, 2),
                            syntax.Call(None, "local_step", 8, 1))
    assert integer.typed and string.typed and not other.typed
    assert integer.symbol == string.symbol == other.symbol == "local_step"
    assert integer.line != string.line and len(other.formals) == 0


def test_import_and_method_declaration_cannot_create_a_call():
    module = _unit("# Gateway.forward(0)\nunused(x) = Gateway.forward(x)\nstart(x) = x\n")
    unused, start = module.functions
    assert unused.calls == (syntax.Call("Gateway", "forward", 4, 1),)
    assert start.calls == () and start.gaps == ()


@pytest.mark.parametrize("body,reason", [
    ("start(Gateway) = Gateway.forward(1)", "shadowed_binding"),
    ("start(x) = x.forward(1)", "shadowed_binding"),
    ("start(f) = f(1)", "dynamic_call"),
    ("start(f!) = f!(0)", "dynamic_call"),
    ("start(F) = F(0)", "dynamic_call"),
    ("start(_f) = _f(0)", "dynamic_call"),
    ("start(x) = @trace Gateway.forward(x)", "macro_expansion"),
    ("function start(x)\nGateway = x\nreturn Gateway.forward(1)\nend", "shadowed_binding"),
    ("function start(x)\nGateway.forward(x)\nGateway = x\nend", "shadowed_binding"),
    ("function start(x)\n@trace x\nreturn Gateway.forward(1)\nend", "macro_expansion"),
    ("function start(x)\nhelper = x\nreturn helper(1)\nend", "shadowed_binding"),
    ("function start(f)\nf(1)\nGateway.forward(1)\nend", "dynamic_call"),
])
def test_indirect_names_and_local_rebinding_do_not_become_edges(body, reason):
    method, = _unit(body).functions
    assert method.gaps == (reason,) and reason in syntax.GAPS
    assert method.calls == ()


@pytest.mark.parametrize("text", [
    "", "module Demo", "module Demo\nend", "module Demo\nf() = 1", "baremodule Demo\nf() = 1\nend",
    "module Base\nf() = 1\nend", "module Demo\nf() = 1\nend\nx = 2", "module Demo\nf() = 1\nend\nmodule T\nend",
    "module Demo\nf() = 1\nend\nend", "module A.B\nf(x)=x\nend", "module A\nmodule B\nf()=1\nend\nend",
])
def test_file_must_describe_one_complete_module(text):
    with pytest.raises(ValueError):
        _parse(text)


@pytest.mark.parametrize("text", [
    "using X\nstart(x)=x", "include(x)\nstart(x)=x", "@trace start(x) = x",
    "import Gateway\nstart(x)=x", "import Demo\nstart(x)=x", "import Core\nstart(x)=x",
    "export missing\nstart(x)=x", "export start, start\nstart(x)=x", "export start,\nstart(x)=x",
    "start(x)=x\nimport New", "start(x)=x\nexport start", "Gateway = Other\nstart(x) = Gateway.forward(x)",
    "Gateway.start(x) = x", "start(x,x)=x", "start(x,) = x", "start(x y)=x", "start(,) = 1",
    "start(x::) = x", "start(x::T::U) = x", "start(x::Base.Int) = x", "start((x))=x", "start (x)=x",
    "start(x = 0)=x", "start() =", "start(x)=x;Gateway.forward(x)", "start(x)=Gateway.forward (x)",
    "start(x)=Gateway .forward(x)", "start(x)=Gateway. forward(x)", "start(x)=Gateway.forward.(x)",
    "start(x)=Gateway.forward(y)", "start(x)=Gateway.forward(01)", "start(x)=Gateway.forward(1000000000)",
    "start(x)=Gateway.forward(x,)", "start(x)=Gateway.forward(x y)", "start(x)=Gateway.forward(helper(x))",
    "start(x)=Gateway.forward(x)!", "start(x)=Gateway.forward(x) other(x)", "start(x)=x!=x",
    "start(x)=x==x", "start(x)=@ trace Gateway.forward(x)", "start(x)=@trace", "start(x)=@eval forward(x)",
    "start(x)=@trace!Gateway.forward(x)", "start(x)=@trace!1", "start(x)=F(x)", "start(x)=_f(x)",
    "start(x)=globalValue", "start(x)=include(x)", "start(x) = eval(x)", "start(x) = ccall(x)",
    'start(x)="Gateway.forward(x)"', "start(x)=x #=\nmethod(x)=Gateway.forward(x)\n=#",
    "start(x)=x\n#= commented\nmethod(x)=Gateway.forward(x)\n=#", "start(x)=x\rmethod(x)=Gateway.forward(x)",
    "start(x)=x\nend\nGateway.forward(x)", "function f(x)\nend", "function f(x)\nreturn x",
    "function f(x)\nreturn x\nGateway.forward(x)\nend", "function f(x)\nGateway =\nend",
    "function f(x)\nif x\nGateway.forward(x)\nend\nend", "start(x)=Gateway.forward(☃)",
    "start(x)=Gateway.\nforward(x)", "function f(x)\nreturn\nend", "start(x) = Gateway.forward(",
])
def test_unsupported_syntax_does_not_yield_a_partial_module(text):
    with pytest.raises(ValueError):
        _unit(text)


def test_at_most_32_positional_parameters_and_arguments():
    args = ",".join("a" + str(i) for i in range(32))
    method, = _unit(f"f({args}) = g({args})").functions
    assert len(method.formals) == method.calls[0].arity == 32
    for declaration in (f"f({args},x) = 0", f"f({args}) = g({args},1)"):
        with pytest.raises(ValueError):
            _unit(declaration)


@pytest.mark.parametrize("raw", [b"", b"\xef\xbb\xbfmodule M\nf()=1\nend", b"module M\n#\x00\nf()=1\nend",
                                 b"module M\n#\xfe\nf()=1\nend", b"module M\nf()=1\nend\n#" + b"x" * (1 << 20)])
def test_bad_files_rejected_before_projection(raw):
    with pytest.raises(ValueError):
        syntax.parse(raw, _tokens(raw))


def test_changed_tokens_are_rejected_even_when_the_unmodified_export_parses():
    raw = b"module Demo\nstart!(x) = Gateway.forward(x)\nend"
    records = _tokens(raw)
    assert syntax.parse(raw, records).functions[0].calls
    for index, (kind, start, end) in enumerate(records):
        for changed in ([], [[kind, start - 1, end]], [["unknown", start, end]], [[kind, start, end + 1]],
                        [[kind, float(start), end]], [[kind, start, float(end)]], [[kind, start, end, None]],
                        [(kind, start, end)], [None]):
            with pytest.raises(ValueError):
                syntax.parse(raw, records[:index] + changed + records[index + 1:])
    for changed in (tuple(records), [], records * 2, records[::-1], records * 10_000,
                    [["module", True, 6], *records[1:]], records + [["Identifier", 1, 1]]):
        with pytest.raises(ValueError):
            syntax.parse(raw, changed)
