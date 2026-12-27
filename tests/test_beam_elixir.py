"""Portable OTP 27 symbol and control-flow checks for the Elixir reader."""
import pytest

from scripts import beam_file as beam
from tests.test_beam_file import _atoms, _CALL, _file, _parts, _RET, _words


_APP = "Elixir.Demo.App"
_CODEC = "Elixir.Sample.Codec"
_LOCAL = bytes([6, 16, 69])  # call_only 1, label 4


def _raw(body=_LOCAL, *, module=_APP, entry="start!", helper="valid?", owner=_CODEC, target="encode!", **kw):
    names = _atoms(*(name.encode() for name in (module, entry, helper, owner, target)))
    return _file(_parts(body, names=names, **kw))


def _reject(raw):
    with pytest.raises(ValueError, match="^Invalid or unsupported BEAM module$"):
        beam.read(raw, elixir=True)


@pytest.mark.parametrize("module", ["Elixir.A", "Elixir.Foo0.A_1Z", "Elixir." + "A" * 243])
def test_compiled_alias_requires_the_elixir_profile(module):
    raw = _raw(module=module)
    assert beam.elixir_module(module) and not beam.valid_atom(module)
    assert beam.read(raw, elixir=True).name == module
    with pytest.raises(ValueError):
        beam.read(raw)


@pytest.mark.parametrize("module", [
    "", "Elixir", "Elixir.", "App", "Elixir..App", "Elixir.App.", "Elixir./App", "Elixir.A..B",
    "Elixir.A/b", "Elixir.A\\B", "Elixir.A B", "Elixir.app", "Elixir.A.0", "Elixir.A.Ü",
    "Elixir.A\n", "Elixir.A@", "Elixir." + "A" * 244,
])
def test_bad_alias_in_header_or_import_rejects_the_module_even_when_unused(module):
    assert not beam.elixir_module(module)
    _reject(_raw(module=module))
    _reject(_raw(_RET, owner=module, local=_RET))


@pytest.mark.parametrize("name", ["run", "a?", "do2_it!", "a" * 255, "a" * 254 + "!"])
def test_elixir_name_is_preserved_in_local_and_external_calls(name):
    # Both functions share one name in the atom table, but have different owners.
    module = beam.read(_raw(helper=name, imports=_words(1, 4, 3, 1)), elixir=True)
    functions = beam.link({_APP: module})[_APP].functions
    assert beam.elixir_function(name)
    assert functions["start!", 0] == beam.Function(True, (beam.Call(_APP, name, 1, "call_only", 8),), ())
    assert functions[name, 1] == beam.Function(False, (beam.Call(_CODEC, name, 1, "call_ext_only", 19),), ())


@pytest.mark.parametrize("name", [
    "", "A", "1a", "_foo", "@foo", "a@A", "a.b", "?", "a?!", "a!b", "a\n", "a/b", "aβ",
    "MACRO-bad-name", "-inlined-untrusted/1-",
])
def test_invalid_symbols_cannot_hide_in_an_unreached_function(name):
    assert not beam.elixir_function(name)
    _reject(_raw(_RET, helper=name))
    _reject(_raw(_RET, target=name))


@pytest.mark.parametrize("value", [None, True, 5, {}, [], b"Elixir.Codec"])
def test_identity_predicates_require_text(value):
    assert not beam.elixir_module(value)
    assert not beam.elixir_function(value)


@pytest.mark.parametrize("name", [
    "__info__", "__protocol__", "__impl__", "behaviour_info", "module_info", "MACRO-sample",
    "-inlined-__info__/1-", "-inlined-__impl__/1-", "-inlined-__protocol__/1-", "-inlined-behaviour_info/1-",
])
def test_generated_functions_are_decoded_but_ineligible_for_review(name):
    assert not beam.elixir_function(name)
    module = beam.read(_raw(helper=name), elixir=True)
    assert module.functions["start!", 0].calls[0].function == name
    assert module.functions[name, 1].calls[0].module == _CODEC
    # Compiler-generated bodies still affect normal successors and must be valid.
    recursive = beam.read(_raw(bytes([4, 16, 69]) + _CALL, helper=name, local=_LOCAL), elixir=True)
    calls = beam.link({_APP: recursive})[_APP].functions["start!", 0].calls
    assert [call.function for call in calls] == [name]
    _reject(_raw(_RET, helper=name, local=bytes([255])))


def test_metadata_and_macro_exports_have_a_bounded_shape():
    assert not beam.elixir_function("a" * 255 + "?")
    _reject(_raw(entry="__info__"))
    _reject(_raw(entry="MACRO-sample"))
    _reject(_raw(_RET, target="module_info", imports=_words(1, 4, 5, 2), local=_RET))


def test_ordinary_erlang_imports_do_not_change_either_module_profile():
    module = beam.read(_raw(_CALL, owner="other_app", target="convert"), elixir=True)
    assert module.functions["start!", 0].calls == (beam.Call("other_app", "convert", 1, "call_ext_only", 8),)
    _reject(_raw(module="other_app", entry="start", helper="valid", owner="codec", target="encode"))
    _reject(_raw(owner="erlang", target="!"))
    _reject(_raw(owner="other_app", target="encode!"))
    with pytest.raises(ValueError):
        beam.read(_raw(module="main", entry="start", helper="valid", target="encode"))


@pytest.mark.parametrize("opcodes,gaps", [
    (_RET, ()), (bytes([113, 0, 0]), ("dynamic_apply",)), (bytes([75, 0, 19]), ("dynamic_fun",)),
])
def test_an_import_or_an_unrelated_private_function_cannot_resolve_dynamic_calls(opcodes, gaps):
    module = beam.read(_raw(opcodes), elixir=True)
    assert module.functions["start!", 0] == beam.Function(True, (), gaps)
    assert module.functions["valid?", 1].calls[0].function == "encode!"


def test_protocol_helper_import_is_exact_and_never_approved():
    body = bytes([78, 32, 0])
    kwargs = dict(owner="Elixir.Protocol", target="__concat__", local=_RET)
    module = beam.read(_raw(body, imports=_words(1, 4, 5, 2), **kwargs), elixir=True)
    call, = module.functions["start!", 0].calls
    assert (call.module, call.function, call.arity) == ("Elixir.Protocol", "__concat__", 2)
    assert not beam.elixir_function(call.function)
    _reject(_raw(_CALL, **kwargs))
    _reject(_raw(body, target="__concat__", imports=_words(1, 4, 5, 2), local=_RET))


def test_map_extraction_preserves_both_successors_in_elixir_only():
    # get_map_elements f5 x0 [atom 2 => x1, atom 3 => x2]
    body = bytes([158, 85, 3, 23, 64, 34, 19, 50, 35]) + _LOCAL + bytes([1, 80]) + _CALL
    header = _words(16, 0, 178, 6, 2)
    module = beam.read(_raw(body, header=header), elixir=True)
    assert beam.link({_APP: module})[_APP].functions["start!", 0].calls == (
        beam.Call(_APP, "valid?", 1, "call_only", 17),
        beam.Call(_CODEC, "encode!", 1, "call_ext_only", 22),
    )
    with pytest.raises(ValueError):
        beam.read(_file(_parts(body, header=header)))


@pytest.mark.parametrize("args", [
    [5, 3, 23, 32, 34, 19],   # absent failure target
    [69, 3, 23, 32, 34, 19],  # foreign label
    [21, 34, 23, 32, 34, 19],  # map operand is an atom
    [21, 3, 23, 0],  # no pairs
    [21, 3, 23, 16, 34],  # incomplete pair
    [21, 3, 23, 32, 98, 19],  # invalid key atom
    [21, 3, 23, 32, 34, 34],  # destination is an atom
])
def test_map_extraction_validates_keys_destinations_and_failure_labels(args):
    _reject(_raw(bytes([158, *args]) + _RET))
