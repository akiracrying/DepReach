"""Authored raw SIL. These fixtures are data and are never compiled or executed."""
import pytest

from scripts import swift_sil


_APP = "$s3App5startyyF"
_TARGET = "$s8CodecKit6encodeyyF"
_OVERLOAD = "$s8CodecKit6encodeyySiF"
_TYPE = "$@convention(thin) () -> ()"
_INT = "$@convention(thin) (Int) -> ()"
_REF = f"%0 = function_ref @{_TARGET} : {_TYPE}"
_CALL = f"%1 = apply %0() : {_TYPE}"


def _function(*body, name=_APP, signature=_TYPE, block="bb0:"):
    return "\n".join((f"sil [ossa] @{name} : {signature} {{", block, *body,
                      "  %9 = tuple ()", "  return %9 : $()", f"}} // end sil function '{name}'"))


def _read(*items, module="App", signatures=None):
    raw = "\n".join(("sil_stage raw", *items)).encode()
    return swift_sil.read(raw, module, signatures=signatures)


def test_call_site_is_apply_not_nearest_declaration_or_reference():
    raw = "\r\n".join((
        "sil_stage raw", "import Swift", "import CodecKit", "public func start()", "// function_ref @other",
        _function(_REF, f"  %2 = function_ref @{_OVERLOAD} : {_INT}",
                  "  " + _CALL + " // id: %1", f"  %3 = apply %0() : {_TYPE}"),
        f"sil @{_TARGET} : {_TYPE}", f"sil @{_OVERLOAD} : {_INT}",
    )).encode()
    assert swift_sil.read(raw, "App") == {
        _APP: {"line": 6, "calls": [(_TARGET, 10), (_TARGET, 11)], "gaps": []},
    }


def test_swift_64_return_infers_type_from_the_ssa_value():
    body = _function(_REF, _CALL).replace("return %9 : $()", "return %9 // id: %10")
    assert _read(body)[_APP]["calls"] == [(_TARGET, 5)]


@pytest.mark.parametrize("returned", ["%2", "%0", "%9 : $Int", "%9 :"])
def test_return_still_requires_a_defined_value_of_the_declared_type(returned):
    with pytest.raises(ValueError):
        _read(_function(_REF, _CALL).replace("return %9 : $()", "return " + returned))


def test_exact_scalar_argument_selects_only_the_reviewed_overload():
    symbol = "$s3App5startyySiF"
    export = _function("  debug_value %0 : $Int, let, name \"i\"",
                       f"  %1 = function_ref @{_OVERLOAD} : {_INT}", f"  %2 = apply %1(%0) : {_INT}",
                       name=symbol, signature=_INT, block="bb0(%0 : $Int):")
    assert _read(export)[symbol] == {"line": 2, "calls": [(_OVERLOAD, 6)], "gaps": []}


def test_executable_entry_can_call_a_selected_function():
    argv = "UnsafeMutablePointer<Optional<UnsafeMutablePointer<Int8>>>"
    exported = f"""sil [ossa] @main : $@convention(c) (Int32, {argv}) -> Int32 {{
bb0(%0 : $Int32, %1 : ${argv}):
  %2 = function_ref @{_APP} : {_TYPE}
  %3 = apply %2() : {_TYPE}
  %4 = integer_literal $Builtin.Int32, 0
  %5 = struct $Int32 (%4 : $Builtin.Int32)
  return %5 : $Int32
}}"""
    functions = _read(exported, _function())
    assert functions["main"] == {"line": 2, "calls": [(_APP, 5)], "gaps": []}


@pytest.mark.parametrize("block", ["bb0(%0):", "bb0(%0 : Int):", "bb0(%0 : $Int):"])
def test_untyped_or_extra_arguments_cannot_hide_duplicate_values(block):
    with pytest.raises(ValueError):
        _read(_function(_REF, _CALL, block=block))


@pytest.mark.parametrize("signature", [_TYPE, "$@convention(c) (Int32) -> Int32",
                                       "$@convention(c) (Int32, UnsafeMutablePointer<Int8>) -> ()"])
def test_literal_main_requires_an_executable_abi(signature):
    with pytest.raises(ValueError):
        _read(_function(_REF, _CALL, name="main", signature=signature))


@pytest.mark.parametrize("suffix", ["yySiF", "yySuF", "yySbF", "yySfF", "yySdF", "yySSF", "SiyF"])
def test_forged_plain_overload_fails_even_when_reference_and_definition_agree(suffix):
    target = "$s8CodecKit6encode" + suffix
    with pytest.raises(ValueError):
        _read(_function(name=target), module="CodecKit")
    with pytest.raises(ValueError):
        _read(_function(_REF.replace(_TARGET, target), _CALL))


def test_unlabelled_argument_and_result_can_be_passed_through():
    raw = """sil [ossa] @$s3App4testySbSiF : $@convention(thin) (Int) -> Bool {
bb0(%0 : $Int):
  %1 = function_ref @$s8CodecKit4testySbSiF : $@convention(thin) (Int) -> Bool
  %2 = apply %1(%0) : $@convention(thin) (Int) -> Bool
  return %2 : $Bool
}"""
    assert _read(raw)["$s3App4testySbSiF"]["calls"] == [("$s8CodecKit4testySbSiF", 5)]


@pytest.mark.parametrize("reverse", [True, False])
def test_private_functions_do_not_cross_module_boundaries(reverse):
    private = _function(name=_TARGET).replace("sil [ossa]", "sil private [ossa]")
    modules = [("App", _function(_REF, _CALL)), ("CodecKit", private)]
    if reverse:
        modules.reverse()
    signatures = {}
    with pytest.raises(ValueError):
        for module, data in modules:
            _read(data, module=module, signatures=signatures)


def test_declaration_only_and_table_entries_do_not_introduce_definitions_or_edges():
    assert _read(f"sil @{_APP} : {_TYPE}", f"sil @{_TARGET} : {_TYPE} {{", "}") == {}
    table = f"sil_vtable Example {{\n  #Example.encode: {_TYPE} : @{_TARGET}\n}}"
    assert _read(table, _function(_REF, " // " + _CALL))[_APP]["calls"] == []


@pytest.mark.parametrize("operation,gap", [
    ("%2 = apply %7() : " + _TYPE, "swift_indirect_call"),
    ("%2 = partial_apply %0() : " + _TYPE, "swift_indirect_call"),
    ("%2 = thin_to_thick_function %0 : " + _TYPE + " to $@callee_guaranteed () -> ()", "swift_indirect_call"),
    ("%2 = witness_method $P, #P.encode : " + _TYPE, "swift_dynamic_dispatch"),
    ("%2 = class_method %5 : $Codec, #Codec.encode : " + _TYPE, "swift_dynamic_dispatch"),
    ("%2 = dynamic_function_ref @" + _TARGET + " : " + _TYPE, "swift_dynamic_dispatch"),
    ("cond_fail %4 : $Builtin.Int1, \"index\"", "swift_unsupported_instruction"),
    ("hop_to_executor %4 : $Actor", "swift_unsupported_instruction"),
])
def test_unknown_continuation_does_not_invent_a_call(operation, gap):
    result = _read(_function(_REF, operation, _CALL))[_APP]
    assert result == {"line": 2, "calls": [], "gaps": [gap]}


def test_only_the_proven_prefix_before_control_transfer_survives():
    body = _function(_REF, _CALL, "cond_br %4, bb1, bb2", "bb1:", f"%5 = apply %0() : {_TYPE}",
                     "br bb2", "bb2:")
    assert _read(body)[_APP] == {"line": 2, "calls": [(_TARGET, 5)], "gaps": ["swift_control_flow"]}


def test_unknown_caller_does_not_contaminate_other_functions():
    async_fn = _function(_REF, _CALL, signature="$@convention(thin) @async () -> ()")
    idle = "$s3App4idleyyF"
    result = _read(async_fn, _function(name=idle))
    assert result[_APP] == {"line": 2, "calls": [], "gaps": ["swift_unsupported_signature"]}
    assert result[idle]["gaps"] == []


@pytest.mark.parametrize("value", ["$s5Apple5startyyF", "$s03App5startyyF", "$s3app5startyyF",
                                    "$s3App", "$s3App!", "$s3App\n", "$s3App" + "0" * 1019,
                                    "$s3App\u0430", "main", None, True])
def test_module_identity_is_exact_and_bounded(value):
    assert not swift_sil.owns("App", value)
    assert swift_sil.owns("App", _APP)
    assert not swift_sil.owns(None, _APP)


@pytest.mark.parametrize("raw", [
    b"", b"sil_stage canonical", b"sil_stage raw\nsil_stage raw", b"sil_stage raw\n// \xff",
    b"sil_stage raw\n// \0", b"sil_stage raw\n// \rhidden", b"sil_stage raw\n" + b"x" * 16385,
], ids=["empty", "wrong-stage", "duplicate-stage", "invalid-utf8", "nul", "bare-cr", "line-limit"])
def test_reject_wrong_stage_corrupt_text_or_excessive_input(raw):
    with pytest.raises(ValueError):
        swift_sil.read(raw, "App")


def test_module_budget_applies_even_to_blank_lines_and_comments():
    with pytest.raises(ValueError):
        swift_sil.read(b"sil_stage raw\n" + b"\n" * 500000, "App")
    with pytest.raises(ValueError):
        swift_sil.read(b"sil_stage raw\n//" + b"x" * (16 << 20), "App")


@pytest.mark.parametrize("items", [
    [_function(), _function()], [_function(name=_TARGET)], [_function(name="arbitraryName")],
    [_function(_REF, _REF, _CALL)], [_function(_REF, "%0 = tuple ()", _CALL)],
    [_function(_REF, _CALL.replace("() : ", "(%0) : "))], [_function(_REF, _CALL.replace(_TYPE, _INT))],
    [_function(_REF, _CALL), f"sil @{_TARGET} : {_INT}"],
    [_function().split("return")[0] + "}"], [_function().split("}")[0]], [_function("bb0:")],
    [_function(block="bb2:")], [_function("return %0 : $()", _REF, _CALL)],
    [_function().replace(f"'{_APP}'", f"'{_TARGET}'")], [_function(_function())],
    ["/*", _function(_REF, _CALL), "*/"], ["sil_vtable Sample {", _function(), "}"],
    ["sil unsupported @bad"], ["sil_vtable Sample {"], ["bb0:"], [_REF],
])
def test_malformed_or_ambiguous_evidence_is_rejected(items):
    with pytest.raises(ValueError):
        _read(*items)


@pytest.mark.parametrize("reverse", [True, False])
def test_definition_must_match_each_other_modules_reference_type(reverse):
    modules = [("App", _function(_REF, _CALL)),
               ("CodecKit", _function(name=_TARGET, signature=_INT, block="bb0(%0 : $Int):"))]
    signatures = {}
    if reverse:
        modules.reverse()
    with pytest.raises(ValueError):
        for module, data in modules:
            _read(data, module=module, signatures=signatures)


def test_budget_overflow_rejects_the_module_without_partial_results(monkeypatch):
    monkeypatch.setattr(swift_sil, "_LIMIT_CALLS", 1)
    with pytest.raises(ValueError):
        _read(_function(_REF, _CALL, _CALL.replace("%1 =", "%2 =")))
    monkeypatch.setattr(swift_sil, "_LIMIT_FUNCTIONS", 1)
    with pytest.raises(ValueError):
        _read(_function(), _function(name="$s3App4idleyyF"))
