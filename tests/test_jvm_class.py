"""Small synthetic class files. Never feed their bytecode to a JVM."""
import struct

import pytest

from scripts.jvm_class import Call, Method, parse, valid_descriptor, valid_name, valid_owner


def _u(value):
    return struct.pack(">H", value)


def _i(value):
    return struct.pack(">i", value)


def _utf(raw):
    return b"\x01" + _u(len(raw)) + raw


_CP = [
    _utf(b"sample/Main"), b"\x07" + _u(1), _utf(b"java/lang/Object"), b"\x07" + _u(3),
    _utf(b"start"), _utf(b"()V"), _utf(b"Code"),
    _utf(b"sample/Codec"), b"\x07" + _u(8), _utf(b"encode"), _utf(b"(I)V"),
    b"\x0c" + _u(10) + _u(11), b"\x0a" + _u(9) + _u(12),
    _utf(b"(Ljava/lang/String;)V"), b"\x0c" + _u(10) + _u(14), b"\x0a" + _u(9) + _u(15),
]
_CALL = b"\xb8" + _u(13)
_RETURN = b"\xb1"


def _class(code=_RETURN, *, pool=_CP, major=61, flags=9, handlers=b"", class_attrs=(), method_attrs=(), fields=()):
    body = _u(2) + _u(300) + _i(len(code)) + code + _u(len(handlers) // 8) + handlers + _u(0)
    attr = _u(len(method_attrs) + bool(code)) + b"".join(method_attrs)
    if code:
        attr += _u(7) + _i(len(body)) + body
    return (b"\xca\xfe\xba\xbe" + _u(0) + _u(major) + _u(len(pool) + 1) + b"".join(pool)
            + _u(33) + _u(2) + _u(4) + _u(0) + _u(len(fields)) + b"".join(fields)
            + _u(1) + _u(flags) + _u(5) + _u(6)
            + attr + _u(len(class_attrs)) + b"".join(class_attrs))


def _method(code, **kwargs):
    return parse(_class(code, **kwargs), java=17).methods["start", "()V"]


def test_synthetic_method_attribute_preserves_bridge_calls_and_scope():
    pool = [*_CP, _utf(b"Synthetic")]
    marker = _u(17) + _i(0)
    code = b"\x03" + _CALL + _RETURN
    flagged = _method(code, flags=0x1049)
    assert flagged.access == 0x1049 and flagged.calls[0].name == "encode"
    assert _method(code, flags=0x49, pool=pool, method_attrs=[marker]) == flagged
    assert _method(code, flags=0x1049, pool=pool, method_attrs=[marker]) == flagged
    assert _method(code, flags=0x49, pool=pool, class_attrs=[marker]).access == 0x49
    with pytest.raises(ValueError):
        _method(code, pool=pool, method_attrs=[_u(17) + _i(1) + b"x"])


def test_constant_pool_and_invocation_operands_preserve_the_exact_overload():
    raw = _class(b"\x03" + _CALL + b"\x01\xb8" + _u(16) + _RETURN)
    item = parse(raw, java=17)
    assert (item.owner, item.major, item.access) == ("sample/Main", 61, 33)
    assert item.methods == {("start", "()V"): Method(9, (
        Call("sample/Codec", "encode", "(I)V", "invokestatic", 1),
        Call("sample/Codec", "encode", "(Ljava/lang/String;)V", "invokestatic", 5),
    ), ())}
    for stop in range(len(raw)):
        with pytest.raises(ValueError):
            parse(raw[:stop], java=17)


def test_modified_utf8_including_surrogate_pairs_and_an_unrelated_embedded_nul():
    pool = list(_CP)
    pool[0] = _utf("sample/École$Inner".encode())
    pool[9] = _utf(b"\xed\xa0\x81\xed\xb0\x80")  # U+10400
    pool.append(_utf(b"x\xc0\x80y"))
    item = parse(_class(b"\x03" + _CALL + _RETURN, pool=pool), java=17)
    assert item.owner == "sample/École$Inner"
    assert item.methods["start", "()V"].calls[0].name == "\U00010400"


@pytest.mark.parametrize("value", ["", "a.b", "a//b", "/a", "../a", "foo/", "a;b", "a\\b", "a\nb", 7])
def test_limited_internal_names(value):
    assert not valid_owner(value) and not valid_name(value)


@pytest.mark.parametrize("name", [
    "box-impl", "equals-impl0", "toString-impl$default", "add-7apg3OU", "any--ajY-9A",
    "copyInto--B0-L2c$default", "getDays-UwyO8pc$annotations", "getNEG_INFINITE-UwyO8pc$kotlin_stdlib",
    "access$getModCount$p$s-2084097795", "minWithOrThrow-U", "Écrire-xj2QHRw",
])
def test_kotlin_method_identity_keeps_the_exact_suffix_on_declarations_and_calls(name):
    pool = list(_CP)
    pool[4] = pool[9] = _utf(name.encode())
    cls = parse(_class(b"\x03" + _CALL + _RETURN, pool=pool), java=17)
    call, = cls.methods[name, "()V"].calls
    assert call.name == name and call.descriptor == "(I)V"
    assert not valid_owner("sample/" + name)


@pytest.mark.parametrize("name", [
    "-impl", "get-impl0", "get-impl$unknown", "bad-name", "foo-U", "get-Aa5vz7p", "a" * 252 + "-impl",
    "../get-impl", "get/one-impl", "get-Aa5vz7o\n", "a-b-Aa5vz7o", "access$get$s-12345678901",
    "notAccess$s-2084097795", "get-impl;other", "get\u202e-impl", "<init>-impl", "get-Aa5vz7o$default/../",
])
def test_kotlin_method_grammar_rejects_unsafe_and_unmodeled_names(name):
    assert not valid_name(name)
    pool = list(_CP)
    pool[9] = _utf(name.encode())
    with pytest.raises(ValueError):
        parse(_class(pool=pool), java=17)


@pytest.mark.parametrize("reference", [False, True])
@pytest.mark.parametrize("name,allowed", [
    ("$$v$c$kotlin-UIntArray$-$this$asList$0", True),
    ("$$v$c$kotlin-ULongArray$-$this$asList$0", True),
    ("$$v$c$kotlin-UIntArray$-$this$asList$0../", False),
    ("$$v$c$kotlin-UIntArray$-$this$asList$0\n", False),
    ("get-impl", False),
])
def test_unsigned_array_capture_does_not_relax_other_fields_or_owners(name, allowed, reference):
    pool = [*_CP, _utf(name.encode()), _utf(b"[I")]
    fields = []
    if reference:
        pool.extend([b"\x0c" + _u(17) + _u(18), b"\x09" + _u(2) + _u(19)])
    else:
        fields.append(_u(0x1010) + _u(17) + _u(18) + _u(0))
    assert not valid_owner(name)
    raw = _class(pool=pool, fields=fields)
    if allowed:
        assert parse(raw, java=17).owner == "sample/Main" and not valid_name(name)
    else:
        with pytest.raises(ValueError):
            parse(raw, java=17)


@pytest.mark.parametrize("value", [
    "()V", "(D[[Ljava/lang/String;[B)J", "(I)Ljava/lang/String;", "([[[J)[Z", "(" + "J" * 127 + "I)V",
])
def test_full_method_descriptors(value):
    assert valid_descriptor(value)


@pytest.mark.parametrize("value", [
    None, [], "", "V", "(V)V", "(I)Vx", "()VV", "(IV", "(", "(L;)V", "(Lx)V", "(L/foo;)V",
    "()Ljava.lang.String;", "()Lx/y", "()[V", "(" + "[" * 256 + "B)V", "(" + "J" * 128 + ")V",
])
def test_reject_invalid_method_descriptors(value):
    assert not valid_descriptor(value)


@pytest.mark.parametrize("prefix", [
    b"\x11\xb8\x00\x57", b"\xc4\x84\x01\x00\xb8\x00", b"\xc4\x15\x01\x00\x57",
    b"\x10\xb8\x57", b"\x84\x00\xb8",
])
def test_operand_bytes_are_never_calls(prefix):
    assert _method(prefix + _RETURN).calls == ()
    call, = _method(prefix + b"\x03" + _CALL + _RETURN).calls
    assert call.offset == len(prefix) + 1


@pytest.mark.parametrize("prefix", [
    b"\xa7\x00\x07", b"\xc8" + _i(9), b"\xb1", b"\x01\xbf",
])
def test_no_fallthrough_into_dead_tails(prefix):
    assert _method(prefix + b"\x03" + _CALL + _RETURN).calls == ()


def test_cycles_and_conditional_successors_terminate():
    assert _method(b"\xa7\x00\x00").calls == ()
    assert _method(b"\x03\x99\xff\xff\x03" + _CALL + _RETURN).calls[0].offset == 5


@pytest.mark.parametrize("table", [False, True])
def test_switch_alignment_and_only_valid_branch_targets(table):
    # Switch at offset 1, two padding bytes, both case and default at offset 24.
    prefix = b"\x03" + (b"\xaa" if table else b"\xab") + b"\0\0" + _i(23)
    fields = (_i(-2) + _i(-2)) if table else (_i(1) + _i(-2))
    dead = prefix + fields + _i(23) + b"\x03" + _CALL + _RETURN
    assert _method(dead).calls == ()
    live = prefix + fields + _i(19) + b"\x03" + _CALL + _RETURN
    assert _method(live).calls[0].offset == 21


def test_exception_only_and_native_bodies_preserve_gaps():
    code = _RETURN + b"\x57\x03" + _CALL + _RETURN
    result = _method(code, handlers=_u(0) + _u(1) + _u(1) + _u(0))
    assert result == Method(9, (), ("exception_handler",))
    assert _method(b"", flags=0x109) == Method(0x109, (), ("missing_body",))


def test_invocation_kinds_and_interface_parameter_slots():
    pool = [*_CP, b"\x0b" + _u(9) + _u(12)]
    code = b"\x01\x03\xb9" + _u(17) + b"\x02\0" + _RETURN
    invoke, = _method(code, pool=pool).calls
    assert invoke.opcode == "invokeinterface" and invoke.offset == 2 and invoke.interface_ref
    class_call, = _method(b"\x03" + _CALL + _RETURN).calls
    interface_call, = _method(b"\x03\xb8" + _u(17) + _RETURN, pool=pool).calls
    assert class_call.opcode == interface_call.opcode == "invokestatic"
    assert interface_call.interface_ref and not class_call.interface_ref
    for bad in (b"\x01\x00", b"\x02\x01"):
        with pytest.raises(ValueError):
            _method(code[:-3] + bad + _RETURN, pool=pool)


def test_invokedynamic_marks_a_gap_even_when_a_handle_identifies_a_method():
    pool = [*_CP, b"\x0f\x06" + _u(13), b"\x12" + _u(0) + _u(12), _utf(b"BootstrapMethods")]
    attr = _u(19) + _i(6) + _u(1) + _u(17) + _u(0)
    code = b"\x03\xba" + _u(18) + b"\0\0" + _RETURN
    assert _method(code, pool=pool, class_attrs=[attr]) == Method(9, (), ("invokedynamic",))
    with pytest.raises(ValueError):
        _method(code, pool=pool)


@pytest.mark.parametrize("code", [
    b"\x00", b"\xff", b"\xc4\x00", b"\xc4\x84\x01", b"\xb8\x00\x00", b"\xb8\x00\x01",
    b"\xb8\xff\xff", b"\xb9\x00\x0d\x02\0", b"\xba\x00\x0d\0\0", b"\xbc\x03",
    b"\xab\0\0\0" + _i(0) + _i(0x7fffffff), b"\xaa\0\0\0" + _i(0) + _i(-0x80000000) + _i(0x7fffffff),
    b"\xaa\0\x01\0" + _i(0) * 4, b"\xab\0\0\0" + _i(0) + _i(2) + _i(0) * 4,
    b"\xa7\xff\xff", b"\xa7\0\x01", b"\xa7\0\x03", b"\x99\0\0", b"\xa9\0",
])
def test_invalid_or_unbounded_instruction(code):
    with pytest.raises(ValueError):
        _method(code)


@pytest.mark.parametrize("raw", [
    _class() + b"x", _class(major=62), _class(major=44), _class(flags=0x401),
    _class(flags=3), _class(flags=0x0409, code=b""), _class(b"\x03\xac"),
    _class(b""), _class(_RETURN, handlers=_u(0) * 4),
    _class(pool=[*_CP, b"\x07" + _u(0)]), _class(pool=[*_CP, b"\x07" + _u(2)]),
    _class(pool=[*_CP, b"\x0a" + _u(1) + _u(12)]), _class(pool=[*_CP, b"\x0a" + _u(2) + _u(9)]),
    _class(pool=[*_CP, b"\x05" + bytes(8)]), _class(pool=[*_CP, b"\x02"]),
    _class(pool=[*_CP, _utf(b"x\x00")]), _class(pool=[*_CP, _utf(b"\xf0\x90\x90\x80")]),
])
def test_invalid_or_incompatible_class(raw):
    with pytest.raises(ValueError):
        parse(raw, java=17)
