"""Check Groovy markers on authored class bytes without loading a JVM."""
import pytest

from scripts.jvm_class import Call, Method, parse, valid_descriptor
from tests.test_jvm_class import _CALL, _CP, _RETURN, _class, _i, _method, _u, _utf


_OWNER = b"org/codehaus/groovy/vmplugin/v8/IndyInterface"
_DESC = (b"(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
         b"Ljava/lang/String;I)Ljava/lang/invoke/CallSite;")
_INDY = [
    *_CP, _utf(_OWNER), b"\x07" + _u(17), _utf(b"bootstrap"), _utf(_DESC), b"\x0c" + _u(19) + _u(20),
    b"\x0a" + _u(18) + _u(21), b"\x0f\x06" + _u(22), b"\x08" + _u(10), b"\x03" + _i(0),
    _utf(b"BootstrapMethods"), b"\x12" + _u(0) + _u(12), b"\x0f\x06" + _u(13), b"\x12" + _u(1) + _u(12),
]
_GROOVY = b"\x03\xba" + _u(27) + b"\0\0"
_OTHER = b"\x03\xba" + _u(29) + b"\0\0"
_BOTH = ("groovy_dynamic_dispatch", "invokedynamic")
_GENERIC = ("invokedynamic",)


def _attr(index, value):
    return _u(index) + _i(len(value)) + value


def _dynamic(code, *, pool=_INDY, args=(24, 25), reverse=False):
    first = _u(23) + _u(len(args)) + b"".join(map(_u, args))
    second = _u(28) + _u(0)
    entries = second + first if reverse else first + second
    return _method(code, pool=pool, class_attrs=[_attr(26, _u(2) + entries)])


@pytest.mark.parametrize("prefix,reverse,gaps", [
    (_GROOVY, False, _BOTH),
    (_OTHER, False, _GENERIC),
    (_GROOVY, True, _GENERIC),
    (_OTHER, True, _BOTH),
    (_OTHER + _GROOVY * 2, False, _BOTH),
    (b"\xa7\x00\x09" + _GROOVY + _OTHER, False, _GENERIC),
    (b"\xa7\x00\x09" + _GROOVY, False, ()),
    (b"\x03\x99\x00\x09" + _GROOVY, False, _BOTH),
])
def test_only_reached_sites_use_their_own_bootstrap_and_do_not_create_calls(prefix, reverse, gaps):
    result = _dynamic(prefix + b"\x03" + _CALL + _RETURN, reverse=reverse)
    assert result == Method(9, (Call("sample/Codec", "encode", "(I)V", "invokestatic", len(prefix) + 1),), gaps)


@pytest.mark.parametrize("index,entry", [
    (17, _utf(_OWNER + b"Proxy")),
    (17, _utf(b"unrelated/v8/IndyInterface")),
    (19, _utf(b"bootstrapOther")),
    (20, _utf(_DESC.replace(b";I)", b";J)"))),
    (22, b"\x0b" + _u(18) + _u(21)),
    (23, b"\x0f\x05" + _u(22)),
    (23, b"\x0f\x07" + _u(22)),
])
def test_bootstrap_identity_requires_the_exact_static_class_method(index, entry):
    pool = list(_INDY)
    pool[index - 1] = entry
    assert _dynamic(_GROOVY + _RETURN, pool=pool) == Method(9, (), _GENERIC)


@pytest.mark.parametrize("args", [(), (24,), (25, 24), (25, 25), (24, 24), (24, 25, 25)])
def test_unexpected_bootstrap_arguments_do_not_resolve_a_dynamic_call(args):
    assert _dynamic(_GROOVY + _RETURN, args=args) == Method(9, (), _GENERIC)


def test_version_seven_indy_interface_uses_the_same_static_signature():
    pool = list(_INDY)
    pool[16] = _utf(_OWNER.replace(b"/v8/", b"/v7/"))
    assert _dynamic(_GROOVY + _RETURN, pool=pool) == Method(9, (), _BOTH)


@pytest.mark.parametrize("index,entry", [
    (23, b"\x0f\x06" + _u(24)),
    (27, b"\x12" + _u(2) + _u(12)),
    (29, b"\x12" + _u(65535) + _u(12)),
])
def test_invalid_bootstrap_references_fail_even_in_dead_code(index, entry):
    pool = list(_INDY)
    pool[index - 1] = entry
    with pytest.raises(ValueError):
        _dynamic(_RETURN + _GROOVY + _RETURN, pool=pool)


_VISIBLE = 17
_MARKER = _u(18) + _u(0)
_ANNOTATIONS = [
    *_CP, _utf(b"RuntimeVisibleAnnotations"), _utf(b"Lgroovy/transform/Generated;"),
    _utf(b"Lother/Generated;"), _utf(b"value"), _utf(b"RuntimeInvisibleAnnotations"),
    b"\x03" + _i(0), _utf(b"V"), _utf(b"Synthetic"),
]


def _outer(payload):
    return _u(19) + _u(1) + _u(20) + payload


def _annotations(*items):
    return _attr(_VISIBLE, _u(len(items)) + b"".join(items))


@pytest.mark.parametrize("payload", [
    b"s" + _u(18), b"c" + _u(18), b"c" + _u(23), b"e" + _u(19) + _u(20),
    b"@" + _MARKER, b"[" + _u(2) + b"I" + _u(22) + b"@" + _MARKER, b"[" + _u(0),
])
def test_nested_values_do_not_confer_a_marker_and_cannot_hide_a_later_marker(payload):
    other = _outer(payload)
    assert _method(_RETURN, pool=_ANNOTATIONS, method_attrs=[_annotations(other)]) == Method(9, (), ())
    for pair in ((other, _MARKER), (_MARKER, other)):
        method = _method(_RETURN, pool=_ANNOTATIONS, method_attrs=[_annotations(*pair)])
        assert method == Method(9, (), (), groovy_generated=True)


@pytest.mark.parametrize("flags,synthetic", [(9, False), (0x49, True), (0x1049, False)])
def test_direct_method_annotation_independent_of_synthetic_and_bridge(flags, synthetic):
    attrs = [_attr(24, b"")] if synthetic else []
    code = b"\x03" + _CALL + _RETURN
    plain = _method(code, flags=flags, pool=_ANNOTATIONS, method_attrs=attrs)
    marked = _method(code, flags=flags, pool=_ANNOTATIONS, method_attrs=attrs + [_annotations(_MARKER)])
    assert not plain.groovy_generated and marked.groovy_generated
    assert marked.access == plain.access and marked.calls == plain.calls and not marked.gaps


def test_class_and_invisible_markers_do_not_mark_methods():
    method = _method(_RETURN, pool=_ANNOTATIONS, class_attrs=[_annotations(_MARKER)],
                     method_attrs=[_attr(21, _u(1) + _MARKER)])
    assert not method.groovy_generated


@pytest.mark.parametrize("attrs", [
    [_annotations(_MARKER, _MARKER)],
    [_annotations(), _annotations(_MARKER)],
    [_annotations(_u(18) + _u(1) + _u(20) + b"I" + _u(22))],
    [_annotations(_u(22) + _u(0))],
    [_annotations(_u(23) + _u(0))],
    [_annotations(_u(19) + _u(2) + (_u(20) + b"I" + _u(22)) * 2)],
    [_annotations(_outer(b"Z" + _u(20)))],
    [_annotations(_outer(b"I" + _u(22) + b"x"))],
    [_annotations(_outer(b"c" + _u(18))[:-1])],
    [_annotations(_outer(b"c" + _u(6)))],
    [_annotations(_outer(b"e" + _u(18) + _u(22)))],
    [_annotations(_outer(b"@" + _MARKER[:-1]))],
    [_annotations(_outer(b"?" + _u(20)))],
    [_annotations(_outer(b"[" + _u(65535) + b"I" + _u(22)))],
    [_annotations(_outer((b"[" + _u(1)) * 32 + b"I" + _u(22)))],
])
def test_reject_ambiguous_malformed_and_overdeep_visible_method_annotations(attrs):
    with pytest.raises(ValueError):
        _method(_RETURN, pool=_ANNOTATIONS, method_attrs=attrs)


def _long(count, first):
    return "(L" + "A" * first + ";" + "Ljava/lang/Object;" * (count - 1) + ")V"


@pytest.mark.parametrize("length", [2049, 3617, 4521, 4608])
def test_long_descriptors_preserve_exact_invocation_identity(length):
    count = min((length - 5) // 18 + 1, 255)
    desc = _long(count, length - 5 - (count - 1) * 18)
    assert len(desc) == length and valid_descriptor(desc)
    pool = list(_CP)
    pool[10] = _utf(desc.encode())
    call, = _method(_CALL + _RETURN, pool=pool).calls
    assert call.descriptor == desc
    pool[5] = _utf(desc.encode())
    assert ("start", desc) in parse(_class(pool=pool), java=17).methods


def test_method_size_and_slot_limits_apply_separately():
    assert not valid_descriptor(_long(255, 32))  # 4,609 characters
    assert not valid_descriptor(_long(256, 1))   # 256 slots within 4,608 characters
    pool = list(_CP)
    pool[5] = _utf(_long(255, 31).encode())
    with pytest.raises(ValueError):
        parse(_class(pool=pool, flags=1), java=17)  # implicit receiver
