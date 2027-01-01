"""Direct Spring markers in authored class bytes, without a JVM."""
import pytest

from scripts import jvm_class, spring_entries
from tests.test_jvm_class import _CALL, _CP, _RETURN, _class, _i, _u, _utf

REST = "Lorg/springframework/web/bind/annotation/RestController;"
GET = "Lorg/springframework/web/bind/annotation/GetMapping;"


def _bytes(*, controller=REST, mappings=(GET,), owner="client/Handler", name="handle", descriptor="()V",
           flags=1, mode="path", literal=False, nested=False, invisible=False, generated=False):
    pool = list(_CP)
    pool[0], pool[4], pool[5] = (_utf(value.encode()) for value in (owner, name, descriptor))
    pool[7], pool[9], pool[10] = (_utf(value.encode()) for value in (
        "client/Missing" if mode == "gap" else "client/Gateway", "forward", "()V"))

    def ref(text):
        pool.append(_utf(text.encode()))
        return _u(len(pool))

    def attr(values, method=False):
        data = _u(len(values))
        for value in values:
            if method and nested:
                data += ref("Lother/Wrapper;") + _u(1) + ref("value") + b"@" + ref(value) + _u(0)
            elif method and literal:
                data += ref(value) + _u(1) + ref("path") + b"[" + _u(1) + b"s" + ref("/private-route")
            else:
                data += ref(value) + _u(0)
        return ref("RuntimeInvisibleAnnotations" if invisible else "RuntimeVisibleAnnotations") + _i(len(data)) + data

    ref(GET)
    ref(REST)
    annotations = list(mappings)
    if generated:
        annotations.append("Lgroovy/transform/Generated;")
    method_attrs = [attr(annotations, True)]
    class_attrs = [attr([controller])] if controller else []
    code = b"" if flags & 0x0500 else _RETURN if mode == "idle" else _CALL + _RETURN
    return _class(code, pool=pool, flags=flags, class_attrs=class_attrs, method_attrs=method_attrs)


@pytest.mark.parametrize("options,expected", [
    ({}, True), ({"literal": True}, True), ({"nested": True}, False), ({"invisible": True}, False),
    ({"controller": "Lother/RestController;"}, False), ({"mappings": ("Lother/GetMapping;",)}, False),
    ({"controller": None}, False), ({"mappings": ()}, False),
])
def test_direct_visible_annotations_only(options, expected):
    raw = _bytes(**options)
    plain = jvm_class.parse(raw, java=17)
    assert not plain.annotations and not plain.methods["handle", "()V"].annotations
    selected = jvm_class.parse(raw, java=17, annotations=True)
    assert bool(spring_entries.mappings(selected)) is expected
    assert "private-route" not in repr(selected)


def test_invalid_class_annotations_only_affect_opt_in():
    raw = _bytes()[:-2] + _u(1)
    assert jvm_class.parse(raw, java=17)
    with pytest.raises(ValueError):
        jvm_class.parse(raw, java=17, annotations=True)


def test_repeated_annotation_rejected():
    with pytest.raises(ValueError):
        jvm_class.parse(_bytes(mappings=(GET, GET)), java=17, annotations=True)
