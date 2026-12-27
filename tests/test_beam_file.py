"""Tiny authored OTP-format modules. Do not load fixture code into a VM."""
import struct

import pytest

from scripts import beam_file as beam


def _words(*nums):
    return struct.pack(f">{len(nums)}I", *nums)


def _atoms(*names):
    return _words(len(names)) + b"".join(bytes([len(name)]) + name for name in names)


def _chunk(name, data):
    return name + _words(len(data)) + data + bytes(-len(data) % 4)


def _file(parts):
    body = b"BEAM" + b"".join(_chunk(k, v) for k, v in parts)
    return b"FOR1" + _words(len(body)) + body


# Atoms 1..5 identify the module, its two functions and a single imported MFA.
_NAMES = _atoms(b"main", b"run", b"local", b"codec", b"encode", b"private-marker", b"safe")
_ENTRY = bytes([1, 16, 2, 18, 34, 0, 1, 32])  # label 1, func_info main:run/0, label 2
_LOCAL = bytes([1, 48, 2, 18, 50, 16, 1, 64])  # label 3, func_info main:local/1, label 4
_RET = bytes([19])
_CALL = bytes([78, 16, 0])  # call_ext_only 1, import index 0
_HEADER = _words(16, 0, 178, 5, 2)
_IMPORTS = _words(1, 4, 5, 1)
_EXPORTS = _words(1, 2, 0, 2)
_LOCALS = _words(1, 3, 1, 4)


def _parts(body=_RET, *, local=_CALL, header=_HEADER, names=_NAMES, imports=_IMPORTS,
           exports=_EXPORTS, locals_=_LOCALS, start=_ENTRY, end=b"\x03"):
    return [(b"AtU8", names), (b"Code", header + start + body + _LOCAL + local + end),
            (b"ImpT", imports), (b"ExpT", exports), (b"LocT", locals_)]


def _run(*args, **kwargs):
    return beam.read(_file(_parts(*args, **kwargs))).functions["run", 0]


def _reject(data):
    with pytest.raises(ValueError, match="^Invalid or unsupported BEAM module$"):
        beam.read(data)


@pytest.mark.parametrize("name", ["a", "module_info", "a" * 255, "a@A0_z"])
def test_ascii_identities(name):
    assert beam.valid_atom(name)


@pytest.mark.parametrize("name", ["", "A", "_", "1a", "a-", "a" * 256, "a\n", "a.b", "a/b", "aβ", True, None, {}])
def test_unmodeled_identities(name):
    assert not beam.valid_atom(name)


@pytest.mark.parametrize("op,extra,label", [
    (4, [19], "call"), (5, [0], "call_last"), (6, [], "call_only"),
    (7, [19], "call_ext"), (8, [0], "call_ext_last"), (78, [], "call_ext_only"),
])
def test_exact_calls_through_labels_and_imports(op, extra, label):
    local = op in (4, 5, 6)
    body = bytes([64, 98, 3, op, 16, 69 if local else 0, *extra])
    # Attributes, literals and constants cannot be used to manufacture a call.
    module = beam.read(_file(_parts(body) + [(b"Dbgi", b"private-marker"), (b"LitT", _CALL)]))
    owner, name = ("main", "local") if local else ("codec", "encode")
    assert module.name == "main" and set(module.functions) == {("run", 0), ("local", 1)}
    assert module.functions["run", 0] == beam.Function(True, (beam.Call(owner, name, 1, label, 11),), ())
    site = 16 + len(body)
    remote = beam.Call("codec", "encode", 1, "call_ext_only", site)
    assert module.functions["local", 1] == beam.Function(False, (remote,), ())
    assert "private-marker" not in repr(module)


def test_import_and_disconnected_local_body_are_not_a_call_site():
    assert _run() == beam.Function(True, (), ())
    assert not _run(_RET + _CALL).calls
    assert not _run(_RET + bytes([75, 0])).gaps


def test_jump_ignores_dead_calls_and_cycles_terminate():
    label = bytes([1, 80])
    header = _words(16, 0, 178, 6, 2)
    assert _run(bytes([61, 85]) + _CALL + label + _RET, header=header) == beam.Function(True, (), ())
    assert not _run(bytes([61, 37]) + _CALL).calls
    assert not _run(bytes([61, 21]) + _CALL).calls  # jump to the function_clause label


@pytest.mark.parametrize("test", [
    bytes([45, 85, 3]),  # is_integer
    bytes([43, 85, 3, 98]),  # is_eq_exact
    bytes([59, 3, 21, 23, 32, 98, 85]),  # select_val
    bytes([60, 3, 21, 23, 32, 16, 85]),  # select_tuple_arity
])
def test_branch_successors_include_the_matching_arm(test):
    body = test + _RET + bytes([1, 80]) + _CALL
    result = _run(body, header=_words(16, 0, 178, 6, 2))
    assert result.calls == (beam.Call("codec", "encode", 1, "call_ext_only", 11 + len(test)),)


@pytest.mark.parametrize("body,reason", [
    ([112, 16, 19], "dynamic_apply"), ([113, 0, 0], "dynamic_apply"),
    ([75, 16, 19], "dynamic_fun"), ([178, 114, 16, 19, 19], "dynamic_fun"),
])
def test_dynamic_targets_do_not_borrow_an_import(body, reason):
    assert _run(bytes(body)) == beam.Function(True, (), (reason,))


def test_external_apply_preserves_the_gap():
    names = _atoms(b"main", b"run", b"local", b"erlang", b"apply")
    assert _run(bytes([78, 48, 0]), names=names, imports=_words(1, 4, 5, 3), local=_RET) == (
        beam.Function(True, (), ("dynamic_apply",)))


@pytest.mark.parametrize("body,returns", [
    (_RET, True),
    (bytes([113, 0, 0]), True),  # dynamic tail call
    (bytes([6, 16, 69]), False),  # tail recursion
    (bytes([4, 16, 69, 19]), False),  # return only after recursion
    (bytes([61, 53]), False),  # function_clause
    (bytes([73]), False),  # if_end
    (_CALL, True),  # an unselected module can return
])
def test_link_requires_a_return_before_visiting_the_next_call(body, returns):
    source = _parts(bytes([4, 16, 69, 75, 0]) + _CALL, local=body)
    module = beam.link({"main": beam.read(_file(source))})["main"]
    entry = module.functions["run", 0]
    assert [c.function for c in entry.calls] == (["local", "encode"] if returns else ["local"])
    assert entry.gaps == (("dynamic_fun",) if returns else ())


def test_link_resumes_callers_when_a_recursive_function_has_a_base_case():
    body = bytes([45, 85, 3, 6, 16, 69, 1, 80, 19])
    source = _parts(bytes([4, 16, 69]) + _CALL, local=body, header=_words(16, 0, 178, 6, 2))
    module = beam.link({"main": beam.read(_file(source))})["main"]
    assert [c.function for c in module.functions["run", 0].calls] == ["local", "encode"]


@pytest.mark.parametrize("name", [b"error", b"exit", b"throw"])
def test_nonreturning_bif_has_no_fallthrough(name):
    names = _atoms(b"main", b"run", b"local", b"codec", b"encode", b"erlang", name)
    body = bytes([7, 16, 16]) + _CALL
    result = _run(body, names=names, imports=_words(2, 4, 5, 1, 6, 7, 1))
    assert result.calls == (beam.Call("erlang", name.decode(), 1, "call_ext", 8),)


def test_gc_bif_import_is_not_an_ordinary_call():
    names = _atoms(b"main", b"run", b"local", b"erlang", b"+")
    code = bytes([125, 5, 16, 0, 3, 17, 3, 19])
    assert _run(code, names=names, imports=_words(1, 4, 5, 2), local=_RET) == (
        beam.Function(True, (), ("builtin_operation",)))


def test_compact_integers_and_opaque_typed_registers():
    data = bytes([64, 9, 42, 3, 64, 25, 255, 255, 19, 178, 114, 16, 87, 19, 16, 19])
    module = beam.read(_file(_parts(data) + [(b"Type", _words(3, 2) + b"\x0f\xff\x00\x10")]))
    assert module.functions["run", 0] == beam.Function(True, (), ("dynamic_fun",))
    _reject(_file(_parts(data)))


@pytest.mark.parametrize("body", [
    b"", bytes([0]), bytes([184]), bytes([3]), bytes([149]), bytes([159]), bytes([104, 4, 21, 19]),
    bytes([61, 5]), bytes([61, 53]), bytes([61, 69]), bytes([61, 85]), bytes([61, 16]),
    bytes([6, 16, 0]), bytes([6, 16, 53]), bytes([6, 16, 37]), bytes([6, 16, 85]),
    bytes([78, 16, 16]), bytes([78, 32, 0]), bytes([78, 16, 5]), bytes([78, 17, 0]),
    bytes([78, 8, 1, 0]), bytes([78, 16, 248]), bytes([7, 16, 0]), bytes([8, 16, 0, 1]),
    bytes([64, 130, 3, 19]), bytes([64, 71, 0, 3, 19]), bytes([64, 87, 87, 87, 3, 19]),
    bytes([178, 98, 16, 19, 19]), bytes([153, 24, 255, 255, 19]), bytes([153, 56, 0, 8, 0, 19]),
    bytes([59, 3, 21, 23, 16, 98]), bytes([59, 3, 21, 23, 32, 98, 69]),
    bytes([1, 32, 19]), bytes([75, 40, 0, 19]), bytes([112, 40, 0, 19]),
    bytes([19, 78, 32, 0]), bytes([19, 61, 69]), bytes([19, 255]),
])
def test_bad_calls_foreign_jumps_and_unsupported_instructions_reject_whole_module(body):
    _reject(_file(_parts(body)))


@pytest.mark.parametrize("changes", [
    {"header": _words(16, 1, 171, 5, 2)}, {"header": _words(16, 0, 77, 5, 2)},
    {"header": _words(16, 0, 184, 5, 2)}, {"header": _words(16, 0, 171, 6, 2)},
    {"header": _words(16, 0, 171, 5, 1)}, {"header": _words(0, 0, 171, 5, 2)},
    {"start": _RET + _ENTRY}, {"start": bytes([1, 16, 2, 34, 34, 0, 1, 32])},
    {"start": bytes([1, 16, 2, 18, 34, 0, 19])}, {"end": b""}, {"end": b"\x03\x03"},
    {"names": _NAMES + b"\x00"}, {"names": _NAMES.replace(b"main", b"Main")},
    {"names": _NAMES.replace(b"main", b"m\xffin")}, {"names": _NAMES.replace(b"local", b"codec")},
    {"names": _words(2**32 - 1)}, {"imports": _words(0)}, {"imports": _words(1, 0, 5, 1)},
    {"imports": _words(1, 4, 8, 1)}, {"imports": _words(1, 4, 5, 256)},
    {"imports": _words(2, 4, 5, 1, 4, 5, 1)}, {"imports": _IMPORTS[:-1]},
    {"locals_": _words(1, 2, 0, 4)}, {"locals_": _words(1, 3, 0, 4)},
    {"locals_": _words(1, 3, 1, 2)}, {"exports": _words(0)},
    {"exports": _words(1, 2, 0, 1)}, {"exports": _words(1, 2, 1, 2)},
    {"exports": _words(1, 3, 0, 2)}, {"exports": _words(4097)},
])
def test_conflicting_headers_or_tables_are_invalid(changes):
    _reject(_file(_parts(**changes)))


def test_strict_container_and_unambiguous_metadata():
    parts = _parts()
    raw = _file(parts)
    for n in range(len(raw)):
        _reject(raw[:n])
        if n >= 12:
            _reject(raw[:4] + _words(n - 8) + raw[8:n])
    for i, item in enumerate(parts):
        _reject(_file(parts[:i] + parts[i + 1:]))
        _reject(_file(parts + [item]))
    _reject(_file(parts + [(b"Atom", _NAMES)]))
    _reject(_file(parts + [(b"Attr", b"a")])[:-1] + b"\x01")
    _reject(b"FORM" + raw[4:])
    _reject(raw[:8] + b"beam" + raw[12:])
    _reject(bytearray(raw))
    _reject(raw + b"trailing")


def test_file_and_instruction_limits_apply_before_walk():
    _reject(_file(_parts() + [(b"Dbgi", bytes(4 * 1024 * 1024))]))
    _reject(_file(_parts(_RET * 100000)))
    # 123 list instructions, each containing 4096 registers.
    block = bytes([172, 23, 24, 16, 0]) + bytes([4]) * 4096
    _reject(_file(_parts(block * 123 + _RET)))
