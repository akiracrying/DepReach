"""Small, never executed, authored ELF fixtures for portable C and C++ reviews."""
from struct import pack, pack_into, unpack_from

import pytest

from scripts import cpp_elf


def elf(functions, *, local=(), undefined=(), data=()):
    """Build one ET_REL object. The input maps each function to its ordered direct calls."""
    strings = bytearray(b"\0")
    code = bytearray()
    symbols = bytearray(24)
    relocations = bytearray()

    def string(name):
        index = len(strings)
        strings.extend(name.encode("ascii") + b"\0")
        return index

    names = sorted([*functions, *data], key=lambda name: name not in local)
    externals = sorted((set(undefined) | {c for calls in functions.values() for c in calls}) - set(names))
    indices = {name: i for i, name in enumerate(names + externals, 1)}
    offsets = {}
    for name in names:
        if name in data:
            symbols.extend(pack("<IBBHQQ", string(name), 1 if name in local else 17, 0, 3, data.index(name) * 4, 4))
            continue
        offsets[name] = len(code)
        for callee in functions[name]:
            code.extend(b"\xe8\0\0\0\0")
            if callee not in local:
                relocations.extend(pack("<QQq", len(code) - 4, indices[callee] << 32 | 4, -4))
        code.append(0xC3)
        symbols.extend(pack("<IBBHQQ", string(name), 2 if name in local else 18, 0,
                            1, offsets[name], len(code) - offsets[name]))
    for name in functions:
        for i, callee in enumerate(functions[name]):
            if callee in local:
                site = offsets[name] + 5 * i + 1
                pack_into("<i", code, site, offsets[callee] - site - 4)
    for name in externals:
        symbols.extend(pack("<IBBHQQ", string(name), 16, 0, 0, 0, 0))

    raw = bytearray(64)
    headers = bytearray(64)

    def section(name, kind, flags, body, link=0, info=0, alignment=1, stride=0):
        index = string(name)
        raw.extend(bytes(-len(raw) % alignment))
        headers.extend(pack("<IIQQQQIIQQ", index, kind, flags, 0, len(raw), len(body), link, info, alignment, stride))
        raw.extend(body)

    strtab = 3 + bool(data) + bool(relocations)
    section(".text", 1, 6, code, alignment=16)
    section(".symtab", 2, 0, symbols, strtab, 1 + len(local), 8, 24)
    if data:
        section(".data", 1, 3, bytes(4 * len(data)), alignment=4)
    if relocations:
        section(".rela.text", 4, 64, relocations, 2, 1, 8, 24)
    section(".strtab", 3, 0, strings)
    raw.extend(bytes(-len(raw) % 8))
    pack_into("<16sHHIQQQIHHHHHH", raw, 0, b"\x7fELF\x02\x01\x01", 1, 62, 1, 0, 0, len(raw),
              0, 64, 0, 0, 64, len(headers) // 64, strtab)
    return bytes(raw + headers)


def _offsets(raw):
    headers, = unpack_from("<Q", raw, 40)
    return (headers, *(unpack_from("<Q", raw, headers + 64 * i + 24)[0] for i in range(1, 5)))


def _replace(raw, pos, fmt, *values):
    changed = bytearray(raw)
    pack_into("<" + fmt, changed, pos, *values)
    return bytes(changed)


def test_local_helper_range_and_mangled_overloads_are_independent():
    raw = elf({"start": ["helper"], "helper": ["_Z5codeci", "_Z5codeci"], "_Z5codecd": []},
              local=["helper"], undefined=["addressOnly"])
    result = cpp_elf.parse(raw)
    assert result == {
        "functions": {"helper": {"local": True, "offset": 64, "size": 11},
                      "start": {"local": False, "offset": 75, "size": 6},
                      "_Z5codecd": {"local": False, "offset": 81, "size": 1}},
        "globals": set(), "undefined": {"addressOnly", "_Z5codeci"},
        "calls": [("helper", "_Z5codeci"), ("helper", "_Z5codeci")],
    }


def test_defined_global_recursive_and_cross_object_calls_keep_their_owners():
    result = cpp_elf.parse(elf({"run": ["run", "codec"], "start": ["run"]}))
    assert result["calls"] == [("run", "run"), ("run", "codec"), ("start", "run")]
    assert result["undefined"] == {"codec"}


def test_undefined_symbols_alone_have_no_call_site():
    expected = {"functions": {"start": {"local": False, "offset": 64, "size": 1}},
                "globals": set(), "undefined": {"codec"}, "calls": []}
    assert cpp_elf.parse(elf({"start": []}, undefined=["codec"])) == expected


def test_only_global_data_shares_the_linker_namespace_with_external_functions():
    raw = elf({"start": ["gateway"]}, local=["cache"], data=["codec", "cache"])
    result = cpp_elf.parse(raw)
    assert result["globals"] == {"codec"}
    assert result["undefined"] == {"gateway"} and result["calls"] == [("start", "gateway")]
    assert result["functions"].keys() == {"start"}


def test_global_data_symbol_cannot_supply_a_direct_call_target():
    with pytest.raises(ValueError):
        cpp_elf.parse(elf({"start": ["codec"]}, data=["codec"]))


def test_pc32_needs_call_opcode_and_relocation_both_in_the_caller():
    raw = elf({"start": ["codec"]})
    _, code, _, rela, _ = _offsets(raw)
    pc32 = _replace(raw, rela + 8, "I", 2)
    assert cpp_elf.parse(pc32)["calls"] == [("start", "codec")]
    # An address reference or jump to the same named symbol cannot corroborate a call.
    for opcode in (0x8D, 0xE9):
        result = cpp_elf.parse(_replace(pc32, code, "B", opcode))
        assert not result["calls"] and result["undefined"] == {"codec"}


@pytest.mark.parametrize("kind", [1, 10, 11])
def test_absolute_address_relocations_never_confirm_calls(kind):
    # Reserve 11 bytes in a local function and a single external relocation.
    raw = elf({"run": ["codec", "run"]}, local=["run"])
    _, code, _, rela, _ = _offsets(raw)
    opcode = {1: b"\x48\xb8", 10: b"\xb8", 11: b"\x48\xc7\xc0"}[kind]
    body = opcode + bytes(8 if kind == 1 else 4) + b"\xc3"
    raw = _replace(raw, code, "11s", body.ljust(11, b"\x90"))
    raw = _replace(raw, rela, "QIIq", len(opcode), kind, 2, 0)
    assert not cpp_elf.parse(raw)["calls"]


@pytest.mark.parametrize("offset,fmt,value", [
    (0, "I", 0), (4, "B", 1), (5, "B", 2), (6, "B", 2), (7, "B", 3), (16, "H", 3),
    (18, "H", 183), (20, "I", 2), (24, "Q", 1), (32, "Q", 16), (40, "Q", 0),
    (40, "Q", 65), (40, "Q", 2**64 - 1), (48, "I", 1), (52, "H", 32), (54, "H", 1),
    (56, "H", 1), (58, "H", 65), (60, "H", 512), (62, "H", 0), (62, "H", 1), (62, "H", 65535),
])
def test_incompatible_target_or_header(offset, fmt, value):
    with pytest.raises(ValueError):
        cpp_elf.parse(_replace(elf({"start": []}), offset, fmt, value))


def test_truncated_object_and_input_size_limits():
    full = elf({"start": ["codec"]})
    for length in range(len(full)):
        with pytest.raises(ValueError):
            cpp_elf.parse(full[:length])
    with pytest.raises(ValueError):
        cpp_elf.parse(full + bytes(16 << 20))
    with pytest.raises(ValueError):
        cpp_elf.parse(None)


@pytest.mark.parametrize("section,offset,fmt,value", [
    (0, 4, "I", 1), (1, 0, "I", 0), (1, 4, "I", 8), (1, 8, "Q", 7), (1, 16, "Q", 1),
    (1, 24, "Q", 0), (1, 32, "Q", 65536), (1, 40, "I", 1), (1, 48, "Q", 3), (1, 56, "Q", 4),
    (2, 4, "I", 11), (2, 24, "Q", 64), (2, 32, "Q", 0), (2, 40, "I", 1), (2, 44, "I", 0),
    (2, 44, "I", 2), (2, 56, "Q", 1), (3, 4, "I", 9), (3, 32, "Q", 23), (3, 40, "I", 4),
    (3, 44, "I", 3), (3, 44, "I", 0), (3, 56, "Q", 1), (4, 4, "I", 1), (4, 24, "Q", 4096),
])
def test_sections_cannot_overlap_or_change_type_or_link(section, offset, fmt, value):
    raw = elf({"start": ["codec"]})
    sh = _offsets(raw)[0]
    with pytest.raises(ValueError):
        cpp_elf.parse(_replace(raw, sh + 64 * section + offset, fmt, value))


@pytest.mark.parametrize("offset,fmt,value", [
    (0, "I", 1), (24, "I", 0), (24, "I", 500), (28, "B", 34), (28, "B", 26), (28, "B", 2),
    (29, "B", 2), (30, "H", 65521), (30, "H", 0), (30, "H", 4), (32, "Q", 1),
    (40, "Q", 0), (40, "Q", 7), (48, "I", 1), (52, "B", 32), (52, "B", 17),
    (54, "H", 1), (56, "Q", 1), (64, "Q", 1),
])
def test_invalid_or_ambiguous_symbol(offset, fmt, value):
    raw = elf({"start": ["codec"]})
    sym = _offsets(raw)[2]
    with pytest.raises(ValueError):
        cpp_elf.parse(_replace(raw, sym + offset, fmt, value))


def test_overlapping_functions_are_rejected_even_without_a_shared_name():
    raw = elf({"run": ["codec"], "other": []})
    sym = _offsets(raw)[2]
    with pytest.raises(ValueError):
        cpp_elf.parse(_replace(raw, sym + 48 + 8, "Q", 5))


@pytest.mark.parametrize("name", ["", "a" * 257, "1start", "bad name", "bad/name", ".hidden", "name@version"])
def test_unsupported_linker_names(name):
    with pytest.raises(ValueError):
        cpp_elf.parse(elf({name: []}))


@pytest.mark.parametrize("old,new", [
    (b"codec\0", b"co\xffec\0"), (b".strtab\0", b".strtabX"), (b".text\0", b".init\0"),
    (b".rela.text\0", b".rela.init\0"), (b".strtab\0", b".symtab\0"),
])
def test_corrupt_names_and_unsupported_sections(old, new):
    raw = elf({"start": ["codec"]})
    assert old in raw and len(old) == len(new)
    with pytest.raises(ValueError, match="ELF"):
        cpp_elf.parse(raw.replace(old, new))


@pytest.mark.parametrize("offset,fmt,value", [
    (0, "Q", 0), (0, "Q", 3), (0, "Q", 2**64 - 1), (8, "I", 0), (8, "I", 37),
    (12, "I", 0), (12, "I", 3), (16, "q", 0), (16, "q", -3),
])
def test_relocation_must_name_a_symbol_and_a_complete_direct_call(offset, fmt, value):
    raw = elf({"start": ["codec"]})
    rela = _offsets(raw)[3]
    with pytest.raises(ValueError):
        cpp_elf.parse(_replace(raw, rela + offset, fmt, value))


def test_overlapping_relocations_cannot_confirm_two_targets():
    raw = elf({"start": ["codec", "other"]})
    rela = _offsets(raw)[3]
    with pytest.raises(ValueError):
        cpp_elf.parse(_replace(raw, rela + 24, "Q", 1))


@pytest.mark.parametrize("offset", [0, 1, 4])
def test_plt32_requires_a_call_and_zero_placeholder(offset):
    raw = elf({"start": ["codec"]})
    code = _offsets(raw)[1]
    with pytest.raises(ValueError):
        cpp_elf.parse(_replace(raw, code + offset, "B", 0x90))
