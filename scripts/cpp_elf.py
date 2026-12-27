"""Read bounded Clang x86-64 relocatable objects without invoking a linker.

A named call relocation corroborates an independently reviewed IR edge.
It cannot establish instruction boundaries or runtime dispatch on its own.
"""
from bisect import bisect_right
from dataclasses import dataclass
import re
from struct import Struct


_HEADER = Struct("<16sHHIQQQIHHHHHH")
_SECTION = Struct("<IIQQQQIIQQ")
_SYMBOL = Struct("<IBBHQQ")
_RELA = Struct("<QQq")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_DATA = re.compile(r"\.(?:data|bss|rodata(?:\.cst(?:4|8|16|32))?)")
_MAX_BYTES = 16 << 20
_MAX_SYMBOLS = 32768
_MAX_RELOCATIONS = 100000


def _check(ok):
    if not ok:
        raise ValueError("Invalid or unsupported C/C++ ELF object")


@dataclass(frozen=True)
class _Section:
    name_index: int
    kind: int
    flags: int
    address: int
    start: int
    size: int
    link: int
    info: int
    alignment: int
    stride: int

    def bytes(self, raw):
        return raw[self.start:self.start + self.size]


def _string(raw, table, index):
    _check(index < table.size)
    start = table.start + index
    end = raw.find(b"\0", start, min(table.start + table.size, start + 257))
    _check(end > start and raw[start:end].isascii())
    return raw[start:end].decode("ascii")


def _layout(raw):
    _check(type(raw) is bytes and _HEADER.size <= len(raw) <= _MAX_BYTES)
    ident, kind, machine, version, entry, ph, sh, flags, size, ps, pn, ss, count, names = _HEADER.unpack_from(raw)
    _check(ident == b"\x7fELF\x02\x01\x01" + bytes(9)
           and (kind, machine, version, entry, ph, flags, size, ps, pn, ss) == (1, 62, 1, 0, 0, 0, 64, 0, 0, 64)
           and 4 <= count <= 256 and 0 < names < count and sh % 8 == 0
           and sh >= size and sh + ss * count <= len(raw) and raw[sh:sh + ss] == bytes(ss))
    sections = [_Section(*_SECTION.unpack_from(raw, sh + ss * i)) for i in range(count)]
    spans = [(0, size), (sh, sh + ss * count)]
    for s in sections[1:]:
        _check(not s.address and 1 <= s.alignment <= 65536 and s.alignment.bit_count() == 1
               and s.start <= len(raw) and s.size <= _MAX_BYTES)
        if s.kind != 8:  # SHT_NOBITS has no file payload.
            _check(s.start % s.alignment == 0 and s.start + s.size <= len(raw))
            if s.size:
                spans.append((s.start, s.start + s.size))
        if s.kind == 3:
            _check(s.size and raw[s.start] == raw[s.start + s.size - 1] == 0)
    spans.sort()
    _check(all(end <= start for (_, end), (start, _) in zip(spans, spans[1:])))
    _check(sections[names].kind == 3)
    labels = [""] + [_string(raw, sections[names], s.name_index) for s in sections[1:]]
    _check(len(set(labels)) == count and {".text", ".symtab", ".strtab"} <= set(labels)
           and labels[names] == (".shstrtab" if ".shstrtab" in labels else ".strtab"))
    return sections, labels


def _sections(raw, sections, labels):
    symtab = labels.index(".symtab")
    relocations = 0
    for name, s in zip(labels[1:], sections[1:]):
        if name == ".symtab":
            _check(s.kind == 2 and not s.flags and s.link == labels.index(".strtab")
                   and s.alignment == 8 and s.stride == _SYMBOL.size and s.size % s.stride == 0
                   and 1 <= s.info <= s.size // s.stride <= _MAX_SYMBOLS)
            continue
        if name.startswith(".rela."):
            _check(s.kind == 4 and s.flags == 64 and s.link == symtab and 0 < s.info < len(labels)
                   and labels[s.info] == name[5:] and s.alignment == 8
                   and s.stride == _RELA.size and s.size % s.stride == 0)
            target = labels[s.info]
            _check(target == ".text" or (_DATA.fullmatch(target) and target != ".bss"))
            relocations += s.size // s.stride
            _check(relocations <= _MAX_RELOCATIONS)
            continue
        if name == ".llvm_addrsig":
            _check(s.kind == 0x6FFF4C03 and s.flags == 0x80000000 and s.link == symtab
                   and not s.info and not s.stride and s.size <= 3 * _MAX_SYMBOLS)
            index = shift = 0
            for byte in s.bytes(raw):
                index |= (byte & 127) << shift
                if byte & 128:
                    shift += 7
                    _check(shift <= 14)
                else:
                    _check(0 < index < sections[symtab].size // _SYMBOL.size and (not shift or byte))
                    index = shift = 0
            _check(shift == 0)
            continue
        _check(not s.link and not s.info)
        if name in (".strtab", ".shstrtab"):
            _check(s.kind == 3 and not s.flags and not s.stride)
        elif name == ".text":
            _check(s.kind == 1 and s.flags == 6 and not s.stride and s.size)
        elif name == ".note.GNU-stack":
            _check(s.kind == 1 and not s.flags and not s.stride and not s.size)
        elif name == ".comment":
            _check(s.kind == 1 and s.flags == 48 and s.stride == 1)
        elif _DATA.fullmatch(name):
            stride = int(name.split(".cst")[1]) if ".cst" in name else 0
            flags = 18 if stride else 2 if name == ".rodata" else 3
            _check(s.kind == (8 if name == ".bss" else 1) and s.flags == flags
                   and s.stride == stride and (not stride or s.size % stride == 0))
        else:
            raise ValueError("Unsupported C/C++ ELF section")


def _symbols(raw, sections, labels):
    table = sections[labels.index(".symtab")]
    strings = sections[table.link]
    functions, undefined, names, seen, data = {}, set(), [None], set(), set()
    symbols = _SYMBOL.iter_unpack(table.bytes(raw))
    _check(next(symbols) == (0, 0, 0, 0, 0, 0))
    for i, (index, info, visibility, section, offset, size) in enumerate(symbols, 1):
        binding, kind = divmod(info, 16)
        local = i < table.info
        _check(binding == (0 if local else 1) and visibility == 0)
        names.append(None)
        if kind == 4:  # STT_FILE
            _check(local and section == 0xFFF1 and not offset and not size
                   and _string(raw, strings, index).isprintable())
            continue
        _check(section < len(sections))
        label, s = labels[section], sections[section]
        if kind == 3:  # STT_SECTION
            _check(local and not index and not offset and not size and (label == ".text" or _DATA.fullmatch(label)))
            continue
        name = _string(raw, strings, index)
        _check(name not in seen)
        seen.add(name)
        if not section:
            _check(not local and kind in (0, 2) and not offset and not size and _NAME.fullmatch(name))
            undefined.add(name)
            names[i] = name
        elif kind == 2:
            _check(label == ".text" and size and offset + size <= s.size and _NAME.fullmatch(name))
            functions[name] = {"local": local, "offset": s.start + offset, "size": size}
            names[i] = name
        else:
            _check(_DATA.fullmatch(label) and offset < s.size and offset + size <= s.size
                   and ((kind == 1 and size and _NAME.fullmatch(name))
                        or (local and kind == 0 and not size and re.fullmatch(r"\.LCPI[0-9]+_[0-9]+", name))))
            if not local:
                # External data definitions share the linker namespace with functions.
                data.add(name)
    _check(functions)
    return functions, undefined, names, data


def _calls(raw, sections, functions, names):
    ordered = sorted((f["offset"], f["offset"] + f["size"], name) for name, f in functions.items())
    starts = [start for start, _, _ in ordered]
    _check(all(end <= start for (_, end, _), start in zip(ordered, starts[1:])))
    calls = []
    for s in sections:
        if s.kind != 4:
            continue
        target = sections[s.info]
        spans = []
        for offset, info, addend in _RELA.iter_unpack(s.bytes(raw)):
            index, kind = info >> 32, info & 0xFFFFFFFF
            # R_X86_64_64, PC32, PLT32, 32, 32S. No GOT or TLS inference.
            _check(0 < index < len(names) and kind in (1, 2, 4, 10, 11))
            width = 8 if kind == 1 else 4
            site = target.start + offset
            _check(offset + width <= target.size and raw[site:site + width] == bytes(width))
            spans.append((site, site + width))
            if not target.flags & 4:
                _check(kind != 4)
                continue
            owner = bisect_right(starts, site) - 1
            _check(owner >= 0)
            start, end, caller = ordered[owner]
            _check(site + width <= end)
            # Absolute pointers and PC-relative data loads are not call edges.
            if kind not in (2, 4):
                continue
            if site == start or raw[site - 1] != 0xE8:
                _check(kind != 4)
                continue
            _check(addend == -4 and names[index] is not None)
            calls.append((site, caller, names[index]))
        spans.sort()
        _check(all(end <= start for (_, end), (start, _) in zip(spans, spans[1:])))
    # Relocation table order is not instruction order. Keep repeated calls.
    return [(caller, callee) for _, caller, callee in sorted(calls)]


def parse(raw: bytes) -> dict:
    """Return function ranges, data exports, unresolved symbols and named call relocations."""
    sections, labels = _layout(raw)
    _sections(raw, sections, labels)
    functions, undefined, names, data = _symbols(raw, sections, labels)
    return {"functions": functions, "globals": data, "undefined": undefined,
            "calls": _calls(raw, sections, functions, names)}
