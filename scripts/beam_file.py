"""Read bounded OTP 27 BEAM call sites without loading the module.

Model ordinary successors, including both sides of tests. This is not a
VM verifier. Registers, values, runtime code replacement and exceptions
are outside the model. Reject unknown instructions, including receive,
handlers, closure construction, NIF entry points and bit syntax. Never
decode external terms, compressed literals, source or debug metadata.
"""
from collections import defaultdict
from dataclasses import dataclass, field
import re
import struct


@dataclass(frozen=True, slots=True)
class Call:
    module: str
    function: str
    arity: int
    opcode: str
    offset: int


@dataclass(frozen=True, slots=True)
class Function:
    exported: bool
    calls: tuple[Call, ...]
    gaps: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Flow:
    start: int
    branches: dict[int, list[int]]
    stops: set[int]
    returns: set[int]
    calls: dict[int, Call]
    gaps: dict[int, str]
    exits: set[int]

    def collect(self, exported, visited):
        return Function(exported, tuple(c for i, c in self.calls.items() if i in visited),
                        tuple(sorted({g for i, g in self.gaps.items() if i in visited})))


@dataclass(frozen=True, slots=True)
class Module:
    name: str
    functions: dict[tuple[str, int], Function]
    flows: dict[tuple[str, int], _Flow] = field(repr=False, compare=False)
    units: int


def valid_atom(value) -> bool:
    """The subset of Erlang identities permitted in paths and approvals."""
    return type(value) is str and re.fullmatch(r"[a-z][A-Za-z0-9_@]{0,254}", value) is not None


def elixir_module(value) -> bool:
    """Require the full compiled alias, including the Elixir prefix."""
    return (type(value) is str and len(value) <= 250
            and re.fullmatch(r"Elixir(?:\.[A-Z][A-Za-z0-9_]*)+", value) is not None)


def elixir_function(value) -> bool:
    """Conventional user functions only. Keep the final bang or question mark."""
    return (type(value) is str and len(value) <= 255 and value not in ("module_info", "behaviour_info")
            and re.fullmatch(r"[a-z][A-Za-z0-9_]*[!?]?", value) is not None)


def _elixir_symbol(name, arity):
    # Metadata dispatch and its inlined fallback are real functions. Decode
    # their entire bodies without making them eligible for reviewed paths.
    if elixir_function(name):
        return True
    if name == "module_info":
        return arity in (0, 1)
    if name and name.startswith("MACRO-"):
        return arity > 0 and elixir_function(name[6:])
    return arity == 1 and name in {
        "__info__", "__impl__", "__protocol__", "behaviour_info",
        "-inlined-__info__/1-", "-inlined-__impl__/1-", "-inlined-__protocol__/1-", "-inlined-behaviour_info/1-",
    }


def _check(ok):
    if not ok:
        raise ValueError("Invalid or unsupported BEAM module")


def _chunks(raw):
    _check(type(raw) is bytes and 12 <= len(raw) <= 4 * 1024 * 1024)
    _check(struct.unpack_from(">4sI4s", raw) == (b"FOR1", len(raw) - 8, b"BEAM"))
    chunks = {}
    pos = 12
    while pos < len(raw):
        name, size = struct.unpack_from(">4sI", raw, pos)
        pos += 8
        end = pos + size
        padded = end + (-size % 4)
        _check(len(chunks) < 128 and name not in chunks and re.fullmatch(b"[ -~]{4}", name)
               and padded <= len(raw) and not any(raw[end:padded]))
        chunks[name] = raw[pos:end]
        pos = padded
    _check({b"AtU8", b"Code", b"ImpT", b"ExpT", b"LocT"} <= chunks.keys() and b"Atom" not in chunks)
    return chunks


def _atoms(raw, elixir):
    count, = struct.unpack_from(">I", raw)
    _check(1 <= count <= 65535)
    result = [None]  # 0 denotes nil. Atom indices start at one.
    pos = 4
    for _ in range(count):
        size = raw[pos]
        pos += 1
        result.append(raw[pos:pos + size].decode("utf-8"))
        pos += size
    _check(pos == len(raw) and len(set(result)) == len(result))
    _check(elixir_module(result[1]) if elixir else valid_atom(result[1]))
    return result


def _table(raw, limit):
    count, = struct.unpack_from(">I", raw)
    _check(count <= limit and len(raw) == 4 + count * 12)
    return struct.iter_unpack(">III", raw[4:])


def _tables(chunks, atoms, elixir):
    imports = []
    for mod, func, arity in _table(chunks[b"ImpT"], 65535):
        owner, name = atoms[mod], atoms[func]
        _check(arity <= 255)
        if elixir and elixir_module(owner):
            _check(_elixir_symbol(name, arity) or (owner, name, arity) == ("Elixir.Protocol", "__concat__", 2))
        else:
            _check(valid_atom(owner) and (valid_atom(name) or owner == "erlang" and name in _OPERATORS))
        imports.append((owner, name, arity))
    _check(len(set(imports)) == len(imports))
    entries, keys = {}, set()
    for chunk in (b"ExpT", b"LocT"):
        for func, arity, label in _table(chunks[chunk], 4096):
            key = atoms[func], arity
            _check(_elixir_symbol(key[0], arity) if elixir else valid_atom(key[0]))
            _check(arity <= 255 and key not in keys and label and label not in entries)
            entries[label] = key, chunk == b"ExpT"
            keys.add(key)
    _check(1 <= len(entries) <= 4096)
    return imports, entries


# OTP 27 beam_opcodes and beam_asm. Match operand kinds as well as counts.
# u = unsigned, a = atom, f = label reference, r = register, s = source.
# Lists in select, get_map_elements, put_tuple2 and init_yregs are consumed separately.
_SIGNATURES = {
    1: "u", 2: "aau", 3: "",
    4: "uf", 5: "ufu", 6: "uf", 7: "uu", 8: "uuu",
    9: "ur", 10: "fusr", 11: "fussr",
    12: "uu", 13: "uuu", 16: "uu", 18: "u", 19: "",
    **dict.fromkeys(range(39, 45), "fss"),
    **dict.fromkeys((*range(45, 54), 55, 56, 57, 77, 114, 129, 156), "fs"),
    58: "fsu", 59: "sf", 60: "sf", 61: "f",
    64: "sr", 65: "srr", 66: "sur", 67: "sru", 69: "ssr",
    72: "s", 73: "", 74: "s", 75: "u", 78: "uu",
    112: "u", 113: "uu", 115: "fss",
    124: "fuusr", 125: "fuussr", 136: "uu", 152: "fuusssr",
    153: "u", 158: "fr", 159: "fsua", 162: "sr", 163: "sr", 164: "r",
    169: "rr", 172: "", 178: "aur", 180: "s", 183: "uu",
}
_CALLS = {4: "call", 5: "call_last", 6: "call_only", 7: "call_ext", 8: "call_ext_last", 78: "call_ext_only"}
_BIFS = {9: 0, 10: 1, 11: 2, 124: 1, 125: 2, 152: 3}
_OPERATORS = {"+", "-", "*", "/", "==", "/=", "<", "=<", ">", ">=", "=:=", "=/=", "++", "--", "!"}
_EXITS = {("exit", 1), ("throw", 1), ("error", 1), ("error", 2), ("error", 3),
          ("halt", 0), ("halt", 1), ("halt", 2)}
_ENDS = {5, 6, 8, 19, 59, 60, 61, 72, 73, 74, 78, 113, 180}


class _Decoder:
    def __init__(self, chunks, atoms, elixir):
        self.elixir = elixir
        raw = chunks[b"Code"]
        size, version, highest, labels, functions = struct.unpack_from(">5I", raw)
        _check(size == 16 and version == 0 and 3 <= highest <= 183 and 2 <= labels <= 100001)
        self.highest, self.labels, self.functions = highest, labels, functions
        self.code, self.pos = raw[20:], 0
        self.operands = 0
        self.atoms = atoms
        self.literals = bool(chunks.get(b"LitT"))
        self.types = 0
        if b"Type" in chunks:
            version, self.types = struct.unpack_from(">II", chunks[b"Type"])
            _check(version == 3 and self.types <= len(chunks[b"Type"]) - 8)

    def _byte(self):
        value = self.code[self.pos]
        self.pos += 1
        return value

    def _compact(self):
        # The assembler uses tagged 4-bit, 11-bit and long operands.
        self.operands += 1
        _check(self.operands <= 500000)
        head = self._byte()
        tag = head & 7
        if not head & 8:
            return tag, head >> 4
        _check(tag != 7)
        if not head & 16:
            value = (head >> 5) * 256 + self._byte()
            _check(value >= 16)
        else:
            width = (head >> 5) + 2
            _check(width <= (8 if tag == 1 else 4) and self.pos + width <= len(self.code))
            raw = self.code[self.pos:self.pos + width]
            value = int.from_bytes(raw, "big", signed=True)
            self.pos += width
            _check((tag == 1 and value < 0 or value >= 2048)
                   and (width == 2 or not (raw[0] == 0 and raw[1] < 128 or raw[0] == 255 and raw[1] >= 128)))
        return tag, value

    def _arg(self, kind):
        tag, value = self._compact()
        if kind in ("s", "r"):
            if tag == 7 and value == 5:  # Typed register, no type inference.
                tag, value = self._compact()
                _check(tag in (3, 4) and self._arg("u") < self.types)
            if tag in (3, 4):
                _check(value < 1024)
            elif tag == 7 and value == 4:
                _check(kind == "s" and self.literals and self._arg("u") < 65536)
            else:
                _check(kind == "s" and (tag == 1 or tag == 2 and value < len(self.atoms)))
        elif kind == "u":
            _check(tag == 0)
        elif kind == "f":
            _check(tag == 5 and value < self.labels)
        elif kind == "a":
            _check(tag == 2 and 0 < value < len(self.atoms))
        else:
            _check(kind == "y" and tag == 4 and value < 1024)
        return value

    def instructions(self):
        code = []
        while self.pos < len(self.code):
            offset = self.pos
            op = self._byte()
            _check(op in _SIGNATURES and op <= self.highest and len(code) < 100000)
            _check(op != 158 or self.elixir)
            args = [self._arg(kind) for kind in _SIGNATURES[op]]
            if op == 178:
                _check(self.atoms[args[0]] in ("safe", "unsafe"))
            if op in (59, 60, 158, 164, 172):
                _check(self._compact() == (7, 1))
                size = self._arg("u")
                _check(0 < size <= 4096)
                if op in (59, 60):
                    _check(not size % 2)
                    for _ in range(size // 2):
                        self._arg("s" if op == 59 else "u")
                        args.append(self._arg("f"))
                elif op == 158:  # get_map_elements, including protocol struct checks
                    _check(not size % 2)
                    for _ in range(size // 2):
                        self._arg("s")
                        self._arg("r")
                else:
                    for _ in range(size):
                        self._arg("y" if op == 172 else "s")
            if op == 3:
                _check(self.pos == len(self.code))
                return code
            code.append((offset, op, args))
        raise ValueError("Missing BEAM code end")


def _regions(code, atoms, entries, limit):
    # A branch to the function's metadata label signals function_clause.
    # It cannot transfer control to a subsequent function's entry.
    labels, starts = {}, []
    for i, (_, op, args) in enumerate(code):
        if op == 1:
            label, = args
            _check(0 < label < limit and label not in labels)
            labels[label] = i
        if op != 2:
            continue
        _check(i >= 1 and i + 1 < len(code) and code[i + 1][1] == 1)
        first = i - 2 if code[i - 1][1] == 153 else i - 1
        _check(first >= 0 and code[first][1] == 1)
        entry = code[i + 1][2][0]
        _check(entry in entries and args[0] == 1 and entries[entry][0] == (atoms[args[1]], args[2]))
        starts.append((first, i + 1, entry))
    _check(len(starts) == len(entries) and starts[0][0] == 0 and len(labels) == limit - 1)
    return starts, labels


def _call(module, offset, op, args, entries, imports):
    arity, index = args[:2]
    if op in (4, 5, 6):
        _check(index in entries)
        (name, declared), _ = entries[index]
        owner = module
    else:
        owner, name, declared = imports[index]
        # Operator imports are admitted only for BIF operands.
        _check(name not in _OPERATORS)
    _check(arity == declared)
    return Call(owner, name, arity, _CALLS[op], offset)


def _function(module, code, labels, entries, imports, first, start, end, exported):
    # Validate all operands, including in unreachable blocks. Only collect
    # calls and gaps from blocks reachable from this exact entry label.
    branches, calls, gaps, exits = {}, {}, {}, set()
    for i in range(start, end):
        offset, op, args = code[i]
        if op in _CALLS:
            call = _call(module, offset, op, args, entries, imports)
            if call.module == "erlang" and call.function == "apply" and call.arity in (2, 3):
                gaps[i] = "dynamic_apply"
            else:
                calls[i] = call
                if call.module == "erlang" and (call.function, call.arity) in _EXITS:
                    exits.add(i)
        elif op in (75, 112, 113, 178):
            _check(args[1 if op == 178 else 0] <= 255)
            gaps[i] = "dynamic_apply" if op in (112, 113) else "dynamic_fun"
        elif op in _BIFS:
            index = args[0 if op == 9 else 1 if op in (10, 11) else 2]
            owner, _, arity = imports[index]
            _check(owner == "erlang" and arity == _BIFS[op])
            gaps[i] = "builtin_operation"
        if op in (59, 60):
            targets = args[1:]
        elif _SIGNATURES[op].startswith("f"):
            targets = args[:1]
        else:
            continue
        branches[i] = []
        for label in targets:
            if label == 0 and op in _BIFS:
                continue
            _check(label in labels)
            position = labels[label]
            _check(position == first or start <= position < end)
            if position != first:
                branches[i].append(position)

    stops = {i for i in range(start, end) if code[i][1] in _ENDS} | exits
    returns = {i for i in stops if code[i][1] in (19, 113) or gaps.get(i) == "dynamic_apply"}
    flow = _Flow(start, branches, stops, returns, calls, gaps, exits)
    pending, visited = [start], set()
    while pending:
        i = pending.pop()
        if i in visited:
            continue
        _check(i < end)
        visited.add(i)
        pending.extend(branches.get(i, ()))
        if i not in stops:
            pending.append(i + 1)
    return flow.collect(exported, visited), flow


def read(raw: bytes, *, elixir=False) -> Module:
    """Read one complete ordinary module. Reject ambiguity without partial results."""
    try:
        chunks = _chunks(raw)
        atoms = _atoms(chunks[b"AtU8"], elixir)
        imports, entries = _tables(chunks, atoms, elixir)
        decoder = _Decoder(chunks, atoms, elixir)
        _check(decoder.functions == len(entries))
        code = decoder.instructions()
        regions, labels = _regions(code, atoms, entries, decoder.labels)
        functions, flows = {}, {}
        for n, (first, start, entry) in enumerate(regions):
            end = regions[n + 1][0] if n + 1 < len(regions) else len(code)
            key, exported = entries[entry]
            functions[key], flows[key] = _function(
                atoms[1], code, labels, entries, imports, first, start, end, exported)
        units = len(code) + sum(len(edges) for f in flows.values() for edges in f.branches.values())
        return Module(atoms[1], functions, flows, units)
    except (ValueError, IndexError, struct.error):
        raise ValueError("Invalid or unsupported BEAM module") from None


def link(modules: dict[str, Module]) -> dict[str, Module]:
    """Keep normal successors only if the selected callee can return.

    Start each function independently. Resume a suspended caller the first
    time any normal return is found, including through a chain of tail calls.
    A cycle without a base case never resumes its callers. Unselected modules
    and dynamic calls may return and still count as gaps during traversal.
    """
    flows = {(name, *key): flow for name, mod in modules.items() for key, flow in mod.flows.items()}
    pending = [(key, flow.start) for key, flow in flows.items()]
    visited = defaultdict(set)
    waiting = defaultdict(list)
    returning = set()
    while pending:
        key, i = pending.pop()
        if i is None:
            if key not in returning:
                returning.add(key)
                pending.extend(waiting.pop(key, ()))
            continue
        if i in visited[key]:
            continue
        visited[key].add(i)
        flow = flows[key]
        pending.extend((key, target) for target in flow.branches.get(i, ()))
        if i in flow.exits:
            continue
        call = flow.calls.get(i)
        if call:
            continuation = (key, None if i in flow.stops else i + 1)
            target = call.module, call.function, call.arity
            owner = modules.get(call.module)
            if owner:
                callee = owner.functions.get(target[1:])
                if not callee or (call.opcode.startswith("call_ext") and not callee.exported):
                    continue
                if target not in returning:
                    waiting[target].append(continuation)
                    continue
            pending.append(continuation)
        elif i in flow.returns:
            pending.append((key, None))
        elif i not in flow.stops:
            pending.append((key, i + 1))

    result = {}
    for name, mod in modules.items():
        functions = {k: mod.flows[k].collect(f.exported, visited[(name, *k)]) for k, f in mod.functions.items()}
        result[name] = Module(name, functions, {}, mod.units)
    return result
