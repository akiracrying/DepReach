"""Read declared JVM calls without loading classes or running a verifier.

The control-flow model follows ordinary successors, including both sides
of a conditional. Exception dispatch and legacy subroutines leave gaps.
Stack types, JVM linkage and runtime feasibility are outside this model.
"""
from dataclasses import dataclass, replace
import re


MAX_METHOD_DESCRIPTOR = 4608


@dataclass(frozen=True, slots=True)
class Call:
    owner: str
    name: str
    descriptor: str
    opcode: str
    offset: int
    interface_ref: bool = False


@dataclass(frozen=True, slots=True)
class Method:
    access: int
    calls: tuple[Call, ...]
    gaps: tuple[str, ...]
    groovy_generated: bool = False
    annotations: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class ClassFile:
    owner: str
    access: int
    major: int
    methods: dict[tuple[str, str], Method]
    annotations: frozenset[str] = frozenset()
    inherited: bool = False


def _check(predicate):
    if not predicate:
        raise ValueError("Invalid or unsupported JVM class")


def _identifier(name):
    return bool(name) and name.replace("$", "_").isidentifier()


def valid_owner(owner):
    return (type(owner) is str and 0 < len(owner) <= 1024 and owner.count("/") < 128
            and all(_identifier(part) or part == "package-info" for part in owner.split("/")))


# Kotlin value-class methods use an implementation suffix or a seven-character
# URL-safe suffix. Keep the final character's padding bits and the observed
# helper suffixes constrained. The full name remains part of method identity.
_VALUE_METHOD = re.compile(r"(?:impl|[A-Za-z0-9_-]{6}[AEIMQUYcgkosw048])(?:\$(?:annotations|default|kotlin_stdlib))?")
_UNSIGNED_EXTREMUM = re.compile(r"(?:max|min)(?:By|With)?OrThrow-U")
_UNSIGNED_CAPTURE = re.compile(r"\$\$v\$c\$kotlin-U(?:Byte|Short|Int|Long)Array\$-\$this\$asList\$0")


def _kotlin_method(name):
    base, dash, suffix = name.partition("-")
    if not dash or not _identifier(base):
        return False
    if name == "equals-impl0" or _VALUE_METHOD.fullmatch(suffix) or _UNSIGNED_EXTREMUM.fullmatch(name):
        return True
    # A generated accessor for a superclass member can include an integer suffix.
    return (base.startswith("access$") and base.endswith("$s")
            and re.fullmatch(r"[1-9][0-9]{0,9}", suffix) is not None)


def _field_name(name):
    return len(name) <= 256 and (_identifier(name) or _UNSIGNED_CAPTURE.fullmatch(name) is not None)


def valid_name(name):
    return (type(name) is str and 0 < len(name) <= 256
            and (name in ("<init>", "<clinit>") or _identifier(name) or _kotlin_method(name)))


def _field(text, pos):
    start = pos
    while pos < len(text) and text[pos] == "[":
        pos += 1
    _check(pos < len(text) and pos - start <= 255)
    if text[pos] == "L":
        end = text.find(";", pos)
        _check(end > pos and valid_owner(text[pos + 1:end]))
        return end + 1, 1
    _check(text[pos] in "BCDFIJSZ")
    return pos + 1, 2 if pos == start and text[pos] in "JD" else 1


def _slots(text):
    _check(type(text) is str and 3 <= len(text) <= MAX_METHOD_DESCRIPTOR and text.startswith("("))
    count, pos = 0, 1
    while pos < len(text) and text[pos] != ")":
        pos, width = _field(text, pos)
        count += width
    _check(count <= 255 and pos + 1 < len(text))
    _check(text[pos + 1:] == "V" or _field(text, pos + 1)[0] == len(text))
    return count


def valid_descriptor(text):
    try:
        _slots(text)
        return True
    except ValueError:
        return False


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        start = self.pos
        self.pos += n
        _check(self.pos <= len(self.data))
        return self.data[start:self.pos]

    def number(self, width=2, *, signed=False):
        return int.from_bytes(self.take(width), "big", signed=signed)

    def end(self):
        _check(self.pos == len(self.data))


def _utf(raw):
    # Modified UTF-8 represents NUL as C0 80 and supplementary characters
    # as a pair of separately encoded UTF-16 code units.
    _check(b"\0" not in raw and max(raw, default=0) < 0xf0)
    value = raw.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
    if any(0xd800 <= ord(c) <= 0xdfff for c in value):
        value = value.encode("utf-16-be", "surrogatepass").decode("utf-16-be", "surrogatepass")
    return value


class _Pool:
    def __init__(self, data, major):
        self.major = major
        self.entries = [()]
        self.bootstrap_count = 0
        self.signatures = {}
        count = data.number()
        while len(self.entries) < count:
            tag = data.number(1)
            if tag == 1:
                entry = tag, _utf(data.take(data.number()))
            elif tag in (3, 4, 5, 6):
                data.take(8 if tag in (5, 6) else 4)
                entry = (tag,)
            elif tag in (7, 8, 16):
                entry = tag, data.number()
            elif tag in (9, 10, 11, 12, 17, 18):
                entry = tag, data.number(), data.number()
            else:
                _check(tag == 15)
                entry = tag, data.number(1), data.number()
            self.entries.append(entry)
            if tag in (5, 6):
                self.entries.append(())
        _check(len(self.entries) == count)
        for item in self.entries:
            if item:
                self._validate(item)

    def get(self, index, *tags):
        _check(0 < index < len(self.entries))
        item = self.entries[index]
        _check(item and item[0] in tags)
        return item

    def text(self, index):
        return self.get(index, 1)[1]

    def owner(self, index):
        return self.text(self.get(index, 7)[1])

    def signature(self, index):
        if index not in self.signatures:
            _, n, d = self.get(index, 12)
            name, desc = self.text(n), self.text(d)
            if desc.startswith("("):
                _check(valid_name(name) and name != "<clinit>")
                _check(name != "<init>" or desc.endswith(")V"))
                slots = _slots(desc)
            else:
                _check(_field_name(name))
                _check(len(desc) <= 2048 and _field(desc, 0)[0] == len(desc))
                slots = None
            self.signatures[index] = name, desc, slots
        return self.signatures[index]

    def _validate(self, item):
        tag = item[0]
        if tag in (15, 16, 17, 18):
            _check(self.major >= (55 if tag == 17 else 51))
        if tag == 7:
            owner = self.text(item[1])
            if owner.startswith("["):
                _check(len(owner) <= 2048 and _field(owner, 0)[0] == len(owner))
            else:
                _check(valid_owner(owner))
        elif tag == 8:
            self.text(item[1])
        elif tag in (9, 10, 11, 17, 18):
            if tag in (17, 18):
                self.bootstrap_count = max(self.bootstrap_count, item[1] + 1)
            else:
                self.get(item[1], 7)
            name, _, slots = self.signature(item[2])
            _check((slots is None) == (tag in (9, 17)) and (name != "<init>" or tag == 10))
        elif tag == 12:
            self.text(item[1])
            self.text(item[2])
        elif tag == 15:
            kind, target = item[1:]
            _check(1 <= kind <= 9)
            if kind <= 4:
                self.get(target, 9)
            else:
                ref = self.get(target, 10, 11)
                _check(ref[0] == (11 if kind == 9 else 10) or (kind in (6, 7) and self.major >= 52))
                _check((kind == 8) == (self.signature(ref[2])[0] == "<init>"))
        elif tag == 16:
            _check(valid_descriptor(self.text(item[1])))

    def attributes(self, reader):
        for _ in range(reader.number()):
            name = self.text(reader.number())
            _check(0 < len(name) <= 256)
            yield name, reader.take(reader.number(4))


_GENERATED = "Lgroovy/transform/Generated;"
_ANNOTATION_CONSTANTS = {**dict.fromkeys(b"BCISZ", 3), ord("F"): 4, ord("J"): 5, ord("D"): 6, ord("s"): 1}


def _direct_annotations(raw, pool):
    """Validate nested values but retain only direct annotation descriptors."""
    data = _Reader(raw)

    def annotation_type():
        desc = pool.text(data.number())
        _check(desc.startswith("L") and desc.endswith(";") and valid_owner(desc[1:-1]))
        return desc

    def value(depth):
        _check(depth <= 32)
        tag = data.number(1)
        if tag in _ANNOTATION_CONSTANTS:
            pool.get(data.number(), _ANNOTATION_CONSTANTS[tag])
        elif tag == ord("e"):
            annotation_type()
            _check(_field_name(pool.text(data.number())))
        elif tag == ord("c"):
            desc = pool.text(data.number())
            _check(desc == "V" or len(desc) <= 2048 and _field(desc, 0)[0] == len(desc))
        elif tag == ord("@"):
            annotation(depth)
        else:
            _check(tag == ord("["))
            for _ in range(data.number()):
                value(depth + 1)

    def annotation(depth):
        desc, count = annotation_type(), data.number()
        _check(desc != _GENERATED or count == 0)
        names = set()
        for _ in range(count):
            name = pool.text(data.number())
            _check(_field_name(name) and name not in names)
            names.add(name)
            value(depth + 1)
        return desc

    direct = set()
    for _ in range(data.number()):
        desc = annotation(0)
        _check(desc not in direct)
        direct.add(desc)
    data.end()
    return frozenset(direct)


_GROOVY_BOOTSTRAP = ("(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;"
                     "Ljava/lang/String;I)Ljava/lang/invoke/CallSite;")


def _groovy_bootstrap(pool, handle, arguments):
    _, kind, target = handle
    if kind != 6 or arguments != [8, 3]:
        return False
    tag, cls, signature = pool.get(target, 10, 11)
    name, desc, _ = pool.signature(signature)
    return (tag == 10 and name == "bootstrap" and desc == _GROOVY_BOOTSTRAP
            and pool.owner(cls) in ("org/codehaus/groovy/vmplugin/v8/IndyInterface",
                                    "org/codehaus/groovy/vmplugin/v7/IndyInterface"))


_INVOKES = ("invokevirtual", "invokespecial", "invokestatic", "invokeinterface")
_LOCALS = {*range(0x15, 0x1a), *range(0x36, 0x3b)}


def _switch(code, pos, opcode):
    padding = -code.pos % 4
    _check(code.take(padding) == bytes(padding))
    default = pos + code.number(4, signed=True)
    if opcode == 0xaa:
        low, high = code.number(4, signed=True), code.number(4, signed=True)
        count = high - low + 1
        _check(0 < count <= (len(code.data) - code.pos) // 4)
        return [default, *(pos + code.number(4, signed=True) for _ in range(count))]
    count = code.number(4, signed=True)
    _check(0 <= count <= (len(code.data) - code.pos) // 8)
    destinations, previous = [default], None
    for _ in range(count):
        key = code.number(4, signed=True)
        _check(previous is None or key > previous)
        previous = key
        destinations.append(pos + code.number(4, signed=True))
    return destinations


def _invoke(code, pool, pos, op):
    if op == 0xba:
        _, bootstrap, _ = pool.get(code.number(), 18)
        _check(code.number() == 0)
        # BootstrapMethods follows the method bodies. Retain the index only
        # for sites that can be visited from the start of this method.
        return bootstrap
    kind, cls, signature = pool.get(code.number(), 10, 11)
    owner = pool.owner(cls)
    name, desc, slots = pool.signature(signature)
    _check(name != "<init>" or op == 0xb7)
    _check(slots < 255 or op == 0xb8)
    if op == 0xb9:
        _check(kind == 11 and code.number(1) == slots + 1 and code.number(1) == 0)
    elif kind == 11:
        _check(op in (0xb7, 0xb8) and pool.major >= 52)
    if owner.startswith("["):
        return "unsupported_bytecode"
    return Call(owner, name, desc, _INVOKES[op - 0xb6], pos, interface_ref=kind == 11)


def _decode(code, pool, result):
    """Validate boundaries before following any branch, even in dead code."""
    successors, evidence = {}, {}
    while code.pos < len(code.data):
        pos = code.pos
        op = code.number(1)
        _check(op <= 0xc9)
        ends = 0xac <= op <= 0xb1 or op == 0xbf
        if 0xac <= op <= 0xb1:
            _check(result in ("BCISZ", "J", "F", "D", "[L", "V")[op - 0xac])
        targets = []
        if op == 0x10 or op in _LOCALS:
            code.take(1)
        elif op in (0x11, 0x84):
            code.take(2)
        elif 0x12 <= op <= 0x14:
            item = pool.get(code.number(1 if op == 0x12 else 2), 3, 4, 5, 6, 7, 8, 15, 16, 17)
            wide = item[0] in (5, 6)
            if item[0] == 17:
                wide = pool.signature(item[2])[1] in ("J", "D")
                evidence[pos] = "unsupported_bytecode"
            _check((op == 0x14) == wide)
        elif 0x99 <= op <= 0xa8 or 0xc6 <= op <= 0xc9:
            targets.append(pos + code.number(4 if op >= 0xc8 else 2, signed=True))
            ends = op in (0xa7, 0xa8, 0xc8, 0xc9)
        elif op == 0xa9:
            code.take(1)
            ends = True
        elif op in (0xaa, 0xab):
            targets = _switch(code, pos, op)
            ends = True
        elif 0xb2 <= op <= 0xb5:
            pool.get(code.number(), 9)
            if op in (0xb2, 0xb3):
                # getstatic and putstatic may run an implicit class initializer.
                evidence[pos] = "class_initialization"
        elif 0xb6 <= op <= 0xba:
            evidence[pos] = _invoke(code, pool, pos, op)
        elif op in (0xbb, 0xbd, 0xc0, 0xc1):
            owner = pool.owner(code.number())
            _check(op != 0xbb or not owner.startswith("["))
        elif op == 0xbc:
            _check(4 <= code.number(1) <= 11)
        elif op == 0xc4:
            op = code.number(1)
            _check(op in _LOCALS or op in (0x84, 0xa9))
            code.take(4 if op == 0x84 else 2)
            ends = op == 0xa9
        elif op == 0xc5:
            owner = pool.owner(code.number())
            _check(0 < code.number(1) <= len(owner) - len(owner.lstrip("[")))
        if op in (0xa8, 0xa9, 0xc9):
            _check(pool.major < 51)
            evidence[pos] = "unsupported_bytecode"
        if not ends:
            targets.append(code.pos)
        successors[pos] = targets
    _check(all(dest in successors for offsets in successors.values() for dest in offsets))
    return successors, evidence


def _code(raw, pool, descriptor):
    attr = _Reader(raw)
    attr.take(4)  # max_stack and max_locals
    size = attr.number(4)
    _check(0 < size < 65536)
    successors, evidence = _decode(_Reader(attr.take(size)), pool, descriptor[descriptor.index(")") + 1])
    gaps = set()
    for _ in range(attr.number()):
        start, end, handler, catch = (attr.number() for _ in range(4))
        _check(start in successors and start < end and (end == size or end in successors)
               and handler in successors)
        if catch:
            _check(not pool.owner(catch).startswith("["))
        gaps.add("exception_handler")
    for _ in pool.attributes(attr):
        pass
    attr.end()
    pending, visited, dynamic = [0], set(), set()
    while pending:
        offset = pending.pop()
        if offset in visited:
            continue
        visited.add(offset)
        item = evidence.get(offset)
        if isinstance(item, str):
            gaps.add(item)
        elif isinstance(item, int):
            gaps.add("invokedynamic")
            dynamic.add(item)
        pending.extend(successors[offset])
    calls = tuple(item for pos, item in evidence.items() if pos in visited and isinstance(item, Call))
    return calls, tuple(sorted(gaps)), dynamic


def parse(raw: bytes, *, java: int, annotations=False) -> ClassFile:
    """Parse a bounded ordinary class file for an explicitly selected runtime."""
    _check(type(raw) is bytes and 0 < len(raw) <= 4 * 1024 * 1024)
    _check(type(java) is int and 8 <= java <= 21)
    reader = _Reader(raw)
    _check(reader.take(4) == b"\xca\xfe\xba\xbe")
    minor, major = reader.number(), reader.number()
    _check(45 <= major <= java + 44 and (major < 56 or minor == 0))
    pool = _Pool(reader, major)
    access, owner, parent = reader.number(), pool.owner(reader.number()), reader.number()
    _check(not access & 0x8000 and not owner.startswith("["))
    _check(not (access & 0x10 and access & 0x400))
    _check(not access & 0x0200 or access & 0x0400)
    _check((parent == 0) == (owner == "java/lang/Object"))
    if parent:
        base = pool.owner(parent)
        _check(not base.startswith("[") and base != owner)
    interfaces = reader.number()
    inherited = bool(interfaces or parent and base != "java/lang/Object")
    for _ in range(interfaces):
        _check(not pool.owner(reader.number()).startswith("["))
    fields = set()
    for _ in range(reader.number()):
        reader.number()
        name, desc = pool.text(reader.number()), pool.text(reader.number())
        _check(_field_name(name) and (name, desc) not in fields)
        _check(len(desc) <= 2048 and _field(desc, 0)[0] == len(desc))
        fields.add((name, desc))
        for _ in pool.attributes(reader):
            pass
    methods, dynamic = {}, {}
    count = reader.number()
    _check(count <= 8192)
    remaining = 100_000
    for _ in range(count):
        flags = reader.number()
        name, desc = pool.text(reader.number()), pool.text(reader.number())
        _check(valid_name(name) and (name, desc) not in methods)
        _check(flags & 7 in (0, 1, 2, 4))
        _check(not flags & 0x0400 or not flags & 0x093a)
        _check(_slots(desc) + (not flags & 8) <= 255)
        _check(name != "<init>" or (not flags & 0x0508 and desc.endswith(")V")))
        _check(name != "<clinit>" or (desc == "()V" and (major < 51 or flags & 8)))
        body = None
        markers = None
        for attr, value in pool.attributes(reader):
            if attr == "Code":
                _check(body is None and not flags & 0x0500)
                body = _code(value, pool, desc)
            elif attr == "Synthetic":
                # JVMS 4.7.8 also permits this marker in place of ACC_SYNTHETIC.
                _check(not value)
                flags |= 0x1000
            elif attr == "RuntimeVisibleAnnotations":
                _check(markers is None and major >= 49)
                markers = _direct_annotations(value, pool)
        _check(body is not None or flags & 0x0500)
        calls, gaps, sites = body if body is not None else ((), ("missing_body",), ())
        remaining -= len(calls)
        _check(remaining >= 0)
        methods[name, desc] = Method(flags, calls, gaps, bool(markers and _GENERATED in markers),
                                     markers if annotations and markers else frozenset())
        if sites:
            dynamic[name, desc] = sites
    bootstraps = None
    groovy = set()
    markers = None
    for attr, value in pool.attributes(reader):
        if annotations and attr == "RuntimeVisibleAnnotations":
            _check(markers is None and major >= 49)
            markers = _direct_annotations(value, pool)
        if annotations and attr == "Synthetic":
            _check(not value)
            access |= 0x1000
        if attr == "BootstrapMethods":
            _check(bootstraps is None and major >= 51)
            table = _Reader(value)
            bootstraps = table.number()
            for index in range(bootstraps):
                handle = pool.get(table.number(), 15)
                arguments = [pool.get(table.number(), 3, 4, 5, 6, 7, 8, 15, 16, 17)[0]
                             for _ in range(table.number())]
                if _groovy_bootstrap(pool, handle, arguments):
                    groovy.add(index)
            table.end()
    _check((bootstraps or 0) >= pool.bootstrap_count)
    reader.end()
    for key, sites in dynamic.items():
        if not sites.isdisjoint(groovy):
            method = methods[key]
            methods[key] = replace(method, gaps=tuple(sorted((*method.gaps, "groovy_dynamic_dispatch"))))
    return ClassFile(owner, access, major, methods, markers or frozenset(), annotations and inherited)
