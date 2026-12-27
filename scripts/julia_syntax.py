"""Verify Julia parser byte ranges and read a bounded subset of explicit module methods."""
from dataclasses import dataclass
import re


@dataclass(frozen=True, slots=True)
class Call:
    package: str | None
    symbol: str
    line: int
    arity: int


@dataclass(frozen=True, slots=True)
class Definition:
    symbol: str
    line: int
    formals: tuple[str, ...]
    typed: bool
    calls: tuple[Call, ...]
    gaps: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Module:
    name: str
    imports: frozenset[str]
    exports: frozenset[str]
    functions: tuple[Definition, ...]


GAPS = frozenset({"dynamic_call", "shadowed_binding", "macro_expansion"})
_KEYWORDS = {"module", "end", "import", "export", "function", "return"}
_RESERVED = _KEYWORDS | {
    "abstract", "as", "baremodule", "begin", "break", "catch", "ccall", "const", "continue", "do", "else",
    "elseif", "eval", "false", "finally", "for", "global", "if", "in", "include", "isa", "let", "llvmcall",
    "local", "macro", "mutable", "new", "outer", "primitive", "public", "quote", "struct", "true", "try",
    "type", "using", "where", "while",
}
_DEVICE = re.compile(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", re.I | re.ASCII)
_LEXEME = re.compile(rb"[ \t]+|\r?\n|#[^\r\n]*|[A-Za-z_][A-Za-z0-9_]*!?|[0-9]+|::|[(),.=@]")


def valid_module(value) -> bool:
    return (type(value) is str and value not in {"Main", "Base", "Core"}
            and re.fullmatch(r"[A-Z][A-Za-z0-9_]{0,62}", value) is not None
            and not _DEVICE.fullmatch(value))


def valid_symbol(value) -> bool:
    return (type(value) is str and value not in _RESERVED
            and re.fullmatch(r"[a-z][A-Za-z0-9_]{0,62}!?", value) is not None)


def _binding(value) -> bool:
    return (value not in _RESERVED and bool(value.strip("_"))
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}!?", value) is not None)


def _check(condition):
    if not condition:
        raise ValueError("Invalid or unsupported Julia parse export")


def _lines(raw, records):
    """Match significant tokens against original one-based inclusive UTF-8 byte ranges."""
    _check(type(raw) is bytes and 0 < len(raw) <= 1 << 20 and b"\0" not in raw)
    _check(type(records) is list and 0 < len(records) <= 100_000)
    raw.decode("utf-8")
    lines, words = [], []
    pos = index = previous = 0
    line = 1
    while pos < len(raw):
        match = _LEXEME.match(raw, pos)
        _check(match)
        start, pos = match.span()
        token = match[0]
        if token.endswith(b"\n"):
            if words:
                lines.append((line, words))
                words = []
            line += 1
            continue
        if token.startswith(b"#"):
            _check(not token.startswith(b"#="))
            continue
        if token.startswith((b" ", b"\t")):
            continue
        _check(index < len(records))
        row = records[index]
        index += 1
        word = token.decode("ascii")
        if word[0].isalpha() or word[0] == "_":
            kind = word if word in _KEYWORDS else "Identifier"
            _check(word in _KEYWORDS or word not in _RESERVED)
            # Do not let a split != operator masquerade as an assignment to an identifier ending in !.
            _check(not word.endswith("!") or not re.match(rb"[=A-Za-z0-9_]", raw[pos:pos + 1]))
        else:
            kind = "Integer" if word.isdigit() else word
        _check(type(row) is list and len(row) == 3 and type(row[0]) is str
               and type(row[1]) is type(row[2]) is int and row == [kind, start + 1, pos])
        if word in ("(", ".") or words and words[-1] in (".", "@"):
            _check(start == previous)
        previous = pos
        words.append(word)
    if words:
        lines.append((line, words))
    _check(index == len(records))
    return lines


def _formals(words):
    _check(len(words) >= 3 and valid_symbol(words[0]) and words[1] == "(" and words[-1] == ")")
    formals, typed = [], False
    i = 2
    while i < len(words) - 1:
        if formals:
            _check(words[i] == ",")
            i += 1
        name = words[i]
        _check(_binding(name) and name not in formals and len(formals) < 32)
        formals.append(name)
        i += 1
        if words[i] == "::":
            _check(valid_module(words[i + 1]))
            typed = True
            i += 2
    return tuple(formals), typed


def _argument(word, formals) -> bool:
    return word in formals or re.fullmatch(r"0|[1-9][0-9]{0,8}", word) is not None


def _expression(words, line, formals, calls, gaps):
    """Only direct calls on formal parameters and small literal integers have known arguments."""
    if words[:1] == ["@"]:
        _check(len(words) >= 3 and valid_symbol(words[1]))
        gaps.add("macro_expansion")
        words = words[2:]
    if len(words) == 1:
        _check(_argument(words[0], formals))
        return
    package = None
    if words[1:2] == ["."]:
        package = words[0]
        if package in formals:
            gaps.add("shadowed_binding")
        else:
            _check(valid_module(package))
        words = words[2:]
    _check(len(words) >= 3 and words[1] == "(" and words[-1] == ")")
    if package is None and words[0] in formals:
        gaps.add("dynamic_call")
    else:
        _check(valid_symbol(words[0]))
    args = words[2:-1]
    _check(not args or len(args) % 2 and len(args) <= 63
           and all(_argument(arg, formals) for arg in args[::2]) and all(op == "," for op in args[1::2]))
    if not gaps:
        calls.append(Call(package, words[0], line, (len(args) + 1) // 2))


def _definition(lines, i):
    number, words = lines[i]
    i += 1
    if words[0] == "function":
        head = words[1:]
        start = i
        while i < len(lines) and lines[i][1] != ["end"]:
            i += 1
        _check(start < i < len(lines))
        body = lines[start:i]
        i += 1
    else:
        _check("=" in words)
        split = words.index("=")
        head, body = words[:split], [(number, words[split + 1:])]
    formals, typed = _formals(head)
    calls, gaps = [], set()
    for line, statement in body:
        if statement[:1] == ["return"]:
            _check(line == body[-1][0])
            statement = statement[1:]
        if statement[1:2] == ["="]:
            _check(_binding(statement[0]))
            gaps.add("shadowed_binding")
            statement = statement[2:]
        _expression(statement, line, formals, calls, gaps)
    # A local binding can shadow a global throughout the function, even before assignment.
    return Definition(head[0], number, formals, typed, () if gaps else tuple(calls), tuple(sorted(gaps))), i


def parse(raw: bytes, tokens: list) -> Module:
    """Parse declarations independently. The build adapter resolves imports, exports and dispatch."""
    lines = _lines(raw, tokens)
    _check(len(lines) >= 3 and lines[-1][1] == ["end"])
    header = lines[0][1]
    _check(len(header) == 2 and header[0] == "module" and valid_module(header[1]))
    name = header[1]
    imports, exports, functions = set(), set(), []
    i = 1
    while i < len(lines) - 1:
        _, words = lines[i]
        if words[0] in ("import", "export"):
            _check(not functions and len(words) % 2 == 0 and all(op == "," for op in words[2::2]))
            target, valid = (imports, valid_module) if words[0] == "import" else (exports, valid_symbol)
            for item in words[1::2]:
                _check(valid(item) and item != name and item not in target)
                target.add(item)
            i += 1
        else:
            definition, i = _definition(lines, i)
            functions.append(definition)
    _check(i == len(lines) - 1 and functions and exports <= {f.symbol for f in functions})
    return Module(name, frozenset(imports), frozenset(exports), tuple(functions))
