"""Reconcile a trusted R parse export with the source of ordinary named functions."""
from dataclasses import dataclass
import re

from scripts.renv_version import valid_name


@dataclass(frozen=True, slots=True)
class Call:
    package: str | None
    symbol: str
    arity: int
    line: int


@dataclass(frozen=True, slots=True)
class Definition:
    line: int
    formals: tuple[str, ...]
    calls: tuple[Call, ...]
    gaps: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Token:
    line: int
    text: str
    kind: str


GAPS = frozenset({"binding_change", "control_flow", "dynamic_dispatch", "lazy_argument",
                  "unsupported_expression"})
_CONTROL = {"if", "else", "for", "in", "while", "repeat", "break", "next"}
_CONSTANTS = {"TRUE", "FALSE", "Inf", "NaN", "NA", "NA_integer_", "NA_real_", "NA_complex_", "NA_character_"}
_RESERVED = _CONTROL | _CONSTANTS | {"function", "NULL"}
_EXITS = {"return", "stop", "quit", "q"}
_DYNAMIC = {
    "UseMethod", "NextMethod", "standardGeneric", "callNextMethod", "do.call", "get", "get0",
    "eval", "evalq", "parse", "call", "match.fun", "getFromNamespace", "getExportedValue",
    "source", "sys.source", "library", "require", "requireNamespace", "loadNamespace",
    "assign", "delayedAssign", "substitute", "quote", "force", "on.exit", "Recall",
    "switch", ".Call", ".C", ".External", ".Fortran",
}
_OPERATORS = {
    ":::": "NS_GET_INT", "::": "NS_GET", "<<-": "LEFT_ASSIGN", "<-": "LEFT_ASSIGN", ":=": "LEFT_ASSIGN",
    "->>": "RIGHT_ASSIGN", "->": "RIGHT_ASSIGN", "|>": "PIPE", "[[": "LBB", "**": "'^'",
    "&&": "AND2", "&": "AND", "||": "OR2", "|": "OR", "==": "EQ", "!=": "NE",
    "<=": "LE", ">=": "GE", "<": "LT", ">": "GT", "_": "PLACEHOLDER",
}
_PUNCTUATION = set("()[]{},;+-*/^$@~!:?\\")
_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = set(_OPEN.values())
_WORD = re.compile(r"[A-Za-z.][A-Za-z0-9._]*")
_NUMBER = re.compile(r"(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?[Li]?")
_QUOTE_OR_ESCAPE = re.compile(r"""['"\\]""")
_SPECIAL = re.compile(r"%[^%]*%")
_IDENTIFIERS = {"SYMBOL", "SYMBOL_PACKAGE", "SYMBOL_FUNCTION_CALL", "SYMBOL_FORMALS", "SYMBOL_SUB", "SLOT"}
_LITERALS = {"NUM_CONST", "NULL_CONST", "STR_CONST"}


def valid_symbol(value) -> bool:
    return (type(value) is str and 0 < len(value) <= 128 and value not in _RESERVED
            and re.fullmatch(r"\.?[A-Za-z][A-Za-z0-9._]*", value) is not None)


def static_call_symbol(value) -> bool:
    return valid_symbol(value) and value not in _DYNAMIC and value not in _EXITS


def _check(condition):
    if not condition:
        raise ValueError("Invalid or unsupported R parse export")


def _lexeme(line, pos, kind):
    """Derive the longest token from source before comparing untrusted boundaries."""
    char = line[pos]
    if char == "#":
        _check(kind == "COMMENT")
        return line[pos:]
    if char in "'\"":
        _check(kind == "STR_CONST")
        # Do not backtrack over a long malformed string or accept a prefix
        # ending at an escaped quote.
        end = pos + 1
        while True:
            match = _QUOTE_OR_ESCAPE.search(line, end)
            _check(match)
            end = match.end()
            if match[0] == char:
                return line[pos:end]
            if match[0] == "\\":
                _check(end < len(line) and line[end] in "\\'\"abfnrtv")
                end += 1
    if char == "%":
        match = _SPECIAL.match(line, pos)
        _check(match and kind == "SPECIAL")
        return match[0]
    if number := _NUMBER.match(line, pos):
        _check(kind == "NUM_CONST")
        return number[0]
    if word := _WORD.match(line, pos):
        text = word[0]
        if text in _CONSTANTS:
            _check(kind == "NUM_CONST")
        elif text in _RESERVED:
            _check(kind == ("NULL_CONST" if text == "NULL" else text.upper()))
        else:
            _check(kind in _IDENTIFIERS and (valid_symbol(text) or text == "..."))
        return text
    for op, token in _OPERATORS.items():
        if line.startswith(op, pos):
            _check(kind == token)
            return op
    if char == "=":
        _check(kind in {"EQ_ASSIGN", "EQ_SUB", "EQ_FORMALS"})
    else:
        _check(char in _PUNCTUATION and kind == f"'{char}'")
    return char


def _tokens(raw, records):
    _check(type(raw) is bytes and 0 < len(raw) <= 1 << 20 and b"\0" not in raw)
    _check(type(records) is list and 0 < len(records) <= 100_000)
    text = raw.decode("utf-8").replace("\r\n", "\n")
    _check("\r" not in text and not text.startswith("\ufeff"))
    result = []
    index = 0
    for number, line in enumerate(text.split("\n"), 1):
        line = line.expandtabs(8)
        pos = 0
        while pos < len(line):
            if line[pos] == " ":
                pos += 1
                continue
            _check(index < len(records))
            row = records[index]
            _check(type(row) is list and len(row) == 5 and all(type(n) is int for n in row[:4])
                   and type(row[4]) is str)
            kind = row[4]
            value = _lexeme(line, pos, kind)
            _check(row[:4] == [number, pos + 1, number, pos + len(value)])
            if kind != "COMMENT":
                result.append(_Token(number, value, kind))
            index += 1
            pos += len(value)
    _check(index == len(records) and result)
    return result


def _pairs(tokens):
    """Validate contextual labels and index delimiters without recursive descent."""
    stack, pairs = [], {}
    for i, token in enumerate(tokens):
        text = token.text
        if text in _OPEN or text == "[[":
            stack.append(i)
            if text == "[[":
                stack.append(i)
            _check(len(stack) <= 256)
        elif text in _CLOSE:
            _check(stack)
            start = stack.pop()
            _check(_OPEN[tokens[start].text[0]] == text)
            pairs[start] = i
        elif token.kind in _IDENTIFIERS or text == "=":
            parent = stack[-1] if stack and tokens[stack[-1]].text != "{" else None
            formal = parent and tokens[parent - 1].text in {"function", "\\"}
            before = tokens[i - 1].text if i else ""
            after = ""
            if i + 1 < len(tokens) and (parent is not None or tokens[i + 1].line == token.line):
                after = tokens[i + 1].text
            if text == "=":
                expected = "EQ_FORMALS" if formal else "EQ_SUB" if parent is not None else "EQ_ASSIGN"
            elif before == "@":
                expected = "SLOT"
            elif after in {"::", ":::"}:
                expected = "SYMBOL_PACKAGE"
            elif after == "(":
                expected = "SYMBOL_FUNCTION_CALL"
            elif formal and before in {"(", ","}:
                expected = "SYMBOL_FORMALS"
            elif after == "=" and parent is not None:
                expected = "SYMBOL_SUB"
            else:
                expected = "SYMBOL"
            _check(token.kind == expected)
    _check(not stack)
    return pairs


def _end(tokens, pairs, start, limit):
    i = start
    while i < limit and tokens[i].text != ";":
        if i > start and tokens[i].line != tokens[i - 1].line:
            break
        i = pairs.get(i, i) + 1
    return i


def _atom(token, formals):
    return token.kind in _LITERALS or (token.kind == "SYMBOL" and token.text in formals)


def _full_call(tokens, pairs, start, end):
    head = start + 2 if tokens[start].kind == "SYMBOL_PACKAGE" else start
    return (head + 1 < end and tokens[head].kind == "SYMBOL_FUNCTION_CALL"
            and pairs.get(head + 1) == end - 1)


def _expression(tokens, pairs, start, end, formals, calls):
    """Accept only a complete expression. Never visit a promised argument as a call."""
    _check(tokens[start].text != "(" or pairs[start] > start + 1)
    if end == start + 1 and _atom(tokens[start], formals):
        return None
    for token in tokens[start:end]:
        if token.text in _CONTROL or (token.kind == "SYMBOL_FUNCTION_CALL" and token.text in _EXITS):
            return "control_flow"
        if token.kind in {"LEFT_ASSIGN", "RIGHT_ASSIGN", "EQ_ASSIGN", "FUNCTION"}:
            return "binding_change"
        if token.text in {":::", "$", "@"}:
            return "dynamic_dispatch"
        if token.kind == "SYMBOL_FUNCTION_CALL" and not static_call_symbol(token.text):
            return "dynamic_dispatch"
    if not _full_call(tokens, pairs, start, end):
        return "unsupported_expression"
    package = None
    i = start
    if tokens[i].kind == "SYMBOL_PACKAGE":
        package = tokens[i].text
        if not valid_name(package):
            return "unsupported_expression"
        i += 2
    symbol = tokens[i].text
    if not valid_symbol(symbol) or (package is None and symbol in formals):
        return "dynamic_dispatch"
    args = tokens[i + 2:end - 1]
    if any(t.kind == "SYMBOL_FUNCTION_CALL" for t in args):
        return "lazy_argument"
    if args and (len(args) % 2 == 0 or any(t.text != "," for t in args[1::2])
                 or not all(_atom(t, formals) for t in args[::2])):
        return "unsupported_expression"
    calls.append(Call(package, symbol, (len(args) + 1) // 2, tokens[start].line))
    return None


def _body(tokens, pairs, start, end, formals):
    calls = []
    while start < end:
        stop = _end(tokens, pairs, start, end)
        _check(stop > start)
        gap = _expression(tokens, pairs, start, stop, formals, calls)
        if gap:
            # A prior assignment or early exit can change any later apparent call.
            return (), (gap,)
        start = stop + int(stop < end and tokens[stop].text == ";")
    return tuple(calls), ()


def parse(raw: bytes, tokens: list) -> dict[str, Definition]:
    """Read unique top-level declarations. The calling adapter resolves ownership."""
    source = _tokens(raw, tokens)
    pairs = _pairs(source)
    result = {}
    i, size = 0, len(source)
    while i < size:
        name = source[i]
        _check(name.kind == "SYMBOL" and valid_symbol(name.text) and name.text not in result)
        _check([t.text for t in source[i + 1:i + 4]] == ["<-", "function", "("]
               and source[i + 1].line == name.line)
        close = pairs[i + 3]
        args = source[i + 4:close]
        _check(not args or (len(args) % 2 and all(t.text == "," for t in args[1::2])
                           and all(t.kind == "SYMBOL_FORMALS" and valid_symbol(t.text) for t in args[::2])))
        formals = tuple(t.text for t in args[::2])
        names = set(formals)
        _check(len(names) == len(formals) and close + 1 < size)
        start = close + 1
        if source[start].text == "{":
            i = pairs[start] + 1
            calls, gaps = _body(source, pairs, start + 1, i - 1, names)
        else:
            i = _end(source, pairs, start, size)
            _check(i > start)
            calls, gaps = _body(source, pairs, start, i, names)
            # An unsupported unbraced expression can continue across a newline
            # and capture what looks like another top-level definition.
            _check(not gaps or i == size or source[i].text == ";" or _full_call(source, pairs, start, i))
        result[name.text] = Definition(name.line, formals, calls, gaps)
        if i < size and source[i].text == ";":
            i += 1
        else:
            _check(i == size or source[i].line > source[i - 1].line)
    return result
