"""Read a bounded subset of Lua 5.4 source without loading any modules."""
import re
from typing import NamedTuple


_KEYWORDS = frozenset(("and break do else elseif end false for function goto if in local nil not "
                       "or repeat return then true until while").split())
_BUILTINS = frozenset("_G _ENV coroutine debug io math os package string table utf8 bit32".split())
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[^ \t\n]")
_LONG_OPEN = re.compile(r"\[(=*)\[")
_BLOCK = {"function", "do", "if", "repeat", "until", "else", "elseif", "then", "while", "for"}
GAPS = frozenset({"dynamic_import", "search_path_override", "dynamic_dispatch"})


def valid_name(value):
    return type(value) is str and _NAME.fullmatch(value) is not None and value not in _KEYWORDS


def valid_module(value):
    if type(value) is not str or len(value) > 256:
        return False
    names = value.split(".")
    return (len(names) <= 32 and names[0] not in _BUILTINS
            and all(valid_name(name) for name in names))


def _require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported Lua source")


class _Token(NamedTuple):
    text: str
    line: int


def _tokens(text):
    """Keep comments and strings opaque. Reject unsupported escapes and long strings."""
    i, line = 0, 1
    brackets = []
    while i < len(text):
        c = text[i]
        if c in " \t\n":
            line += c == "\n"
            i += 1
            continue
        if text.startswith("--", i):
            opener = _LONG_OPEN.match(text, i + 2)
            if opener:
                close = "]" + opener[1] + "]"
                stop = text.find(close, opener.end())
                _require(stop >= 0)
                line += text.count("\n", i, stop)
                i = stop + len(close)
            else:
                stop = text.find("\n", i + 2)
                i = len(text) if stop < 0 else stop
            continue
        if c in "\"'":
            stop = text.find(c, i + 1)
            _require(stop >= 0 and "\\" not in text[i:stop] and "\n" not in text[i:stop])
            yield _Token(text[i:stop + 1], line)
            i = stop + 1
            continue
        _require(c.isascii() and c.isprintable() and c not in "$@!\\?\x60")
        if c in "([{":
            _require(not _LONG_OPEN.match(text, i) and len(brackets) < 128)
            brackets.append(c)
        if c in ")]}":
            _require(brackets and brackets.pop() == {")": "(", "]": "[", "}": "{"}[c])
        token = _TOKEN.match(text, i)
        if c.isdigit() and token.end() < len(text):
            following = text[token.end()]
            _require(not following.isalpha() and following != "_")
        yield _Token(token[0], line)
        i = token.end()
    _require(not brackets)


class _Uncertain(Exception):
    pass


class _Reader:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self, offset=0):
        i = self.pos + offset
        return self.tokens[i].text if i < len(self.tokens) else ""

    def take(self, expected=None):
        value = self.peek()
        _require(value and (expected is None or value == expected))
        self.pos += 1
        return value

    def accept(self, value):
        if self.peek() == value:
            self.take()
            return True
        return False

    def name(self):
        value = self.take()
        _require(valid_name(value))
        return value

    def skip_empty(self):
        while self.accept(";"):
            pass

    def literal(self, parameters):
        value = self.peek()
        if (value.startswith(("'", '"')) or value in parameters or value in {"nil", "true", "false"}
                or re.fullmatch(r"[0-9]{1,18}", value)):
            self.take()
            return True
        return False

    def declarations(self, entry):
        imports, table = {}, None
        self.skip_empty()
        while self.peek() == "local":
            if self.peek(1) == "function":
                raise _Uncertain
            self.take()
            alias = self.name()
            if alias in {"_ENV", "require"} or alias in imports or alias == table:
                raise _Uncertain
            if not self.accept("="):
                raise _Uncertain
            if not entry and self.accept("{"):
                _require(table is None)
                self.take("}")
                table = alias
            elif self.accept("require"):
                parens = self.accept("(")
                if not self.peek().startswith(("'", '"')):
                    raise _Uncertain
                module = self.take()[1:-1]
                if not valid_module(module) or (parens and not self.accept(")")):
                    raise _Uncertain
                imports[alias] = module
            else:
                raise _Uncertain
            _require(len(imports) + int(bool(table)) <= 128)
            self.skip_empty()
        return imports, table

    def body(self, imports, parameters):
        calls = []
        self.skip_empty()
        while self.peek() and self.peek() != "end":
            terminal = self.accept("return")
            if terminal and self.peek() in {"", ";", "end"}:
                self.accept(";")
                break
            if terminal and self.literal(parameters):
                if self.peek() not in {"", ";", "end"}:
                    raise _Uncertain
            else:
                if self.peek() not in imports or self.peek() in parameters or self.peek(1) != ".":
                    raise _Uncertain
                line = self.tokens[self.pos].line
                alias = self.take()
                self.take(".")
                target = self.name()
                if not self.accept("("):
                    raise _Uncertain
                count = 0
                if self.peek() != ")":
                    while True:
                        if not self.literal(parameters):
                            raise _Uncertain
                        count += 1
                        _require(count <= 64)
                        if not self.accept(","):
                            break
                if not self.accept(")"):
                    raise _Uncertain
                calls.append((alias, target, line))
            if terminal:
                self.accept(";")
                break
            self.skip_empty()
        return calls

    def package(self, imports, table):
        _require(table is not None)
        functions = {}
        while self.peek() == "function":
            line = self.tokens[self.pos].line
            self.take()
            self.take(table)
            self.take(".")
            name = self.name()
            _require(name not in functions)
            self.take("(")
            params = set()
            if self.peek() != ")":
                while True:
                    param = self.name()
                    _require(param not in params and param != "_ENV" and len(params) < 64)
                    params.add(param)
                    if not self.accept(","):
                        break
            self.take(")")
            start = self.pos
            try:
                calls = self.body(imports, params)
                gaps = []
            except _Uncertain:
                # Discard this whole body. Never skip nested block boundaries.
                while self.peek() != "end":
                    _require(self.take() not in _BLOCK)
                calls, gaps = [], [_reason(self.tokens[start:self.pos])]
            self.take("end")
            functions[name] = {"line": line, "calls": calls, "gaps": gaps}
            self.skip_empty()
        self.take("return")
        self.take(table)
        self.accept(";")
        _require(not self.peek())
        return functions


def _reason(tokens):
    names = {t.text for t in tokens}
    if names.intersection({"package", "_ENV", "_G"}):
        return "search_path_override"
    return "dynamic_import" if "require" in names else "dynamic_dispatch"


def read(raw: bytes, *, entry: bool) -> dict:
    """Extract literal require aliases and calls on their named exports."""
    _require(type(raw) is bytes and type(entry) is bool and len(raw) <= 256 << 10)
    text = raw.decode("utf-8").replace("\r\n", "\n")
    _require(not any(c in text for c in ("\r", "\0", "\ufeff", "\u2028", "\u2029")))
    tokens = []
    for token in _tokens(text):
        _require(len(tokens) < 50_000)
        tokens.append(token)
    reader = _Reader(tokens)
    start = 0
    try:
        imports, table = reader.declarations(entry)
        if not entry:
            return {"imports": imports, "functions": reader.package(imports, table)}
        start = reader.pos
        calls = reader.body(imports, set())
        _require(not reader.peek())
        gaps = []
    except _Uncertain:
        _require(entry)
        imports, calls, gaps = {}, [], [_reason(tokens[start:])]
    return {"imports": imports, "functions": {"@init": {"line": 1, "calls": calls, "gaps": gaps}}}
