"""Lexical checks for approved Dart units. Name resolution still needs the analyzer."""
import posixpath
import re

from scripts.build_calls import require


_SPACE = re.compile(r"[ \t\r\n\f]+|//[^\r\n]*")
_COMMENT = re.compile(r"/\*|\*/")
_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_QUOTE = re.compile(r"r?('{3}|\"{3}|['\"])")
_SPECIAL = re.compile(r"""[\\$'"\r\n]""")
_PAIRS = {"(": ")", "[": "]", "{": "}"}


def space(text, pos):
    """Skip Dart trivia, including nested block comments, without recursion."""
    while True:
        match = _SPACE.match(text, pos)
        if match:
            pos = match.end()
        elif text.startswith("/*", pos):
            depth = 1
            for marker in _COMMENT.finditer(text, pos + 2):
                depth += 1 if marker[0] == "/*" else -1
                if not depth:
                    pos = marker.end()
                    break
            else:
                raise ValueError("Unclosed source comment")
        else:
            return pos


def _top(text):
    """Emit only top-level tokens, keeping interpolation expressions inside their strings."""
    stack, quote = [], None
    pos = 0
    if text.startswith("#!"):
        pos = text.find("\n") + 1
        require(pos)
    while pos < len(text):
        require(len(stack) <= 256)
        if quote:
            marker = _SPECIAL.search(text, pos)
            require(marker)
            pos = marker.start()
            if text.startswith(quote, pos):
                pos += len(quote)
                quote = None
                if not stack:
                    yield start, text[start:pos]
            elif text.startswith("${", pos):
                stack.append(("}", quote))
                pos += 2
                quote = None
            else:
                require(len(quote) == 3 or marker[0] not in "\r\n")
                pos += 2 if marker[0] == "\\" else 1
            continue
        pos = space(text, pos)
        if pos == len(text):
            break
        string = _QUOTE.match(text, pos)
        if string:
            if not stack:
                start = pos
            if text[pos] == "r":
                end = text.find(string[1], string.end())
                require(end != -1)
                pos = end + len(string[1])
                if not stack:
                    yield start, text[start:pos]
            else:
                quote, pos = string[1], string.end()
            continue
        if text[pos] in _PAIRS:
            stack.append((_PAIRS[text[pos]], None))
            pos += 1
        elif text[pos] in ")]}":
            require(stack and stack[-1][0] == text[pos])
            _, quote = stack.pop()
            pos += 1
        else:
            name = _NAME.match(text, pos)
            end = name.end() if name else pos + 1
            if not stack:
                yield pos, text[pos:end]
            pos = end
    require(not stack and quote is None)


def _resolve(uri, literal, app):
    require(len(literal) <= 514 and literal[0] in "'\"" and literal[-1] == literal[0])
    path = literal[1:-1]
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./:-]*|\.+/[a-zA-Z0-9_./-]+", path))
    if path.startswith(("package:", "dart:")):
        return "lib/" + path.split("/", 1)[1] if path.startswith(f"package:{app}/") else path
    require(":" not in path)
    scope = ""
    if uri.startswith("package:"):
        package, uri = uri.split("/", 1)
        scope = package + "/"
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(uri), path))
    require(not resolved.startswith("../"))
    return scope + resolved


def _import(tokens, uri, app):
    """Parse a simple direct import. Conditional and deferred imports cannot authorize calls."""
    require(tokens)
    target = _resolve(uri, tokens[0], app)
    prefix, shown, hidden = None, None, set()
    i = 1
    if tokens[i:i + 2] == ["deferred", "as"]:
        i += 1
        target = None
    if i < len(tokens) and tokens[i] == "as":
        require(i + 1 < len(tokens) and _NAME.fullmatch(tokens[i + 1]))
        prefix = tokens[i + 1]
        i += 2
    while i < len(tokens):
        op, names = tokens[i], set()
        require(op in ("show", "hide"))
        i += 1
        while True:
            require(i < len(tokens) and _NAME.fullmatch(tokens[i]))
            names.add(tokens[i])
            i += 1
            if i == len(tokens) or tokens[i] != ",":
                break
            i += 1
        if op == "hide":
            hidden.update(names)
        else:
            shown = names if shown is None else shown & names
    return prefix, target, shown, hidden


def bindings(text, uri, app, declarations, names, budget):
    """Check declaration positions and index directly imported selected names by prefix."""
    pending = {row["offset"] for row in declarations}
    imported = {}
    assigned = False
    tokens = _top(text)
    for pos, token in tokens:
        if token == "import":
            directive = []
            for _, value in tokens:
                if value == ";":
                    break
                require(len(directive) < 4096)
                directive.append(value)
            else:
                raise ValueError("Unterminated Dart import")
            prefix, target, shown, hidden = _import(directive, uri, app)
            symbols = names.get(target, ())
            budget -= len(symbols)
            require(budget >= 0)
            for name in symbols:
                if name.startswith("_") or name in hidden or (shown is not None and name not in shown):
                    continue
                key = prefix, name
                if key in imported and imported[key] != target:
                    imported[key] = None
                else:
                    imported[key] = target
        elif token == ";":
            assigned = False
        elif token == "=":
            assigned = True
        elif pos in pending:
            require(not assigned)
            pending.remove(pos)
    require(not pending)
    return imported, budget
