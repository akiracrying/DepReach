"""Read a straight-line prefix of approved Clang IR for Linux x86-64.

The compiler establishes symbol and overload resolution. Only a direct call
instruction can add an edge. A function's address in data or in another
call's arguments cannot. The caller must bind the IR to the selected object.
"""
import io
import re

from scripts.build_calls import require


_NAME = r"[A-Za-z_][A-Za-z0-9_]{0,255}"
_ID = r"(?:0|[1-9][0-9]{0,8}|[-a-zA-Z$._][-a-zA-Z$._0-9]{0,255})"
_INT = r"i(?:1|8|16|32|64)"
_TYPE = rf"(?:{_INT}|float|double|ptr)"
_RESULT = rf"(?:void|(?:noundef )?{_TYPE})"
_OPERAND = rf"(?:%{_ID}|@{_NAME}|null|true|false|-?[0-9]{{1,20}}(?:\.[0-9]{{1,20}}e[+-][0-9]{{2,3}})?|0x[0-9A-F]{{16}})"
_GROUP = r"#(?:0|[1-9][0-9]{0,4})"
_ATTR = rf"(?: ({_GROUP}))?"
_HEADER = re.compile(rf"(define|declare) (?:(internal|dso_local) )?({_RESULT}) @({_NAME})\(([^()]*)\){_ATTR}( \{{)?")
_CALL = re.compile(rf"call ({_RESULT}) (@{_NAME}|%{_ID})\(([^()]*)\){_ATTR}")
_GLOBAL = re.compile(rf"@({_NAME}) = (?:(?:dso_local|internal) )?(?:global|constant) "
                     rf"({_TYPE}) ({_OPERAND}), align [1248]")
_BIND = re.compile(rf"(%{_ID}) = (.+)")
_ALIGN = r"(?:, align (?:1|2|4|8|16))?"
_ALLOCA = re.compile(rf"alloca {_TYPE}{_ALIGN}")
_LOAD = re.compile(rf"load (?:volatile )?({_TYPE}), ptr (%{_ID}|@{_NAME}){_ALIGN}")
_STORE = re.compile(rf"store (?:volatile )?({_TYPE}) ({_OPERAND}), ptr (%{_ID}|@{_NAME}){_ALIGN}")
_ARITHMETIC = re.compile(rf"(?:(?:add|sub|mul)(?: nuw)?(?: nsw)?|and|or|xor) ({_INT}) ({_OPERAND}), ({_OPERAND})")
_COMPARE = re.compile(rf"icmp (?:eq|ne|[us][gl][te]) ({_INT}|ptr) ({_OPERAND}), ({_OPERAND})")
_RETURN = re.compile(rf"ret (?:void|({_TYPE}) ({_OPERAND}))")
_CONTROL = {"br", "switch", "indirectbr", "invoke", "callbr", "resume", "unreachable"}
_LAYOUT = re.compile(r'target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64'
                     r'(?:-i128:128)?-f80:128-n8:16:32:64-S128"')
_TRIPLE = 'target triple = "x86_64-unknown-linux-gnu"'
_FLAGS = {"noinline", "nounwind", "optnone", "mustprogress", "nobuiltin", '"no-builtins"', '"target-cpu"="x86-64"'}
_OPTION = re.compile(r'"(?:frame-pointer|min-legal-vector-width|no-trapping-math|stack-protector-buffer-size|'
                     r'target-features|tune-cpu)"="[-a-zA-Z0-9+,.]+"')
_MAX_SYMBOLS = 4096


def _lines(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 8 << 20)
    for number, line in enumerate(io.BytesIO(raw), 1):
        require(number <= 100_000 and len(line) <= 8192)
        line = line.removesuffix(b"\r\n").removesuffix(b"\n").decode("ascii").replace("\t", " ")
        require(line.isprintable())
        # A semicolon inside a quoted filename or metadata string is data.
        quoted = False
        for i, char in enumerate(line):
            if char == '"':
                quoted = not quoted
            elif char == ";" and not quoted:
                line = line[:i]
                break
        require(not quoted)
        if line.strip():
            yield number, line.strip()


def _params(text):
    require(text.count(",") < 32)
    return [arg.strip() for arg in text.split(",")] if text else []


def _operand(kind, value, values, references):
    if value.startswith("%"):
        require(values.get(value) == kind)
    elif value.startswith("@"):
        require(kind == "ptr")
        references.add(value[1:])
        require(len(references) <= _MAX_SYMBOLS)
    elif kind == "ptr":
        require(value == "null")
    elif kind in ("float", "double"):
        require("." in value or value.startswith("0x"))
    elif value in ("true", "false"):
        require(kind == "i1")
    else:
        width = int(kind[1:])
        require(re.fullmatch(r"-?[0-9]{1,20}", value) and -(1 << (width - 1)) <= int(value) < (1 << width))


def _function(match, line, attributes):
    verb, linkage, result, name, args, attr, brace = match.groups()
    definition = verb == "define"
    require(definition == bool(brace) and (definition or linkage != "internal"))
    if attr:
        attributes.add(attr)
    result = result.removeprefix("noundef ")
    types, values = [], {}
    for arg in _params(args):
        param = re.fullmatch(rf"({_TYPE})(?: noundef)?(?: (%{_ID}))?", arg)
        require(param and bool(param[2]) == definition)
        types.append(param[1])
        if definition:
            require(param[2] not in values)
            values[param[2]] = param[1]
    signature = f"{result}({','.join(types)})"
    row = {"local": linkage == "internal", "line": line, "signature": signature, "calls": [], "gaps": []}
    return name, row, values, result


def _body(lines, row, values, result, attributes, references):
    """Stop admitting edges at the first gap, even if another block looks simple."""
    first, returned = True, False
    for line, code in lines:
        if code == "}":
            require(returned or row["gaps"])
            return
        require(not returned and not any(c in code for c in '{}"')
                and not re.search(r"(?<![%@])\basm\b", code)
                and not code.startswith(("define ", "declare ", "target ", "module ", "@")))
        if row["gaps"]:
            continue
        if first and re.fullmatch(_ID + ":", code):
            label = "%" + code[:-1]
            require(label not in values)
            values[label] = "label"
            first = False
            continue
        first = False
        dest = None
        if binding := _BIND.fullmatch(code):
            dest, code = binding.groups()
            require(dest not in values)
        if code.split(" ", 1)[0] in _CONTROL or code.endswith(":"):
            row["gaps"].append("cpp_control_flow")
            continue
        if call := _CALL.fullmatch(code):
            kind, callee, args, attr = call.groups()
            kind = kind.removeprefix("noundef ")
            require(kind != "void" or not dest)
            if attr:
                attributes.add(attr)
            if callee.startswith("%"):
                require(values.get(callee) == "ptr")
                row["gaps"].append("cpp_indirect_call")
                continue
            types = []
            for arg in _params(args):
                param = re.fullmatch(rf"({_TYPE})(?: noundef)? ({_OPERAND})", arg)
                require(param)
                _operand(param[1], param[2], values, references)
                types.append(param[1])
            row["calls"].append((callee[1:], line, f"{kind}({','.join(types)})"))
            if dest:
                values[dest] = kind
        elif ret := _RETURN.fullmatch(code):
            require(not dest and (ret[1] or "void") == result)
            if ret[1]:
                _operand(result, ret[2], values, references)
            returned = True
        elif _ALLOCA.fullmatch(code):
            require(dest)
            values[dest] = "ptr"
        elif load := _LOAD.fullmatch(code):
            require(dest)
            _operand("ptr", load[2], values, references)
            values[dest] = load[1]
        elif store := _STORE.fullmatch(code):
            require(not dest)
            _operand(store[1], store[2], values, references)
            _operand("ptr", store[3], values, references)
        elif op := _COMPARE.fullmatch(code) or _ARITHMETIC.fullmatch(code):
            require(dest)
            kind, left, right = op.groups()
            _operand(kind, left, values, references)
            _operand(kind, right, values, references)
            values[dest] = "i1" if op.re is _COMPARE else kind
        else:
            row["gaps"].append("cpp_unsupported_ir")
    raise ValueError("Unterminated LLVM function")


def parse(raw: bytes) -> dict:
    """Return definitions and their modeled outgoing calls in instruction order."""
    lines = _lines(raw)
    functions, signatures = {}, {}
    references, attributes, groups = set(), set(), set()
    triple = layout = source = False
    for number, code in lines:
        if re.fullmatch(r'source_filename = "[^"]*"', code):
            require(not source and not signatures)
            source = True
        elif _LAYOUT.fullmatch(code):
            require(not layout and not signatures)
            layout = True
        elif code == _TRIPLE:
            require(not triple and not signatures)
            triple = True
        elif match := _HEADER.fullmatch(code):
            name, row, values, result = _function(match, number, attributes)
            require(triple and name not in signatures and len(signatures) < _MAX_SYMBOLS)
            signatures[name] = row["signature"]
            if match[1] == "define":
                _body(lines, row, values, result, attributes, references)
                functions[name] = row
        elif data := _GLOBAL.fullmatch(code):
            require(triple and data[1] not in signatures and len(signatures) < _MAX_SYMBOLS)
            _operand(data[2], data[3], {}, references)
            signatures[data[1]] = None
        elif group := re.fullmatch(rf"attributes ({_GROUP}) = \{{ (.+) \}}", code):
            require(group[1] not in groups and all(flag in _FLAGS or _OPTION.fullmatch(flag)
                                                  for flag in group[2].split(" ")))
            groups.add(group[1])
        else:
            require(re.fullmatch(r"!(?:llvm\.module\.flags|llvm\.ident|[0-9]{1,5}) = !\{[^{}]*\}", code))
    require(triple and functions and attributes <= groups and references <= signatures.keys())
    for row in functions.values():
        for callee, _, signature in row["calls"]:
            require(signatures.get(callee) == signature)
    return functions
