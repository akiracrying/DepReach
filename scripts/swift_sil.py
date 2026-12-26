"""Read a synchronous, straight-line prefix of raw Swift SIL from a trusted build.

The compiler establishes symbol binding. A function reference only introduces
an SSA value. Record a call at a matching apply instruction, never from a
declaration, symbol comment, referenced method or table entry.
"""
import io
import re

from scripts.build_calls import require


_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_SYMBOL = r"(?:\$s[A-Za-z0-9_]{1,1022}|[A-Za-z_][A-Za-z0-9_]{0,1023})"
_HEADER = re.compile(rf"sil\s+([^@{{}}]*)@({_SYMBOL})\s*:\s*(\$[^{{}}]+)")
_BLOCK = re.compile(r"(bb[0-9]{1,9})(?:\((.*)\))?:")
_VALUE = r"%[0-9]{1,9}"
_BIND = re.compile(rf"({_VALUE})\s*=\s*(.+)")
_REF = re.compile(rf"function_ref\s+@({_SYMBOL})\s*:\s*(\$.+)")
_APPLY = re.compile(rf"apply\s+({_VALUE})\(([^()]*)\)\s*:\s*(\$.+)")
_SCALAR = r"(?:U?Int(?:8|16|32|64)?|Float|Double|Bool)"
_THIN = re.compile(rf"\$@convention\(thin\) \(([^()]*)\) -> (\(\)|{_SCALAR})")
_ARGV = "UnsafeMutablePointer<Optional<UnsafeMutablePointer<Int8>>>"
_MANGLED_TYPES = {"y": "()", "Si": "Int", "Su": "UInt", "Sb": "Bool", "Sf": "Float", "Sd": "Double", "SS": "String"}
_FLAGS = {"hidden", "private", "shared", "public", "package", "[ossa]", "[noinline]", "[always_inline]",
          "[serialized]", "[transparent]", "[exact_self_class]"}
_DYNAMIC = {"class_method", "super_method", "witness_method", "objc_method", "objc_super_method",
            "dynamic_function_ref", "previous_dynamic_function_ref"}
_BRANCH = {"br", "cond_br", "switch_value", "switch_enum", "switch_enum_addr", "dynamic_method_br",
           "checked_cast_br", "checked_cast_value_br", "checked_cast_addr_br", "try_apply", "yield"}
_END = _BRANCH | {"throw", "unreachable", "return", "unwind", "throw_addr"}
_LIMIT_BYTES = 16 << 20
_LIMIT_FUNCTIONS = 20_000
_LIMIT_CALLS = 100_000


def owns(module, symbol):
    """Only explicit ASCII module length prefixes are in scope. Never infer aliases."""
    if not (type(module) is str and _MODULE.fullmatch(module) and type(symbol) is str
            and re.fullmatch(_SYMBOL, symbol)):
        return False
    prefix = f"$s{len(module)}{module}"
    return symbol.startswith(prefix) and len(symbol) > len(prefix)


def _lines(raw):
    require(type(raw) is bytes and 0 < len(raw) <= _LIMIT_BYTES and b"\0" not in raw)
    for number, line in enumerate(io.BytesIO(raw), 1):
        require(number <= 500_000 and len(line) <= 16_384)
        line = (line[:-2] if line.endswith(b"\r\n") else line.removesuffix(b"\n")).decode("utf-8")
        require("\r" not in line)
        code, _, comment = line.partition("//")
        code = code.strip(" \t")
        if code:
            require("/*" not in code and "*/" not in code and code.replace("\t", " ").isprintable())
            yield number, code, comment.strip()


def _thin(signature):
    match = _THIN.fullmatch(signature)
    if match:
        params = match[1].split(", ") if match[1] else []
        if all(re.fullmatch(_SCALAR, param) for param in params):
            return params, match[2]
    return None


def _encoded_shape(symbol):
    """Cross-check plain top-level functions with zero or one unlabelled scalar parameter.

    Two length-prefixed identifiers precede the type codes. Don't interpret
    labels, generic substitutions, extension contexts or compiler thunks.
    """
    tail = symbol[2:]
    for _ in range(2):
        size = re.match(r"[1-9][0-9]{0,3}", tail)
        if not size:
            return None
        end = size.end() + int(size[0])
        if end >= len(tail) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tail[size.end():end]):
            return None
        tail = tail[end:]
    if match := re.fullmatch(r"(y|S[iubfdS])yF", tail):
        return [], _MANGLED_TYPES[match[1]]
    if match := re.fullmatch(r"y(y|S[iubfdS])(S[iubfdS])F", tail):
        return [_MANGLED_TYPES[match[2]]], _MANGLED_TYPES[match[1]]
    return None


def _record(signatures, module, symbol, signature, flags=()):
    # Compare simple Swift function types across all approved modules. Generic
    # or qualified names may print differently at the definition and use.
    if symbol.startswith("$s"):
        shape = _thin(signature)
        if shape and (encoded := _encoded_shape(symbol)):
            require(shape == encoded)
        simple = signature if shape else None
        require(signatures.setdefault(symbol, simple) == simple)
        # A private definition cannot be the destination of a call from
        # another module, even with compatible parameter and result types.
        if "private" in flags:
            require(owns(module, symbol) and signatures.setdefault((symbol, "private"), True))
        elif not owns(module, symbol):
            require(not signatures.setdefault((symbol, "private"), False))


class _Body:
    def __init__(self, module, symbol, flags, signature, line):
        self.module, self.symbol = module, symbol
        self.calls, self.gaps = [], []
        self.result = {"line": line, "calls": self.calls, "gaps": self.gaps}
        self.refs, self.values, self.blocks = {}, {}, set()
        self.ended = False
        self.shape = _thin(signature)
        if symbol == "main":
            require(signature == f"$@convention(c) (Int32, {_ARGV}) -> Int32")
            self.shape = ["Int32", _ARGV], "Int32"
        if not self.shape or not set(flags) <= _FLAGS:
            self.gaps.append("swift_unsupported_signature")

    def block(self, match):
        label, arguments = match.groups()
        require(label not in self.blocks and (self.ended if self.blocks else label == "bb0"))
        self.blocks.add(label)
        self.ended = False
        if self.gaps:
            return
        if len(self.blocks) > 1:
            self.gaps.append("swift_control_flow")
            return
        if arguments:
            for argument in arguments.split(", "):
                binding = re.fullmatch(rf"({_VALUE})\s*:\s*\$([^,]+)", argument)
                require(binding and binding[1] not in self.values)
                self.values[binding[1]] = binding[2]
        require(list(self.values.values()) == self.shape[0])

    def instruction(self, code, line, signatures):
        require(self.blocks and not self.ended)
        value = None
        if bound := _BIND.fullmatch(code):
            value, code = bound.groups()
        op = code.split(maxsplit=1)[0]
        self.ended = op in _END
        if self.gaps:
            return
        require(value is None or value not in self.values)
        if op == "function_ref":
            ref = _REF.fullmatch(code)
            require(value and ref)
            target, signature = ref.groups()
            _record(signatures, self.module, target, signature)
            self.refs[value] = (target, signature)
            self.values[value] = signature
        elif op == "apply":
            call = _APPLY.fullmatch(code)
            if not call or call[1] not in self.refs:
                self.gaps.append("swift_indirect_call")
                return
            target, signature = self.refs[call[1]]
            require(signature == call[3])
            shape = _thin(signature)
            if not shape or not target.startswith("$s"):
                self.gaps.append("swift_unsupported_signature")
                return
            args = call[2].split(", ") if call[2] else []
            require([self.values.get(arg) for arg in args] == shape[0])
            self.calls.append((target, line))
            if value:
                self.values[value] = shape[1]
        elif op in _DYNAMIC:
            self.gaps.append("swift_dynamic_dispatch")
        elif op in {"thin_to_thick_function", "partial_apply", "begin_apply"}:
            self.gaps.append("swift_indirect_call")
        elif op == "return":
            # Swift 6.4 can omit the redundant annotation on a return.
            result = re.fullmatch(rf"return ({_VALUE})(?: : \$(.+))?", code)
            require(not value and result and self.values.get(result[1]) == self.shape[1])
            require(result[2] is None or result[2] == self.shape[1])
        elif self.ended:
            self.gaps.append("swift_control_flow")
        elif op == "debug_value" and not value:
            pass
        elif code == "tuple ()" and value:
            self.values[value] = "()"
        elif value and (literal := re.fullmatch(r"integer_literal \$(Builtin\.Int[0-9]+), -?[0-9]+", code)):
            self.values[value] = literal[1]
        elif value and (scalar := re.fullmatch(rf"struct \$({_SCALAR}) \(({_VALUE}) : \$(Builtin\.[A-Za-z0-9]+)\)", code)):
            require(self.values.get(scalar[2]) == scalar[3])
            self.values[value] = scalar[1]
        else:
            self.gaps.append("swift_unsupported_instruction")


def read(raw, module, *, signatures=None):
    """Return definitions and apply lines. Each scan can share one signature index."""
    require(type(module) is str and _MODULE.fullmatch(module))
    lines = _lines(raw)
    start = next(lines, None)
    require(start and start[1] == "sil_stage raw")
    if signatures is None:
        signatures = {}
    definitions, declared = {}, set()
    body = None
    depth = calls = 0
    for line, code, comment in lines:
        require(not code.startswith("sil_stage"))
        if body is not None:
            if code == "}":
                if comment.startswith("end sil function"):
                    require(comment == f"end sil function '{body.symbol}'")
                if body.blocks:
                    require(body.ended and len(definitions) < _LIMIT_FUNCTIONS)
                    require(body.symbol == "main" or owns(module, body.symbol))
                    definitions[body.symbol] = body.result
                body = None
            elif block := _BLOCK.fullmatch(code):
                body.block(block)
            else:
                require(not re.match(r"sil\b", code))
                before = len(body.calls)
                body.instruction(code, line, signatures)
                calls += len(body.calls) - before
                require(calls <= _LIMIT_CALLS)
        elif re.match(r"sil\b", code):
            header = _HEADER.fullmatch(code.removesuffix("{").rstrip())
            require(not depth and header)
            flags, symbol, signature = header[1].split(), header[2], header[3]
            require("->" in signature and symbol not in declared)
            declared.add(symbol)
            _record(signatures, module, symbol, signature, flags)
            if code.endswith("{"):
                body = _Body(module, symbol, flags, signature, line)
        else:
            # The printer includes source declarations, tables and globals.
            # Nothing inside those regions can introduce a call edge.
            if not depth:
                require(not code.startswith(("%", "}", "{")) and not _BLOCK.fullmatch(code))
            depth += code.count("{") - code.count("}")
            require(0 <= depth <= 256)
    require(body is None and not depth)
    return definitions
