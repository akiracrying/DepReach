"""Read direct ESM call candidates from a reviewed Deno source without evaluating it."""
import re
import warnings

from scripts.javascript_syntax import _parser


GAPS = frozenset({"dynamic_import", "dynamic_dispatch", "control_flow", "unsupported_expression",
                  "unsupported_module", "shadowed_binding"})
_RESERVED = frozenset("""
    arguments await break case catch class const continue debugger default delete do else enum eval
    export extends false finally for function if implements import in instanceof interface let new
    null package private protected public return static super switch this throw true try typeof var
    void while with yield
""".split())
_CONTROL = {"if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement",
            "try_statement", "throw_statement", "switch_statement", "ternary_expression", "binary_expression"}
_BINDINGS = {"variable_declaration", "lexical_declaration", "function_declaration",
             "generator_function_declaration", "class_declaration", "ambient_declaration",
             "abstract_class_declaration", "enum_declaration", "internal_module", "module", "function_signature",
             "using_declaration", "using", "var"}


def valid_name(value):
    return (type(value) is str and value not in _RESERVED
            and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]{0,127}", value) is not None)


def _require(ok):
    if not ok:
        raise ValueError("Invalid or unsupported Deno source")


def _children(node):
    return [child for child in node.named_children if child.type != "comment"]


def _tokens(node):
    # Anonymous tokens distinguish optional calls, async functions and type-only imports.
    return [child.type for child in node.children if child.type not in ("comment", ";")]


def _walk(nodes):
    stack = list(nodes)
    while stack:
        node = stack.pop()
        yield node
        # TypeScript can represent a using declaration as an assignment with
        # an anonymous using token. A for-in initializer can likewise hide var.
        stack.extend(node.children)


def _validate_structure(root):
    # The grammars also admit statements outside their legal module or
    # control context, including statements after an unconditional return.
    pending = [(root, False, False, True, False)]
    while pending:
        node, loop, can_break, can_await, can_yield = pending.pop()
        if node.type in ("import_statement", "export_statement"):
            _require(node.parent.type == "program")
        elif node.type in ("function_declaration", "function_expression", "arrow_function",
                           "generator_function", "generator_function_declaration", "method_definition"):
            loop = can_break = False
            tokens = _tokens(node)
            can_await = "async" in tokens
            can_yield = "*" in tokens
        elif node.type in ("for_in_statement", "for_statement", "while_statement", "do_statement"):
            loop = can_break = True
        elif node.type in ("switch_statement", "labeled_statement"):
            can_break = True
        elif node.type == "break_statement":
            _require(can_break)
        elif node.type == "continue_statement":
            _require(loop)
        if node.type == "await_expression" or (
                node.type in ("using_declaration", "for_in_statement") and "await" in _tokens(node)):
            _require(can_await)
        if node.type == "yield_expression":
            _require(can_yield)
        _require(node.type not in ("import_alias", "with_statement", "super"))
        pending.extend((child, loop, can_break, can_await, can_yield) for child in node.named_children)


def _items(node):
    # The JS grammar admits holes in argument lists, e.g. call(,1).
    items = []
    for index, child in enumerate(c for c in node.children[1:-1] if c.type != "comment"):
        if index % 2:
            _require(child.type == ",")
        else:
            _require(child.is_named)
            items.append(child)
    return items


def _identifier(node):
    _require(node.type == "identifier")
    value = node.text.decode()
    _require(valid_name(value))
    return value


def _imports(node, bindings, imports):
    tokens = _tokens(node)
    typed = tokens[:2] == ["import", "type"]
    if tokens[(2 if typed else 1):] != ["import_clause", "from", "string"]:
        return False
    clause, source = _children(node)
    if _tokens(clause) != ["named_imports"]:
        return False
    specifier = source.text[1:-1].decode()
    _require(0 < len(specifier) <= 2048 and specifier.isprintable() and "\\" not in specifier)
    items = _items(_children(clause)[0])
    if not items:
        return False
    for item in items:
        fields = _tokens(item)
        type_only = fields[0] == "type"
        _require(item.type == "import_specifier" and fields[int(type_only):] in (
            ["identifier"], ["identifier", "as", "identifier"]))
        names = _children(item)
        exported, local = _identifier(names[0]), _identifier(names[-1])
        _require(local not in bindings)
        bindings.add(local)
        if not (typed or type_only):
            imports[local] = (specifier, exported)
    return True


def _primitive(annotation):
    return _tokens(annotation) == [":", "predefined_type"]


def _parameters(node):
    params = set()
    for arg in _items(node):
        if arg.type == "required_parameter":
            fields = _children(arg)
            if _tokens(arg) == ["identifier"] or (
                    _tokens(arg) == ["identifier", "type_annotation"] and _primitive(fields[1])):
                arg = fields[0]
        if arg.type != "identifier":
            return None
        name = _identifier(arg)
        _require(name not in params)
        params.add(name)
    return params


def _simple(value, params):
    if value.type == "identifier":
        return value.text.decode() in params
    if value.type == "string":
        return b"\\" not in value.text
    if value.type == "number":
        return bool(re.fullmatch(rb"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?", value.text))
    return value.type in ("true", "false", "null")


def _reason(node):
    if any(item.type == "import" for item in _walk([node])):
        return "dynamic_import"
    if node.type in _CONTROL:
        return "control_flow"
    if node.type in ("call_expression", "new_expression"):
        return "dynamic_dispatch"
    return "unsupported_expression"


def _body(statements, params, names, calls):
    # Even a declaration *after* a call can hide its binding throughout the scope.
    if params is None:
        return ["unsupported_expression"]
    if any(node.type in _BINDINGS for node in _walk(statements)):
        if any(node.type == "import" for node in _walk(statements)):
            return ["dynamic_import"]
        return ["shadowed_binding"]
    for statement in statements:
        if statement.type == "empty_statement":
            continue
        terminal = statement.type == "return_statement"
        if not terminal and statement.type != "expression_statement":
            return [_reason(statement)]
        children = _children(statement)
        if terminal and not children:
            break
        _require(len(children) == 1)
        expr = children[0]
        # A multiline comment after return triggers automatic semicolon
        # insertion even when the TypeScript grammar attaches the expression.
        if terminal and expr.start_point.row != statement.start_point.row:
            break
        if expr.type == "call_expression" and _tokens(expr) == ["identifier", "arguments"]:
            callee, args = _children(expr)
            name = callee.text.decode()
            if name in params:
                return ["shadowed_binding"]
            if name not in names:
                return ["dynamic_dispatch"]
            if not all(_simple(arg, params) for arg in _items(args)):
                return [_reason(args)]
            calls.append((name, callee.start_point.row + 1))
        elif not _simple(expr, params):
            return [_reason(expr)]
        if terminal:
            break
    return []


def _function(node, exported, names):
    fields = _children(node)
    shape = _tokens(node)
    params = None
    if shape == ["function", "identifier", "formal_parameters", "statement_block"] or (
            shape == ["function", "identifier", "formal_parameters", "type_annotation", "statement_block"]
            and _primitive(fields[2])):
        params = _parameters(fields[1])
    calls = []
    gaps = _body(_children(fields[-1]), params, names, calls)
    return {"line": node.start_point.row + 1, "exported": exported, "calls": calls, "gaps": gaps}


def _module(root, entry):
    bindings, imports, declarations, statements = set(), {}, {}, []
    supported = True
    for node in _children(root):
        if node.type == "import_statement":
            supported &= _imports(node, bindings, imports)
            continue
        exported = node.type == "export_statement"
        if exported:
            if _tokens(node) not in (["export", "function_declaration"],
                                     ["export", "generator_function_declaration"]):
                supported = False
                continue
            node, = _children(node)
        if node.type in ("function_declaration", "generator_function_declaration"):
            name = _identifier(node.child_by_field_name("name"))
            _require(name not in bindings)
            bindings.add(name)
            # Keep their bindings reserved, but only synchronous declarations
            # are valid callees. A generator call need not run its body at all.
            if node.type == "function_declaration" and "async" not in _tokens(node):
                declarations[name] = (node, exported)
        elif node.type != "empty_statement":
            if entry:
                _require(node.type != "return_statement")
                statements.append(node)
            else:
                # A package initializer can run before any call in the entry module.
                _require(node.type == "expression_statement" and _tokens(node) == ["string"]
                         and _simple(_children(node)[0], ()))
    _require(supported or entry)
    names = imports.keys() | declarations.keys()
    functions = {name: _function(node, exported, names) for name, (node, exported) in declarations.items()}
    if entry:
        calls = []
        gaps = _body(statements, set(), names, calls) if supported else ["unsupported_module"]
        functions["@init"] = {"line": 1, "exported": False, "calls": calls, "gaps": gaps}
    return {"imports": imports, "functions": functions}


def read(raw: bytes, file: str, *, entry: bool) -> dict:
    """Collect named imports and synchronous call prefixes before the first uncertain expression."""
    _require(type(raw) is bytes and len(raw) <= 256 << 10 and type(entry) is bool and type(file) is str
             and file.endswith((".js", ".mjs", ".ts", ".mts") if entry else (".js", ".mjs")))
    try:
        # Keep line numbers aligned with Deno and reject alternate JS line terminators.
        text = raw.decode("utf-8")
        _require(not re.search(r"\r(?!\n)|[\u2028\u2029\ufeff\0]", text))
        parser, _ = _parser("." + file.rsplit(".", 1)[1])
        # The pinned 0.25 parser supports a time budget for byte input.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            parser.timeout_micros = 1_000_000
        tree = parser.parse(raw)
        _require(tree is not None and not tree.root_node.has_error and tree.root_node.descendant_count <= 100_000)
        _validate_structure(tree.root_node)
        return _module(tree.root_node, entry)
    except (ValueError, RuntimeError, ImportError, OverflowError, RecursionError):
        raise ValueError("Invalid or unsupported Deno source") from None
