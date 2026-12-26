"""Project a small, erasable subset of first-party Node 24 TypeScript into JS syntax."""
from pathlib import Path
import re

from scripts.javascript_syntax import FUNCTIONS, JavaScriptSyntax, parse_javascript


_MAX_BYTES = 1024 * 1024
_MAX_NODES = 100_000
_MAX_DEPTH = 128
_ERROR = "Unsupported TypeScript projection"
_DECLARATIONS = {"type_alias_declaration", "interface_declaration"}
_TYPES = _DECLARATIONS | {
    "type_annotation", "type_identifier", "predefined_type", "array_type", "parenthesized_type",
    "generic_type", "type_arguments", "object_type", "property_signature", "interface_body",
    "union_type", "intersection_type", "tuple_type", "literal_type", "number", "string", "string_fragment",
    "property_identifier", "true", "false", "null", "undefined", "comment",
}
_TYPE_IMPORT = {
    "import_statement", "import_clause", "namespace_import", "named_imports", "import_specifier",
    "identifier", "string", "string_fragment", "comment",
}
_ANNOTATED = {"required_parameter", "variable_declarator", "function_declaration",
              "function_expression", "arrow_function"}
# Both grammars accept fragments with invalid runtime semantics. Keep the
# projection limited to direct calls, simple bindings and function bodies.
_RUNTIME = _TYPE_IMPORT | {
    "program", "empty_statement", "expression_statement", "lexical_declaration", "variable_declarator",
    "export_statement", "function_declaration", "function_expression", "arrow_function", "formal_parameters",
    "statement_block", "return_statement", "throw_statement", "await_expression", "parenthesized_expression",
    "call_expression", "member_expression", "arguments", "assignment_expression", "property_identifier",
    "object_pattern", "pair_pattern", "shorthand_property_identifier_pattern", "object", "pair",
    "shorthand_property_identifier", "array", "number", "escape_sequence", "null", "true", "false", "undefined",
}
_RESERVED = frozenset("""
    arguments await break case catch class const continue debugger default delete do else enum eval export extends false finally
    for function if implements import in instanceof interface let new null package private protected public return
    static super switch this throw true try typeof var void while with yield
""".split())
_PRIMITIVES = frozenset("any bigint boolean intrinsic never number object string symbol undefined unknown".split())
_DECIMAL = re.compile(rb"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?")


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


def _literal_syntax(node):
    if node.type == "number":
        _require(_DECIMAL.fullmatch(node.text))
    elif node.type == "escape_sequence":
        _require(len(node.text) == 2 and node.text[1:] in b"\\'\"bfnrtv")
    elif node.type in {"identifier", "type_identifier", "shorthand_property_identifier",
                       "shorthand_property_identifier_pattern", "property_identifier"}:
        name = node.text.decode("utf-8")
        _require(name.replace("$", "_").isidentifier())
        if node.type != "property_identifier":
            _require(name not in _RESERVED)


def _check_erasure(node, allowed):
    stack = [(node, 0)]
    while stack:
        item, depth = stack.pop()
        _require(depth <= _MAX_DEPTH and item.type in allowed)
        _literal_syntax(item)
        if item.type == "import_specifier":
            _require(not any(c.type == "type" for c in item.children))
        stack.extend((child, depth + 1) for child in item.named_children)


def _erasable(node):
    parent = node.parent
    if node.type == "type_annotation":
        _require(parent.type in _ANNOTATED)
        _check_erasure(node, _TYPES)
        return True
    if node.type in _DECLARATIONS:
        name = node.child_by_field_name("name")
        _require(parent.type == "program" and name is not None and name.start_point.row == node.start_point.row)
        _require(name.text.decode("utf-8") not in _PRIMITIVES)
        _check_erasure(node, _TYPES)
        return True
    if node.type == "import_statement" and any(c.type == "type" for c in node.children):
        _require(parent.type == "program" and node.child_by_field_name("source") is not None)
        clauses = [c for c in node.children if c.type == "import_clause"]
        _require(len(clauses) == 1 and len(clauses[0].named_children) == 1)
        _check_erasure(node, _TYPE_IMPORT)
        return True
    return False


def _parameters(node, raw):
    names = set()
    for param in node.named_children:
        if param.type == "comment":
            continue
        name = param.child_by_field_name("pattern")
        _require(param.type == "required_parameter" and name is not None and name.type == "identifier"
                 and all(c.type in {"identifier", "type_annotation", "comment"} for c in param.children))
        token = raw[name.start_byte:name.end_byte]
        _require(b"\\" not in token and token not in names)
        names.add(token)


def _context(node):
    if not node.is_named:
        return
    kind = node.type
    _require(kind in _RUNTIME)
    if kind in {"import_statement", "export_statement"}:
        _require(node.parent.type == "program")
        if kind == "export_statement":
            declaration = node.child_by_field_name("declaration")
            _require(declaration is not None and declaration.type in {"function_declaration", "lexical_declaration"})
            if any(child.type == "default" for child in node.children):
                _require(declaration.type == "function_declaration")
    elif kind in {"return_statement", "await_expression"}:
        scope = node.parent
        while scope is not None and scope.type not in FUNCTIONS:
            scope = scope.parent
        _require(scope is not None)
        if kind == "await_expression":
            _require(scope.child(0).type == "async")
    elif kind == "throw_statement":
        values = [child for child in node.named_children if child.type != "comment"]
        _require(len(values) == 1 and values[0].start_point.row == node.start_point.row)
    elif kind == "arrow_function":
        params = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
        _require(params is not None and any(child.type == "=>" and child.start_point.row == params.end_point.row
                                            for child in node.children))
        _require(node.start_point.row == params.start_point.row)
    elif kind == "lexical_declaration":
        keyword = node.child_by_field_name("kind")
        _require(keyword is not None and keyword.type in {"let", "const"})
        if keyword.type == "const":
            _require(all(c.child_by_field_name("value") is not None for c in node.named_children
                         if c.type == "variable_declarator"))
    elif kind == "statement_block":
        _require(node.parent.type in FUNCTIONS)
    elif kind == "assignment_expression":
        left = node.child_by_field_name("left")
        _require(left is not None and left.type in {"member_expression", "identifier"})
    elif kind == "object_pattern":
        _require(node.parent.type == "variable_declarator" and node.parent.child_by_field_name("value") is not None)
    elif kind in {"pair", "pair_pattern"}:
        key = node.child_by_field_name("key")
        _require(key is not None and key.type == "property_identifier" and key.text != b"__proto__")


def _shape(syntax, mask=None):
    """Compare every retained token and its ancestry after parsing both grammars."""
    _require(syntax.tree is not None and not syntax.issues)
    root = syntax.tree.root_node
    _require(not root.has_error and root.descendant_count <= _MAX_NODES)
    _require(sum(any(c.type == "default" for c in item.children)
                 for item in root.children if item.type == "export_statement") <= 1)
    stack = [(root, 0)]
    shape = []
    while stack:
        node, depth = stack.pop()
        _require(depth <= _MAX_DEPTH and not node.is_missing)
        if mask is not None:
            if _erasable(node):
                # Blanking every byte retains offsets even for non-ASCII names.
                for i in range(node.start_byte, node.end_byte):
                    if mask[i] not in (10, 13):
                        mask[i] = 32
                continue
            if node.type == "formal_parameters":
                _parameters(node, syntax.raw)
            if node.type == "required_parameter":
                # Only the TS grammar wraps a plain JS parameter.
                stack.extend((child, depth) for child in reversed(node.children))
                continue
            _context(node)
            _literal_syntax(node)
        if node.child_count or node.type == "program":
            shape.append((depth, node.type))
            stack.extend((child, depth + 1) for child in reversed(node.children))
        else:
            shape.append((depth, node.type, node.start_byte, node.end_byte))
    return shape


def project(path: Path, raw: bytes) -> JavaScriptSyntax:
    """Return a JS tree with spans and hashes tied to the original TypeScript bytes."""
    _require(path.suffix in {".ts", ".cts", ".mts"} and not path.stem.lower().endswith(".d")
             and not any(part.lower() == "node_modules" for part in path.parts)
             and isinstance(raw, bytes) and len(raw) <= _MAX_BYTES
             and b"\r" not in raw.replace(b"\r\n", b"")
             and b"\xe2\x80\xa8" not in raw and b"\xe2\x80\xa9" not in raw)
    mask = bytearray(raw)
    expected = _shape(parse_javascript(path, raw), mask)
    javascript = parse_javascript(path.with_suffix(".js"), bytes(mask))
    # In particular, removing a type-only statement must not join an earlier
    # expression to a following argument list through automatic semicolon insertion.
    _require(_shape(javascript) == expected)
    javascript.raw = raw
    javascript.file = str(path)
    return javascript
