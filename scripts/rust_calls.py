"""Trace selected free functions in approved single-file Rust crates.

Use the supplied crate aliases and compiler features, never the Cargo feature
union. The parser sees bytes only. No expansion, compilation or file lookup.
"""
from collections import ChainMap
from dataclasses import dataclass, field
import re
import unicodedata
import warnings

from scripts.build_calls import bound_continuations, require


_INERT = {"allow", "deny", "warn", "forbid", "inline", "cold", "must_use", "doc", "deprecated"}
_TRIVIA = {"line_comment", "block_comment", "empty_statement"}
_FEATURE = re.compile(r'feature\s*=\s*"([^"\\]+)"')
_MAX_FUNCTIONS = 20_000
_MAX_NODES = 500_000


def _text(node):
    return node.text.decode("utf-8")


def _name(node):
    value = _text(node)
    require(len(value) <= 128 and value.isidentifier() and unicodedata.is_normalized("NFC", value))
    return value


def _children(node):
    return [child for child in node.named_children if child.type not in _TRIVIA]


def _active(attribute, features):
    attr = attribute.named_children[0]
    name = _text(attr.named_children[0])
    if name in _INERT:
        return True
    if name == "test":
        return False
    if name != "cfg" or not (args := attr.child_by_field_name("arguments")):
        return None
    condition = _text(args)[1:-1].strip()
    negated = re.fullmatch(r"not\s*\((.*)\)", condition, flags=re.DOTALL)
    if negated:
        condition = negated[1].strip()
    if condition == "test":
        return bool(negated)
    if match := _FEATURE.fullmatch(condition):
        return (match[1] in features) != bool(negated)
    return None


def _items(node, features):
    """Outer attributes apply to the following item, including a statement."""
    active = True
    for item in _children(node):
        if item.type == "attribute_item":
            status = _active(item, features)
            if active is not False and status is not True:
                active = status
        elif item.type == "inner_attribute_item":
            require(_active(item, features) is True)
        else:
            if active is not False:
                yield item, active
            active = True


def _path(node):
    if node.type not in {"identifier", "scoped_identifier", "crate", "self", "super"}:
        return None
    path = tuple(part.strip() for part in _text(node).split("::"))
    if 1 <= len(path) <= 32 and all(len(p) <= 128 and p.isidentifier() for p in path):
        require(all(unicodedata.is_normalized("NFC", part) for part in path))
        return path
    return None


def _import(item, bindings):
    arg = item.child_by_field_name("argument")
    if arg.type == "use_as_clause":
        alias = _name(arg.child_by_field_name("alias"))
        path = _path(arg.child_by_field_name("path"))
    else:
        path = _path(arg)
        alias = path[-1] if path else None
    if not path or alias in bindings:
        return False
    if alias != "_":
        bindings[alias] = path
    return True


@dataclass
class _Scope:
    purl: str
    crate: dict
    prefix: tuple = ()
    public: bool = True
    imports: dict = field(default_factory=dict)
    local_types: set = field(default_factory=set)
    gaps: set = field(default_factory=set)


@dataclass
class _Function:
    scope: _Scope
    node: object
    public: bool
    parameters: list
    asynchronous: bool


def _collect(scope, body, functions):
    for item, active in _items(body, scope.crate["features"]):
        require(active is True)
        if item.type == "use_declaration":
            if not _import(item, scope.imports):
                scope.gaps.add("rust_unresolved_import")
        elif item.type in {"function_item", "mod_item"}:
            name = _name(item.child_by_field_name("name"))
            path = scope.prefix + (name,)
            require(len(path) <= 32 and len("::".join(path)) <= 512)
            public = scope.public and any(c.type == "visibility_modifier" and c.text == b"pub"
                                          for c in item.named_children)
            if item.type == "mod_item":
                require(name not in scope.local_types)
                scope.local_types.add(name)
                nested = item.child_by_field_name("body")
                if nested is not None:
                    _collect(_Scope(scope.purl, scope.crate, path, public), nested, functions)
            else:
                key = scope.purl, "::".join(path)
                require(key not in functions and len(functions) < _MAX_FUNCTIONS)
                params = _children(item.child_by_field_name("parameters"))
                asynchronous = any(c.type == "function_modifiers" and b"async" in c.text
                                   for c in item.named_children)
                functions[key] = _Function(scope, item, public, params, asynchronous)
        elif item.type in {"type_item", "struct_item", "enum_item", "trait_item", "union_item"}:
            scope.local_types.add(_name(item.child_by_field_name("name")))
        elif item.type in {"const_item", "static_item"}:
            scope.imports[_name(item.child_by_field_name("name"))] = None
        elif item.type == "macro_definition":
            continue
        else:
            scope.gaps.add("rust_unmodeled_item")


def _resolve(scope, path, bindings):
    """Return one exact key. Do not search other versions or guess a missing import."""
    first, *rest = path
    if first in bindings:
        imported = bindings[first]
        if not imported:
            return None
        first, *rest = (*imported, *rest)
        # A chained import may resolve in another lexical scope. Never
        # fall back to a dependency with the same spelling.
        if first in bindings:
            return None
    prefix = scope.prefix
    if first == "crate":
        prefix = ()
    elif first == "super":
        if not prefix:
            return None
        prefix = prefix[:-1]
    elif first != "self":
        if rest and first not in scope.local_types and first in scope.crate["aliases"]:
            return scope.crate["aliases"][first], "::".join(rest)
        prefix += (first,)
    return scope.purl, "::".join((*prefix, *rest))


class _Body:
    def __init__(self, func, functions):
        self.scope = func.scope
        self.functions = functions
        self.calls = []
        self.gaps = set(func.scope.gaps)
        if self.gaps:
            return
        bindings = ChainMap({}, self.scope.imports)
        if generics := func.node.child_by_field_name("type_parameters"):
            for parameter in _children(generics):
                if parameter.type in {"type_parameter", "const_parameter"}:
                    bindings[_name(parameter.child_by_field_name("name"))] = None
                elif parameter.type != "lifetime_parameter":
                    self.gaps.add("rust_generic_parameter")
                    return
        for parameter in func.parameters:
            if parameter.type != "parameter" or not self._bind(parameter, bindings):
                self.gaps.add("rust_parameter_pattern")
                return
        self._block(func.node.child_by_field_name("body"), bindings)

    def _bind(self, node, bindings):
        pattern = node.child_by_field_name("pattern")
        if pattern and pattern.type == "identifier":
            # An empty path marks a local scalar. It still shadows imports.
            value = node.child_by_field_name("value")
            scalar = value and (value.type.endswith("_literal") or value.type == "unit_expression")
            bindings[_name(pattern)] = () if scalar else None
            return True
        return pattern is not None and pattern.type == "_"

    def _block(self, node, bindings):
        # Block imports and local items shadow names even before their declaration.
        imports, statements = {}, []
        for item, active in _items(node, self.scope.crate["features"]):
            if active is None:
                self.gaps.add("rust_unknown_configuration")
                return False
            # A statement macro can supply a block-local function which
            # shadows an import even at call sites before the invocation.
            if item.type == "macro_invocation" or (item.type == "expression_statement" and any(
                    child.type == "macro_invocation" for child in _children(item))):
                self.gaps.add("rust_macro_expansion")
                return False
            if item.type == "use_declaration":
                if not _import(item, imports):
                    self.gaps.add("rust_unresolved_import")
                    return False
            elif item.type.endswith("_item") or item.type == "macro_definition":
                self.gaps.add("rust_local_item")
                return False
            else:
                statements.append(item)
        inner = bindings.new_child(imports)
        return all(self._visit(stmt, inner) for stmt in statements)

    def _call(self, node, bindings):
        func = node.child_by_field_name("function")
        if func.type == "generic_function":
            func = func.child_by_field_name("function")
        path = _path(func)
        if not path:
            self.gaps.add("rust_unresolved_dispatch" if func.type == "field_expression" else "rust_indirect_call")
            return False
        key = _resolve(self.scope, path, bindings)
        callee = self.functions.get(key)
        if key is None:
            self.gaps.add("rust_indirect_call")
            return False
        if not callee or key[0] != self.scope.purl and not callee.public:
            self.gaps.add("rust_unresolved_call")
            return False
        if callee.asynchronous:
            self.gaps.add("rust_async_dispatch")
            return False
        arguments = _children(node.child_by_field_name("arguments"))
        if len(arguments) != len(callee.parameters):
            self.gaps.add("rust_call_signature")
            return False
        if not all(self._visit(arg, bindings) for arg in arguments):
            return False
        self.calls.append((key, node.start_point.row + 1))
        result = callee.node.child_by_field_name("return_type")
        return not result or result.type != "never_type"

    def _visit(self, node, bindings):
        """True means the following statement can be considered."""
        kind = node.type
        if kind == "block":
            return self._block(node, bindings)
        if kind in {"expression_statement", "parenthesized_expression", "return_expression"}:
            return all(self._visit(child, bindings) for child in _children(node)) and kind != "return_expression"
        if kind == "call_expression":
            return self._call(node, bindings)
        if kind == "let_declaration":
            value = node.child_by_field_name("value")
            if value and not self._visit(value, bindings):
                return False
            if not node.child_by_field_name("alternative") and self._bind(node, bindings):
                return True
            self.gaps.add("rust_binding_pattern")
            return False
        if kind == "if_expression":
            condition = node.child_by_field_name("condition")
            if condition.type == "boolean_literal":
                if condition.text == b"true":
                    return self._visit(node.child_by_field_name("consequence"), bindings)
                branch = node.child_by_field_name("alternative")
                return not branch or self._visit(_children(branch)[0], bindings)
            self.gaps.add("rust_conditional")
            return False
        if kind in {"identifier", "scoped_identifier"}:
            # A bare path can construct a unit struct, whose Drop impl may
            # call a target without an explicit call expression here.
            path = _path(node)
            if path and len(path) == 1 and bindings.get(path[0]) == ():
                return True
            if not path or _resolve(self.scope, path, bindings) not in self.functions:
                self.gaps.add("rust_implicit_value")
                # Its destructor can also prevent the next call from running.
                return False
            return True
        if kind == "unit_expression" or kind.endswith("_literal"):
            return True
        if kind == "closure_expression":
            self.gaps.add("rust_closure")
            return True
        self.gaps.add("rust_macro_expansion" if kind == "macro_invocation" else "rust_unmodeled_expression")
        return False


def _parse(parser, source, remaining):
    require(isinstance(source, bytes) and 0 < len(source) <= 1024 * 1024 and b"\0" not in source)
    source.decode("utf-8")
    tree = parser.parse(source)
    require(tree and not tree.root_node.has_error and tree.root_node.descendant_count <= remaining)
    stack = [(tree.root_node, 0)]
    while stack:
        node, depth = stack.pop()
        require(depth <= 256)
        stack.extend((child, depth + 1) for child in node.named_children)
    return tree.root_node


def analyze(crates):
    """Index active functions and model only supported direct call expressions."""
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_rust
    except ImportError as exc:
        raise ValueError("Rust review requires the Rust grammar") from exc
    require("root" in crates and len(crates) <= 256)
    require(sum(len(crate["source"]) for crate in crates.values()) <= 8 * 1024 * 1024)
    parser = Parser(Language(tree_sitter_rust.language()))
    # tree-sitter 0.25 only applies progress callbacks to streaming inputs.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        parser.timeout_micros = 1_000_000
    functions = {}
    remaining = _MAX_NODES
    for purl, crate in crates.items():
        root = _parse(parser, crate["source"], remaining)
        remaining -= root.descendant_count
        _collect(_Scope(purl, crate), root, functions)
    main = functions.get(("root", "main"))
    require(main and not main.parameters and not main.asynchronous)
    result = {}
    for key, func in functions.items():
        body = _Body(func, functions)
        result[key] = {"line": func.node.start_point.row + 1, "calls": body.calls, "gaps": sorted(body.gaps)}
    bound_continuations(result, "rust_uncertain_completion")
    return result
