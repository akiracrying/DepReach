"""Model direct calls between reviewed, single-class PHP source files."""
from dataclasses import dataclass
import re
import warnings

from scripts.build_calls import bound_continuations, require


_ID = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]{0,127}")
_STRICT = re.compile(rb"declare\s*\(\s*strict_types\s*=\s*[01]\s*\)\s*;", re.I)
_LOAD = {"include_expression", "include_once_expression", "require_expression", "require_once_expression"}
_MAX_METHODS = 20_000
_MAX_NODES = 500_000


def _text(node):
    return node.text.decode("utf-8")


def _children(node):
    return [child for child in node.named_children if child.type != "comment"]


def _identifier(node):
    require(node and node.type == "name" and _ID.fullmatch(_text(node)))
    return _text(node)


def _path(name):
    return len(name) <= 512 and all(_ID.fullmatch(part) for part in name.split("\\"))


def _unit(root):
    items = _children(root)
    require(items and items[0].type == "php_tag" and items[0].text.lower() == b"<?php")
    items = items[1:]
    if items and items[0].type == "declare_statement":
        require(_STRICT.fullmatch(items[0].text))
        items = items[1:]
    namespace = ""
    if items and items[0].type == "namespace_definition":
        ns, *items = items
        require(ns.child_by_field_name("name"))
        namespace = _text(ns.child_by_field_name("name"))
        require(_path(namespace))
        if body := ns.child_by_field_name("body"):
            require(not items)
            items = _children(body)
        namespace += "\\"
    require(items and items[-1].type == "class_declaration")
    aliases = {}
    for item in items[:-1]:
        require(item.type == "namespace_use_declaration")
        for clause in _children(item):
            require(clause.type == "namespace_use_clause"
                    and not any(child.type in {"const", "function"} for child in clause.children))
            imported = _text(_children(clause)[0]).removeprefix("\\")
            require(_path(imported))
            alias = clause.child_by_field_name("alias")
            key = (_identifier(alias) if alias else imported.split("\\")[-1]).lower()
            require(key not in aliases)
            aliases[key] = imported
    cls = items[-1]
    require(all(n.type in {"final_modifier", "name", "declaration_list"} for n in _children(cls)))
    name = _identifier(cls.child_by_field_name("name"))
    require(name.lower() not in aliases)
    return namespace + name, aliases, cls.child_by_field_name("body")


def _scalar(node):
    if node.type in {"integer", "float", "null", "boolean", "string"}:
        return True
    return node.type == "encapsed_string" and all(
        child.type in {"string_content", "escape_sequence"} for child in _children(node))


def _parameters(node):
    parameters = _children(node.child_by_field_name("parameters"))
    types = []
    required = 0
    for position, parameter in enumerate(parameters):
        if parameter.type != "simple_parameter" or parameter.child_by_field_name("reference_modifier"):
            return None
        hint = parameter.child_by_field_name("type")
        types.append(_text(hint).lower() if hint else "mixed")
        if default := parameter.child_by_field_name("default_value"):
            if not _scalar(default):
                return None
        else:
            required = position + 1
    return required, types


def _accepts(hint, argument):
    """Do not assume weak conversions, dynamic argument types or platform integer widths."""
    if hint == "mixed":
        return True
    if argument.type == "null":
        return hint.startswith("?") or hint == "null"
    hint = hint.removeprefix("?")
    if argument.type == "integer":
        return hint in ("int", "float") and bool(re.fullmatch(rb"[0-9]{1,9}", argument.text))
    if argument.type == "boolean":
        return hint in ("bool", _text(argument).lower())
    return (argument.type == "float" and hint == "float"
            or argument.type in {"string", "encapsed_string"} and hint == "string" and _scalar(argument))


@dataclass
class _Method:
    owner: str
    symbol: str
    node: object
    aliases: dict
    public: bool
    parameters: tuple | None
    generator: bool


def _generator(body):
    pending = [body]
    while pending:
        item = pending.pop()
        if item.type == "yield_expression":
            return True
        pending.extend(item.named_children)
    return False


def _collect(root, approved, methods):
    owner, aliases, body = _unit(root)
    require(approved == owner)
    names = set()
    for member in _children(body):
        require(member.type == "method_declaration" and member.child_by_field_name("body"))
        name = _identifier(member.child_by_field_name("name"))
        require(name.lower() not in names)
        names.add(name.lower())
        parts = _children(member)
        if not any(n.type == "static_modifier" for n in parts):
            continue
        require(not any(n.type in {"abstract_modifier", "attribute_list"} for n in parts))
        public = all(n.text.lower() == b"public" for n in parts if n.type == "visibility_modifier")
        symbol = f"{owner}::{name}"
        require(len(symbol) <= 512 and len(methods) < _MAX_METHODS)
        methods[owner, name.lower()] = _Method(
            owner, symbol, member, aliases, public, _parameters(member), _generator(member.child_by_field_name("body")))


def _resolve(scope, method):
    if scope.type == "relative_scope":
        return method.owner if scope.text.lower() == b"self" else None
    if scope.type not in {"name", "qualified_name", "relative_name"}:
        return None
    name = _text(scope)
    if not _path(name.removeprefix("\\")):
        return None
    if name.startswith("\\"):
        return name[1:]
    namespace, _, _ = method.owner.rpartition("\\")
    first, separator, tail = name.partition("\\")
    if scope.type == "relative_name":
        name = tail
    elif first.lower() in method.aliases:
        return method.aliases[first.lower()] + separator + tail
    return (namespace + "\\" if namespace else "") + name


class _Body:
    def __init__(self, method, methods, classes):
        self.method = method
        self.methods = methods
        self.classes = classes
        self.calls = []
        self.gaps = set()
        result = method.node.child_by_field_name("return_type")
        self.return_type = _text(result).lower() if result else None
        if method.generator:
            self.gaps.add("php_generator")
        elif method.parameters is None:
            self.gaps.add("php_parameter_binding")
        else:
            complete = self._visit(method.node.child_by_field_name("body"))
            if complete and self.return_type not in (None, "void"):
                self.gaps.add("php_missing_return")

    def _gap(self, reason):
        self.gaps.add(reason)
        return False

    def _call(self, node):
        owner = _resolve(node.child_by_field_name("scope"), self.method)
        name = node.child_by_field_name("name")
        if not owner or name.type != "name" or any(c.type == "{" for c in node.children):
            return self._gap("php_dynamic_call")
        if owner not in self.classes:
            return self._gap("php_unresolved_autoload")
        target = self.methods.get((owner, _identifier(name).lower()))
        if not target or not target.public and self.method.owner != owner:
            return self._gap("php_unresolved_dispatch")
        if target.generator:
            return self._gap("php_generator")
        arguments = _children(node.child_by_field_name("arguments"))
        if target.parameters is None or not target.parameters[0] <= len(arguments) <= len(target.parameters[1]):
            return self._gap("php_call_signature")
        for argument, hint in zip(arguments, target.parameters[1]):
            if argument.type != "argument" or len(_children(argument)) != 1:
                return self._gap("php_argument_binding")
            value = _children(argument)[0]
            if not _accepts(hint, value):
                return self._gap("php_argument_type")
            if not self._visit(value):
                return False
        self.calls.append((target.symbol, node.start_point.row + 1))
        result = target.node.child_by_field_name("return_type")
        return not result or result.text.lower() != b"never"

    def _branch(self, node):
        condition = _children(node.child_by_field_name("condition"))
        if len(condition) != 1 or condition[0].type != "boolean":
            return self._gap("php_conditional")
        if condition[0].text.lower() == b"true":
            return self._visit(node.child_by_field_name("body"))
        alternative = node.child_by_field_name("alternative")
        if not alternative:
            return True
        if alternative.type != "else_clause":
            return self._gap("php_conditional")
        return self._visit(alternative.child_by_field_name("body"))

    def _visit(self, node):
        """Continue to the next statement only after a supported expression."""
        kind = node.type
        if kind in {"compound_statement", "expression_statement", "parenthesized_expression"}:
            return all(self._visit(child) for child in _children(node))
        if kind == "return_statement":
            values = _children(node)
            if not all(self._visit(child) for child in values):
                return False
            if self.return_type and (not values and self.return_type != "void"
                                     or values and not _accepts(self.return_type, values[0])):
                self.gaps.add("php_return_type")
            return False
        if kind == "if_statement":
            return self._branch(node)
        if kind == "scoped_call_expression":
            return self._call(node)
        if kind == "assignment_expression" and node.child_by_field_name("left").type == "variable_name":
            return self._visit(node.child_by_field_name("right"))
        if _scalar(node) or kind == "empty_statement":
            return True
        if kind == "variable_name" and len(_children(node)) == 1 and _children(node)[0].type == "name":
            return True
        if kind in _LOAD:
            return self._gap("php_dynamic_include")
        if kind in {"member_call_expression", "nullsafe_member_call_expression", "function_call_expression"}:
            return self._gap("php_dynamic_call")
        return self._gap("php_unmodeled_expression")


def analyze(files):
    """Class names retain PSR-4 casing. Method lookup folds ASCII case only."""
    from tree_sitter import Language, Parser
    import tree_sitter_php

    require(0 < len(files) <= 256)
    parser = Parser(Language(tree_sitter_php.language_php()))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        parser.timeout_micros = 1_000_000
    methods, classes = {}, set()
    remaining, budget = _MAX_NODES, 8 * 1024 * 1024
    for approved, row in files.items():
        source = row["source"]
        require(_path(approved) and approved.lower() not in classes)
        classes.add(approved.lower())
        require(isinstance(source, bytes) and 0 < len(source) <= min(budget, 1024 * 1024) and b"\0" not in source)
        source.decode("utf-8")
        budget -= len(source)
        tree = parser.parse(source)
        require(tree and not tree.root_node.has_error)
        remaining -= tree.root_node.descendant_count
        require(remaining >= 0)
        pending = [(tree.root_node, 0)]
        while pending:
            node, depth = pending.pop()
            require(depth <= 192)
            pending.extend((child, depth + 1) for child in node.named_children)
        _collect(tree.root_node, approved, methods)
    result = {}
    for method in methods.values():
        body = _Body(method, methods, files)
        result[method.symbol] = {"class": method.owner, "public": method.public,
                                 "line": method.node.start_point.row + 1, "calls": body.calls,
                                 "gaps": sorted(body.gaps)}
    bound_continuations(result, "php_uncertain_completion")
    return result
