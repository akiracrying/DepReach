"""Model direct singleton calls among approved, already loaded Ruby constants."""
from dataclasses import dataclass
import re
import warnings

from scripts.build_calls import bound_continuations, require


_CONSTANT = re.compile(r"[A-Z][A-Za-z0-9_]{0,127}")
_METHOD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}[!?]?")
_ENCODING = re.compile(rb"coding\s*[:=]\s*([a-z0-9_-]+)", re.I)
_TRIVIA = {"comment", "empty_statement"}
_LOAD = {"require", "require_relative", "load", "autoload"}
_DYNAMIC = {"send", "public_send", "__send__", "eval", "instance_eval", "class_eval", "module_eval"}
_HOOKS = {"method_added", "singleton_method_added", "method_missing", "const_missing", "inherited"}
# Definitions on existing core objects reopen classes or modules. Other
# preloaded constants remain part of the producer's ownership assertion.
_RESERVED = frozenset("""
ARGF ARGV AbstractMethodError ArgumentError Array BasicObject Binding Bundler Class
ClosedQueueError Comparable Complex ConditionVariable Data Dir ENV EOFError Encoding
EncodingError Enumerable Enumerator Errno Exception FalseClass Fiber FiberError File
FileTest Fixnum Float FloatDomainError FrozenError GC Gem Hash IO IOError IndexError
Integer Interrupt Kernel KeyError LoadError LocalJumpError Marshal MatchData Math
Method Module Monitor Mutex NameError NilClass NoMatchingPatternError NoMatchingPatternKeyError
NoMemoryError NoMethodError NotImplementedError Numeric Object ObjectSpace Pathname Proc
Process Queue Ractor Random Range RangeError Rational Refinement Regexp RegexpError
Ruby RubyVM RuntimeError STDERR STDIN STDOUT ScriptError SecurityError Set Signal
SignalException SizedQueue StandardError StopIteration String Struct Symbol SyntaxError
SystemCallError SystemExit SystemStackError TOPLEVEL_BINDING Thread ThreadError ThreadGroup
Time TracePoint TrueClass TypeError UnboundMethod UncaughtThrowError UnicodeNormalize
Warning ZeroDivisionError Bignum
""".split())
_MAX_NODES = 500_000
_MAX_METHODS = 20_000


def _text(node):
    return node.text.decode("utf-8")


def _children(node):
    return [child for child in node.named_children if child.type not in _TRIVIA] if node else []


def _constant(path):
    return 0 < len(path) <= 512 and all(_CONSTANT.fullmatch(part) for part in path.split("::"))


def _literal(node):
    if node.type in {"nil", "true", "false", "integer", "float", "simple_symbol"}:
        return True
    return node.type == "string" and all(c.type in {"string_content", "escape_sequence"} for c in _children(node))


def _parameters(node):
    params = _children(node.child_by_field_name("parameters"))
    if not all(p.type == "identifier" for p in params):
        return None
    names = [_text(p) for p in params]
    return frozenset(names) if len(set(names)) == len(names) else None


@dataclass
class _Method:
    owner: str
    node: object
    parameters: frozenset | None


def _collect(root, approved, methods):
    """Allow pure namespace wrappers, never top-level executable statements."""
    items = _children(root)
    prefix = ""
    while True:
        require(len(items) == 1 and items[0].type in {"class", "module"})
        declaration = items[0]
        require(not declaration.child_by_field_name("superclass"))
        name = declaration.child_by_field_name("name")
        require(name and name.type in {"constant", "scope_resolution"})
        path = _text(name)
        require(not prefix or "::" not in path)
        owner = prefix + path.removeprefix("::")
        require(_constant(owner))
        items = _children(declaration.child_by_field_name("body"))
        if owner == approved:
            break
        prefix = owner + "::"
        require(declaration.type == "module" and approved.startswith(prefix))
    for node in items:
        require(node.type == "singleton_method" and node.child_by_field_name("object").type == "self")
        identifier = node.child_by_field_name("name")
        require(identifier and identifier.type in {"identifier", "constant"})
        name = _text(identifier)
        require(_METHOD.fullmatch(name) and name not in _HOOKS)
        key = owner + "." + name
        require(len(key) <= 512 and key not in methods and len(methods) < _MAX_METHODS)
        methods[key] = _Method(owner, node, _parameters(node))


class _Body:
    def __init__(self, method, methods, constants):
        self.owner = method.owner
        self.methods = methods
        self.constants = constants
        self.calls = []
        self.gaps = set()
        if method.parameters is None:
            self._gap("ruby_parameter_binding")
            return
        self.locals = set(method.parameters)
        body = method.node.child_by_field_name("body")
        if body:
            self._visit(body)

    def _gap(self, reason):
        self.gaps.add(reason)
        return False

    def _receiver(self, node):
        if node.type == "self":
            return self.owner
        if node.type not in {"constant", "scope_resolution"}:
            return None
        name = _text(node)
        absolute = name.startswith("::")
        path = name.removeprefix("::")
        if not _constant(path):
            return None
        if not absolute:
            # An inner constant can shadow the first segment of a root path.
            # Do not silently redirect a call to a same-named gem constant.
            scope = self.owner
            first = path.split("::", 1)[0]
            while scope:
                if scope + "::" + first in self.constants:
                    return None
                scope = scope.rpartition("::")[0]
        return path

    def _call(self, node):
        name = node.child_by_field_name("method")
        if not name or name.type not in {"identifier", "constant"}:
            return self._gap("ruby_dynamic_call")
        identifier = _text(name)
        if identifier in _LOAD:
            return self._gap("ruby_dynamic_load")
        if identifier in _DYNAMIC:
            return self._gap("ruby_dynamic_call")
        if node.child_by_field_name("block"):
            return self._gap("ruby_block")
        receiver = node.child_by_field_name("receiver")
        if not receiver:
            return self._gap("ruby_implicit_dispatch")
        operator = node.child_by_field_name("operator")
        if not operator or operator.type != ".":
            return self._gap("ruby_unresolved_dispatch")
        owner = self._receiver(receiver)
        if not owner or owner not in self.constants:
            return self._gap("ruby_unresolved_receiver")
        key = owner + "." + identifier
        callee = self.methods.get(key)
        if not callee:
            return self._gap("ruby_unresolved_dispatch")
        args = _children(node.child_by_field_name("arguments"))
        if callee.parameters is None or len(args) != len(callee.parameters):
            return self._gap("ruby_call_signature")
        if not all(self._visit(arg) for arg in args):
            return False
        self.calls.append((key, node.start_point.row + 1))
        return True

    def _branch(self, node):
        condition = node.child_by_field_name("condition")
        if not condition or condition.type not in {"true", "false", "nil"}:
            return self._gap("ruby_conditional")
        matches = (condition.type == "true") != node.type.startswith("unless")
        if matches:
            field = "body" if node.type.endswith("_modifier") else "consequence"
        else:
            field = "alternative"
        branch = node.child_by_field_name(field)
        return not branch or self._visit(branch)

    def _visit(self, node):
        kind = node.type
        if kind in {"body_statement", "then", "else", "parenthesized_statements"}:
            items = _children(node)
            # Ensure can run even after a return. A sequential walk would miss it.
            if any(child.type in {"rescue", "ensure"} for child in items):
                return self._gap("ruby_exception_flow")
            return all(self._visit(child) for child in items)
        if kind in {"if", "unless", "if_modifier", "unless_modifier", "elsif"}:
            return self._branch(node)
        if kind == "return":
            for child in _children(node):
                if child.type != "argument_list" or not all(self._visit(arg) for arg in _children(child)):
                    self._gap("ruby_return_expression")
                    break
            return False
        if kind == "call":
            return self._call(node)
        if kind == "assignment" and node.child_by_field_name("left").type == "identifier":
            if not self._visit(node.child_by_field_name("right")):
                return False
            self.locals.add(_text(node.child_by_field_name("left")))
            return True
        if kind == "identifier":
            return _text(node) in self.locals or self._gap("ruby_implicit_dispatch")
        if _literal(node) or kind == "self":
            return True
        return self._gap("ruby_unmodeled_expression")


def analyze(files):
    """Index the reviewed definitions, then emit only unambiguous syntactic calls."""
    from tree_sitter import Language, Parser
    import tree_sitter_ruby

    require(0 < len(files) <= 256)
    parser = Parser(Language(tree_sitter_ruby.language()))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        parser.timeout_micros = 1_000_000
    methods, constants = {}, set()
    remaining, budget = _MAX_NODES, 8 * 1024 * 1024
    for owner, row in files.items():
        first = owner.partition("::")[0]
        require(_constant(owner) and first not in _RESERVED and not first.startswith("RUBY_"))
        source = row["source"]
        require(isinstance(source, bytes) and 0 < len(source) <= min(budget, 1024 * 1024) and b"\0" not in source)
        source.decode("utf-8")
        for line in source.split(b"\n", 2)[:2]:
            if line.lstrip().startswith(b"#") and (match := _ENCODING.search(line)):
                require(match[1].lower() in (b"utf-8", b"utf8"))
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
        _collect(tree.root_node, owner, methods)
        prefix = owner
        while prefix:
            constants.add(prefix)
            prefix = prefix.rpartition("::")[0]
    result = {}
    for symbol, method in methods.items():
        body = _Body(method, methods, constants)
        result[symbol] = {"class": method.owner, "public": True, "line": method.node.start_point.row + 1,
                          "calls": body.calls, "gaps": sorted(body.gaps)}
    bound_continuations(result, "ruby_uncertain_completion")
    return result
