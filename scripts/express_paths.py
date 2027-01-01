"""Review direct same-file calls in one already captured JavaScriptBindings object."""
from collections import deque
from hashlib import sha256

from scripts.javascript_bindings import JavaScriptBindings
from scripts.javascript_syntax import FUNCTIONS, _identifier_text


MAX_DEPTH = 24
MAX_CALLS = 4096
MAX_NODES = 20_000
MAX_BYTES = 256 * 1024
_UNSUPPORTED = {"internal_module", "enum_declaration", "import_require_clause", "import_alias",
                "ambient_declaration", "with_statement", "function_signature"}


def _position(node):
    return dict(start_byte=node.start_byte, line=node.start_point.row + 1, column=node.start_point.column)


def _valid_name(name):
    return isinstance(name, str) and 0 < len(name) <= 128 and name.replace("$", "_").isidentifier()


def _stable(bindings, name, identifier):
    declarations = bindings.root.bindings.get(name, ())
    return (len(declarations) == 1 and declarations[0]["kind"] == "function"
            and declarations[0]["start_byte"] == identifier.start_byte
            and name not in bindings.wrapper_writes
            and (id(bindings.root), name) not in bindings.annex_b_names)


def _definitions(bindings):
    functions = {}
    for node in bindings.syntax.tree.root_node.named_children:
        if node.type == "export_statement":
            node = node.child_by_field_name("declaration")
        if node is None or node.type != "function_declaration":
            continue
        identifier = node.child_by_field_name("name")
        name = _identifier_text(identifier, bindings.syntax.raw)
        if _valid_name(name) and _stable(bindings, name, identifier):
            functions[name] = node
    return functions


def _calls(function):
    """Walk only the body. Nested callables have a different execution context."""
    stack = [function.child_by_field_name("body")]
    while stack:
        node = stack.pop()
        if node.type in FUNCTIONS or node.type in {"class", "class_declaration"}:
            continue
        if node.type == "call_expression":
            yield node
        stack.extend(reversed(node.named_children))


def _callee(bindings, call):
    fn = call.child_by_field_name("function")
    args = call.child_by_field_name("arguments")
    if (fn is None or fn.type != "identifier" or args is None or args.type != "arguments"
            or any(child.type in {"optional_chain", "?."} for child in call.children)):
        return None, "indirect_call"
    name = _identifier_text(fn, bindings.syntax.raw)
    if name not in bindings.root.bindings:
        return None, "unresolved_call"
    # Every supported caller is an ordinary function with its own arguments binding.
    if name == "arguments":
        return None, "shadowed_call"
    scope = bindings.node_scopes[fn.id]
    # Block functions may also bind outside their block under Annex B.
    for _ in range(128):
        if scope is bindings.root:
            return name, None
        if scope is None or scope.dynamic or name in scope.bindings or (id(scope), name) in bindings.annex_b_names:
            return None, "shadowed_call"
        scope = scope.parent
    return None, "scope_limit"


def _witness(functions, parents, target):
    path, calls = [], []
    current = target
    while True:
        path.append(dict(name=current, **_position(functions[current])))
        if parents[current] is None:
            break
        caller, site = parents[current]
        calls.append(dict(caller=caller, callee=current, **_position(site)))
        current = caller
    return path[::-1], calls[::-1]


def _unknown(*reasons):
    return dict(status="unknown", path=[], calls=[], reasons=sorted(set(reasons)), runtime_proven=False)


def _binding_error(bindings):
    if not isinstance(bindings, JavaScriptBindings) or not bindings.complete or not bindings.facts["runtime_source"]:
        return "incomplete_bindings"
    syntax = bindings.syntax
    if len(syntax.raw) > MAX_BYTES or bindings.facts["nodes_visited"] > MAX_NODES:
        return "source_limit"
    if (syntax.tree is None or syntax.tree.root_node.has_error
            or sha256(syntax.raw).hexdigest() != bindings.facts["source_sha256"]
            or syntax.tree.root_node.id not in bindings.node_scopes):
        return "source_mismatch"
    if bindings.dynamic_reasons or any(node.type in _UNSUPPORTED for node in bindings.nodes.values()):
        return "unsupported_binding"
    if any(node is None or node.type not in {"identifier", "member_expression", "subscript_expression",
                                             "object_pattern", "array_pattern"} for _, node in bindings.writes):
        return "unsupported_write"

    return None


def trace_path(bindings: JavaScriptBindings, *, handler, definition_start_byte, target,
               max_depth=MAX_DEPTH, max_calls=MAX_CALLS):
    """Return one static witness or explicit uncertainty. Depth counts direct call edges."""
    if (not _valid_name(handler) or not _valid_name(target) or handler == target
            or type(definition_start_byte) is not int or definition_start_byte < 0):
        return _unknown("invalid_selection")
    if (type(max_depth) is not int or not 1 <= max_depth <= MAX_DEPTH
            or type(max_calls) is not int or not 1 <= max_calls <= MAX_CALLS):
        return _unknown("invalid_budget")
    error = _binding_error(bindings)
    if error:
        return _unknown(error)
    return _search(bindings, _definitions(bindings), handler, definition_start_byte, target,
                   max_depth, iter(range(max_calls)), {}, "call_limit")


def trace_paths(bindings, *, handlers, target):
    """Review registered name-to-offset pairs in order, sharing validation, body walks and call budget."""
    if len(handlers) > 512:
        raise ValueError("Too many registered handlers")
    error = _binding_error(bindings)
    if error:
        return {name: _unknown(error) for name in handlers}
    functions = _definitions(bindings)
    budget = iter(range(MAX_CALLS))
    sites = {}
    results = {}
    for handler, offset in handlers.items():
        if (not _valid_name(handler) or not _valid_name(target) or handler == target
                or type(offset) is not int or offset < 0):
            results[handler] = _unknown("invalid_selection")
            continue
        results[handler] = _search(bindings, functions, handler, offset, target,
                                   MAX_DEPTH, budget, sites, "overview_call_limit")
    return results


def _search(bindings, functions, handler, definition_start_byte, target, max_depth, budget, sites, limit):
    if handler not in functions:
        return _unknown("unverified_handler")
    if functions[handler].start_byte != definition_start_byte:
        return _unknown("handler_position_mismatch")
    if target not in functions:
        return _unknown("unverified_target")

    pending = deque([(handler, 0)])
    parents = {handler: None}
    gaps = set()
    while pending:
        caller, depth = pending.popleft()
        if depth >= max_depth:
            gaps.add("depth_limit")
            continue
        if caller not in sites:
            sites[caller] = tuple(_calls(functions[caller]))
        for site in sites[caller]:
            if next(budget, None) is None:
                return _unknown(*gaps, limit)
            callee, reason = _callee(bindings, site)
            if callee not in functions:
                gaps.add(reason or "unresolved_call")
                continue
            if callee in parents:
                continue
            parents[callee] = caller, site
            if callee == target:
                path, calls = _witness(functions, parents, target)
                return dict(status="path_found", path=path, calls=calls, reasons=[], runtime_proven=False)
            pending.append((callee, depth + 1))
    return _unknown(*gaps, "no_direct_path_observed")
