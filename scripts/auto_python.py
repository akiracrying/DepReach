"""Find syntactic Python calls through explicit imports in a first-party snapshot.

These are API call sites. Neither execution of the enclosing code nor ownership
of an import by a particular distribution follows from the syntax.
"""
import ast
import sys
import tokenize
from collections import defaultdict

from scripts import python_migrate


_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_NESTED = (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_LIMIT = 256


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return [node.id, *reversed(parts)]
    return []


def _unsafe_bindings(tree):
    """Include writes in helpers, even those outside the current lexical scope."""
    blocked = set()
    aliases = defaultdict(set)
    for node in ast.walk(tree):
        if getattr(node, "type_params", None):
            return None
        if isinstance(node, (ast.Nonlocal, ast.Global)):
            blocked.update(node.names)
        elif isinstance(node, ast.NamedExpr):
            blocked.add(node.target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                root = (getattr(node, "module", None) or alias.name).partition(".")[0]
                local = alias.asname or alias.name.partition(".")[0]
                aliases[local].add(root)
                aliases[root].add(local)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            pending = [(target, node.value) for target in targets]
            while pending:
                target, value = pending.pop()
                if isinstance(target, (ast.Tuple, ast.List)):
                    if (isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts)
                            and not any(isinstance(t, ast.Starred) for t in (*target.elts, *value.elts))):
                        pending.extend(zip(target.elts, value.elts))
                    else:
                        blocked.update(n.id for n in ast.walk(value) if isinstance(n, ast.Name))
                    continue
                parts = _dotted(value)
                if parts and isinstance(target, ast.Name):
                    aliases[target.id].add(parts[0])
        elif isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            parts = _dotted(node.value)
            if parts and parts[-1] in {"modules", "path"}:
                return None
            if parts:
                blocked.add(parts[0])
        elif isinstance(node, ast.Call):
            parts = _dotted(node.func)
            if parts and parts[-1] in {"exec", "eval", "globals", "locals", "vars", "setattr", "delattr"}:
                return None
            if (len(parts) > 2 and parts[-2] in {"modules", "path"}
                    and parts[-1] in {"append", "insert", "extend", "update", "pop", "clear"}):
                return None
    pending = list(blocked)
    while pending:
        for alias in aliases.get(pending.pop(), ()):
            if alias not in blocked:
                blocked.add(alias)
                pending.append(alias)
    return blocked


def _scope(scope, outer, blocked, local, gaps):
    # Collect every binding first. A later assignment also makes a name local
    # at an earlier call site, even when the assignment is conditional.
    imports, calls, bound = {}, [], set()
    if isinstance(scope, _FUNCTIONS):
        args = scope.args
        bound.update(a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                                     args.vararg, args.kwarg) if a)
    direct = set(scope.body)
    pending = list(scope.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            origin = node.module if isinstance(node, ast.ImportFrom) else None
            for alias in node.names:
                if alias.name == "*":
                    gaps.add("python_star_import")
                    return {}, []
                name = alias.asname or alias.name.partition(".")[0]
                if node not in direct or getattr(node, "level", 0):
                    bound.add(name)
                    gaps.add("python_indirect_import")
                    continue
                if name in imports:
                    bound.add(name)
                if origin and len(origin) > 256:
                    bound.add(name)
                    gaps.add("python_unsupported_symbol")
                    continue
                symbol = alias.name if alias.asname else name
                if origin:
                    symbol = f"{origin}.{alias.name}"
                imports[name] = (symbol, bool(origin), (node.end_lineno, node.end_col_offset))
            continue
        if isinstance(node, _FUNCTIONS + (ast.ClassDef,)):
            bound.add(node.name)
            if node not in direct or isinstance(scope, _FUNCTIONS):
                gaps.add("python_nested_definition")
            continue
        if isinstance(node, _NESTED):
            gaps.add("python_nested_expression")
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bound.add(node.id)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            bound.add(node.name)
        elif isinstance(node, ast.MatchMapping):
            bound.add(node.rest)
        elif isinstance(node, ast.AnnAssign):
            pending.append(node.target)
            if node.value is not None:
                pending.append(node.value)
            continue
        elif isinstance(node, ast.Call):
            calls.append(node)
        pending.extend(ast.iter_child_nodes(node))

    names = {**outer, **imports}
    for name in bound | blocked:
        if names.pop(name, None):
            gaps.add("python_shadowed_binding")
    sites = []
    for call in calls:
        parts = _dotted(call.func)
        if not parts or parts[0] in {"getattr", "__import__", "importlib"}:
            gaps.add("python_dynamic_call")
            continue
        if parts[0] not in names:
            continue
        prefix, member, position = names[parts[0]]
        if position > (call.lineno, call.col_offset) or (not member and len(parts) == 1):
            gaps.add("python_unresolved_call")
            continue
        if len(prefix) > 256:
            gaps.add("python_unsupported_symbol")
            continue
        package = prefix.partition(".")[0]
        if package in sys.stdlib_module_names:
            continue
        if package.casefold() in local:
            gaps.add("python_local_module")
            continue
        symbol = ".".join([prefix, *parts[1:]])
        if len(symbol) > 256 or not symbol.isascii() or any(p.startswith("__") for p in symbol.split(".")):
            gaps.add("python_unsupported_symbol")
            continue
        sites.append((call.lineno, symbol))
    return names, sites


def analyze(files: dict[str, bytes]) -> tuple[list[dict], list[str]]:
    """Inspect only captured bytes. Never import modules named by the project."""
    sources = sorted(f for f in files if f.endswith(".py"))
    local = {part.casefold() for path in sources for part in path[:-3].split("/")}
    results, gaps = [], set()
    for path in sources:
        if not files[path]:
            continue
        try:
            # Share the bounded UTF-8 parser, including its token, tree depth
            # and identifier normalization checks. No target codecs are loaded.
            tree = python_migrate._parse(files[path])
        except python_migrate._Reject as exc:
            gaps.add("python_" + str(exc))
            continue
        except (ValueError, SyntaxError, RecursionError, OverflowError, SystemError, tokenize.TokenError):
            gaps.add("python_parse_error")
            continue
        blocked = _unsafe_bindings(tree)
        if blocked is None:
            gaps.add("python_dynamic_binding")
            continue
        outer, sites = _scope(tree, {}, blocked, local, gaps)
        for node in tree.body:
            for child in node.body if isinstance(node, ast.ClassDef) else [node]:
                if isinstance(child, _FUNCTIONS):
                    _, more = _scope(child, outer, blocked, local, gaps)
                    sites.extend(more)
        for line, symbol in sorted(set(sites)):
            if len(results) >= _LIMIT:
                gaps.add("python_call_limit")
                return results, sorted(gaps)
            results.append({"package": symbol.partition(".")[0], "symbol": symbol, "file": path, "line": line})
    return results, sorted(gaps)
