"""Opt-in FastAPI entry discovery from one Python syntax tree. Never import the application."""
from __future__ import annotations

import argparse
import ast
import json
import keyword
import re
from collections import Counter, defaultdict
from pathlib import Path

from scripts.python_graph import _entrypoint_error, _module_name, build_python_graph, select_entrypoints
from scripts.python_reviewed import _capture
from scripts.reach_entrypoints import _config, _root


_VERBS = {"get", "put", "post", "patch", "delete", "head", "options", "trace"}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_LIMITATIONS = [
    "Static candidates from one file. Imports, registration and HTTP traffic are not verified at runtime.",
    "Review the binding and graph selection before use. No reachability or vulnerability verdict is changed.",
]


def _identifier(name):
    return name.isidentifier() and not keyword.iskeyword(name) and len(name) <= 128


def _source(root, source):
    path = Path(source)
    if (path.anchor or path.suffix != ".py" or len(source) > 512
            or not all(_identifier(part) for part in path.with_suffix("").parts)):
        raise ValueError
    root = _root(root)
    text = _config(root / path)
    if text is None:
        raise ValueError
    # The graph respects coding cookies. Avoid interpreting the same bytes differently.
    for line in text.splitlines()[:2]:
        cookie = re.match(r"^\s*#.*?coding[:=]\s*([-\w.]+)", line)
        if cookie and cookie[1].lower().replace("_", "-") not in {"utf8", "utf-8"}:
            raise ValueError
    module = _module_name(root / path, root)
    if not all(_identifier(part) for part in module.split(".")):
        raise ValueError
    tree = ast.parse(text)
    if sum(1 for _ in ast.walk(tree)) > 20_000:
        raise ValueError
    return module, tree, text


def _bindings(tree):
    """Count potential module writes, including conditional, late and destructured writes."""
    counts = Counter()
    stack = list(tree.body)
    while stack:
        node = stack.pop()
        if isinstance(node, _FUNCTIONS + (ast.ClassDef,)):
            counts[node.name] += 1
            stack.extend(node.decorator_list)
            if isinstance(node, ast.ClassDef):
                stack.extend(node.bases + node.keywords)
            else:
                stack.append(node.args)
                if node.returns:
                    stack.append(node.returns)
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] += 1
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if isinstance(node.value, ast.Name):
                counts[node.value.id] += 1
        if isinstance(node, ast.alias):
            counts[node.asname or node.name.split(".")[0]] += 1
        if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            counts[node.name] += 1
        if isinstance(node, ast.MatchMapping) and node.rest:
            counts[node.rest] += 1
        stack.extend(ast.iter_child_nodes(node))
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            counts.update(node.names)
    return counts


def _attribute(call):
    if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        return call.func.value.id, call.func.attr
    return None, None


def _options(call):
    options = {kw.arg: kw.value for kw in call.keywords}
    if None in options or len(options) != len(call.keywords):
        raise ValueError
    return options


def _argument(call, options, name):
    if not call.args and name in options:
        return options[name]
    if len(call.args) == 1 and name not in options:
        return call.args[0]
    raise ValueError


def _literal(node, *, prefix=False):
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        raise ValueError
    value = node.value
    if not value and prefix:
        return ""
    if (not value.startswith("/") or len(value) > 512 or not value.isprintable()
            or (prefix and value.endswith("/"))):
        raise ValueError
    return value


def _prefix(options):
    return _literal(options["prefix"], prefix=True) if "prefix" in options else ""


def _routes(call):
    _, method = _attribute(call)
    options = _options(call)
    path = _literal(_argument(call, options, "path"))
    if method in _VERBS and "methods" not in options:
        return [(method.upper(), path)]
    methods = options.get("methods")
    if method != "api_route" or not isinstance(methods, (ast.List, ast.Tuple)) or not 1 <= len(methods.elts) <= 8:
        raise ValueError
    verbs = set()
    for item in methods.elts:
        if not isinstance(item, ast.Constant) or not isinstance(item.value, str) or item.value.lower() not in _VERBS:
            raise ValueError
        verbs.add(item.value.upper())
    return [(verb, path) for verb in sorted(verbs)]


class _Discovery:
    def __init__(self, module, app, tree):
        self.module = module
        self.app = app
        self.counts = _bindings(tree)
        self.imports = {}
        self.prefixes = {}
        self.pending = defaultdict(list)
        self.registered = set()
        self.ambiguous_handlers = set()
        self.routes = defaultdict(list)
        self.gaps = set()
        self.remaining = 512

    def _constructor(self, node):
        if not isinstance(node.value, ast.Call):
            return
        call = node.value
        owner, attr = _attribute(call)
        if owner and self.imports.get(owner) == "fastapi":
            kind = attr
        elif isinstance(call.func, ast.Name):
            kind = self.imports.get(call.func.id)
        else:
            return
        if kind not in {"FastAPI", "APIRouter"}:
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if len(targets) != 1 or not isinstance(targets[0], ast.Name):
            self.gaps.add("ambiguous_binding")
            return
        name = targets[0].id
        if self.counts[name] != 1:
            self.gaps.add("ambiguous_binding")
            return
        if (kind == "FastAPI") != (name == self.app):
            return
        try:
            options = _options(call)
            if call.args or "routes" in options or (kind == "FastAPI" and "prefix" in options):
                raise ValueError
            self.prefixes[name] = _prefix(options)
        except ValueError:
            self.gaps.add("unsupported_constructor")

    def _emit(self, handler, prefix, verb, path):
        if not self.remaining:
            raise ValueError
        self.remaining -= 1
        self.routes[verb, prefix + path].append(handler)

    def _handler(self, node):
        if not node.decorator_list:
            return
        if self.counts[node.name] != 1 or not _identifier(node.name):
            # Rebinding a name does not undo its decorator's route registration.
            self.ambiguous_handlers.add(node.name)
            self.gaps.add("ambiguous_handler")
        declarations = []
        for call in node.decorator_list:
            owner, method = _attribute(call)
            if owner not in self.prefixes or method not in _VERBS | {"api_route"}:
                # A wrapper can replace the callable registered by another decorator.
                self.gaps.add("unsupported_decorator")
                return
            try:
                declarations.append((owner, _routes(call)))
            except ValueError:
                self.gaps.add("unsupported_route")
                return
        for owner, routes in declarations:
            for verb, path in routes:
                if owner == self.app:
                    self._emit(node, "", verb, path)
                else:
                    self.pending[owner].append((node, verb, self.prefixes[owner] + path))

    def _include(self, call):
        try:
            options = _options(call)
            router = _argument(call, options, "router")
            if (self.app not in self.prefixes or not isinstance(router, ast.Name)
                    or router.id == self.app or router.id not in self.prefixes):
                raise ValueError
            prefix = _prefix(options)
        except ValueError:
            self.gaps.add("unsupported_registration")
            return
        # include_router copies routes already declared at this point.
        for handler, verb, path in self.pending[router.id]:
            self._emit(handler, prefix, verb, path)
            self.registered.add((router.id, handler.lineno))

    def collect(self, tree):
        if self.counts["*"] or self.counts[self.app] != 1:
            self.gaps.add("missing_or_ambiguous_app")
            return []
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    name = alias.asname or alias.name
                    if self.counts[name] != 1:
                        continue
                    if isinstance(node, ast.Import) and alias.name == "fastapi":
                        self.imports[name] = alias.name
                    elif (isinstance(node, ast.ImportFrom) and not node.level and node.module == "fastapi"
                          and alias.name in {"FastAPI", "APIRouter"}):
                        self.imports[name] = alias.name
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                self._constructor(node)
            elif isinstance(node, _FUNCTIONS):
                self._handler(node)
            elif isinstance(node, ast.Expr) and _attribute(node.value) == (self.app, "include_router"):
                self._include(node.value)
            elif not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)):
                self.gaps.add("unsupported_statement")
        if self.app not in self.prefixes:
            self.gaps.add("unverified_app")
        for owner, routes in self.pending.items():
            if any((owner, node.lineno) not in self.registered for node, _, _ in routes):
                self.gaps.add("router_not_registered")
        entries = []
        for (verb, route), nodes in sorted(self.routes.items()):
            if len(nodes) != 1:
                self.gaps.add("ambiguous_route")
                continue
            node, = nodes
            if node.name in self.ambiguous_handlers:
                continue
            entries.append(dict(function=f"{self.module}.{node.name}", line=node.lineno, route=route, verb=verb))
        return entries


def _qualified(name):
    return (isinstance(name, str) and len(name) <= 768 and "." in name
            and all(_identifier(part) for part in name.split(".")))


def _review(handler, target, status, reasons, path=()):
    return dict(handler=handler if _qualified(handler) else None,
                target=target if _qualified(target) else None,
                status=status, path=list(path), reasons=sorted(set(reasons)), runtime_proven=False)


def _review_path(root, source, text, entries, handler, target):
    if not _qualified(handler) or not _qualified(target) or handler == target:
        return _review(handler, target, "unsupported", ["invalid_selection"])
    lines = {entry["line"] for entry in entries if entry["function"] == handler}
    if len(lines) != 1:
        return _review(handler, target, "unsupported", ["handler_not_discovered"])

    try:
        # Bind the graph to the same source used by discovery. Never let a graph
        # rescan substitute a different definition at the same line.
        root = _root(root).resolve()
        file = root / source
        snapshot = _capture(root, None)
        raw = dict(snapshot.files).get(file)
        if raw is None or raw.decode("utf-8-sig") != text:
            return _review(handler, target, "unknown", ["source_mismatch"])
        graph = build_python_graph(root, source_snapshots=[snapshot])
        selected, info = select_entrypoints(graph, [handler])
        if info["resolved"] != [handler]:
            return _review(handler, target, "unknown", info["reasons"])
        symbol = graph.symbols[handler]
        if Path(symbol["file"]) != file or symbol["line"] not in lines:
            return _review(handler, target, "unknown", ["source_mismatch"])

        # Check the target as an exact first-party function without adding it
        # to the root set. An unresolved external call is not a local target.
        error = _entrypoint_error(graph, target)
        if error == "entrypoint_ambiguous":
            return _review(handler, target, "unknown", ["ambiguous_target"])
        if error:
            if error == "entrypoint_not_found" and "parse_error" in selected.gaps():
                return _review(handler, target, "unknown", ["parse_error"])
            return _review(handler, target, "unsupported", [error.replace("entrypoint_", "target_")])

        path = selected.path([target], include_speculative=False)
        gaps = selected.gaps([target])
        if path:
            if any(name in graph.ambiguous_symbols for name in path):
                return _review(handler, target, "unknown", ["ambiguous_path"])
            if len(path) > 128 or not all(_qualified(name) for name in path):
                return _review(handler, target, "unknown", ["unsupported_path"])
            return _review(handler, target, "path_found", gaps, path)
        if selected.path([target]):
            gaps.append("speculative_path_only")
        return _review(handler, target, "unknown" if gaps else "no_path_found", gaps)
    except (OSError, LookupError, ValueError, SyntaxError, OverflowError, RecursionError):
        return _review(handler, target, "unknown", ["graph_input_unavailable"])


def discover(root, source, app, *, handler=None, target=None):
    """Return bounded candidate evidence. Unknown or invalid input never selects graph roots."""
    try:
        if not _identifier(app):
            raise ValueError
        module, tree, text = _source(root, source)
        scan = _Discovery(module, app, tree)
        entries = scan.collect(tree)
        gaps = sorted(scan.gaps)
    except (OSError, ValueError, SyntaxError, OverflowError, RecursionError):
        entries, gaps, text = [], ["invalid_or_limited_input"], None
    if not entries:
        gaps = gaps or ["no_supported_routes"]
    status = ("partial" if gaps else "candidates") if entries else "unknown"
    report = dict(status=status, entries=entries, reasons=gaps, limitations=_LIMITATIONS.copy())
    if handler is not None or target is not None:
        report["path_review"] = (_review_path(root, source, text, entries, handler, target)
                                 if entries else _review(handler, target, "unknown", gaps))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path)
    parser.add_argument("--source", required=True, action="append", help="Python file relative to the project root")
    parser.add_argument("--app", required=True, action="append", help="Top-level FastAPI binding name")
    parser.add_argument("--handler", action="append", default=[], help="Discovered qualified handler to review")
    parser.add_argument("--target", action="append", default=[], help="Local qualified Python function to look for")
    args = parser.parse_args(argv)
    if len(args.source) != 1 or len(args.app) != 1:
        parser.error("Select exactly one source file and one app binding")
    if len(args.handler) != len(args.target) or len(args.handler) > 1:
        parser.error("Supply --handler and --target together, once each")
    selection = dict(handler=args.handler[0], target=args.target[0]) if args.handler else {}
    result = discover(args.root, args.source[0], args.app[0], **selection)
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    if selection:
        return 0 if result["path_review"]["status"] in {"path_found", "no_path_found"} else 3
    return 0 if result["entries"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
