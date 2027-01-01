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
_MAX_PROVIDER_PATHS = 128
_MAX_WRITE_WORK = 500_000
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
        self.siblings = None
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


def _review(name, target, status, reasons, path=(), *, key="handler"):
    return dict({key: name if _qualified(name) else None},
                target=target if _qualified(target) else None,
                status=status, path=list(path), reasons=sorted(set(reasons)), runtime_proven=False)


class _SiblingProviders:
    """Resolve explicit imports only from the same bounded first-party capture."""

    def __init__(self, snapshot, source):
        self.parent = source.parent
        self.files = defaultdict(list)
        self.definitions = {}
        self.writes = None
        self.write_limit = False
        for path, raw in snapshot.files:
            module = _module_name(path, snapshot.root, snapshot.root_is_package)
            self.files[module].append((path, raw))

    def _index_writes(self, graph):
        # One lazy pass for the entire overview. Never load a module or reopen a file.
        self.writes = set()
        try:
            self.writes = _module_writes(self._write_trees(graph), self.files)
        except (ValueError, SyntaxError, OverflowError, RecursionError):
            self.write_limit = True

    def _write_trees(self, graph):
        for module, files in self.files.items():
            meta = graph.modules.get(module)
            for path, raw in files:
                # A duplicate module can contain a write even when the graph
                # indexed only its peer. Inspect the captured bytes in that case.
                if meta and meta["file"] == str(path):
                    source = meta["source"]
                elif len(files) > 1 and b"import" in raw:
                    source = raw.decode("utf-8-sig")
                else:
                    continue
                if "import" not in source:
                    continue
                yield module, ast.parse(source)

    def resolve(self, graph, module, member):
        qualified = f"{module}.{member}"
        candidates = self.files.get(module, ())
        if len(candidates) > 1:
            return None, "ambiguous_provider"
        if not candidates or not _qualified(qualified) or module not in graph.modules:
            return None, "unsupported_provider"
        path, raw = candidates[0]
        if path.parent != self.parent or path.name != module + ".py" or len(raw) > 256 * 1024:
            return None, "unsupported_provider"
        meta = graph.modules[module]
        if not meta["first_party"] or meta["file"] != str(path):
            return None, "provider_source_mismatch"
        if module not in self.definitions:
            self.definitions[module] = self._definitions(raw, meta["source"])
        lines, counts = self.definitions[module]
        if counts["*"] or counts[member] > 1:
            return None, "ambiguous_provider"
        if member not in lines or _entrypoint_error(graph, qualified):
            return None, "unsupported_provider"
        symbol = graph.symbols[qualified]
        if (symbol["module"] != module or symbol["file"] != str(path)
                or symbol["line"] != lines[member]):
            return None, "provider_source_mismatch"
        if self.writes is None:
            self._index_writes(graph)
        if (module, member) in self.writes or (module, None) in self.writes:
            return None, "modified_provider"
        if self.write_limit:
            return None, "provider_write_limit"
        return lines[member], None

    @staticmethod
    def _definitions(raw, source):
        try:
            text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            if text == source:
                tree = ast.parse(text)
                if sum(1 for _ in ast.walk(tree)) <= 20_000:
                    lines = {node.name: node.lineno for node in tree.body
                             if isinstance(node, _FUNCTIONS) and not node.decorator_list}
                    return lines, _bindings(tree)
        except (ValueError, SyntaxError, OverflowError, RecursionError):
            pass
        return {}, Counter()


def _capture_graph(root, source, text, *, scan=None):
    # Both reviews require the same captured definition, even when another
    # module supplies an identical name and line.
    root = _root(root).resolve()
    file = root / source
    snapshot = _capture(root, None)
    raw = dict(snapshot.files).get(file)
    if raw is None or raw.decode("utf-8-sig") != text:
        return None, None, ["source_mismatch"]
    graph = build_python_graph(root, source_snapshots=[snapshot])
    if scan is not None:
        scan.siblings = _SiblingProviders(snapshot, file)
    return graph, file, []


def _bound_handler(captured, lines, handler):
    graph, file, reasons = captured
    if reasons:
        return None, reasons
    error = _entrypoint_error(graph, handler)
    if error:
        return None, [error]
    symbol = graph.symbols[handler]
    if Path(symbol["file"]) != file or symbol["line"] not in lines:
        return None, ["source_mismatch"]
    return graph, []


def _changed_injection_imports(tree):
    members = {"fastapi": "Depends", "typing": "Annotated", "typing_extensions": "Annotated"}
    changes = _module_writes([(None, tree)], members)
    return {(module, member) for module, member in members.items()
            if (module, member) in changes or (module, None) in changes}


def _module_writes(trees, modules):
    """Follow explicit aliases across captured modules without assuming import order."""
    remaining = _MAX_WRITE_WORK
    aliases, writes = defaultdict(set), defaultdict(set)
    pending = []
    for owner, tree in trees:
        for node in ast.walk(tree):
            remaining -= 1
            if remaining < 0:
                raise ValueError("Module write review limit")
            if isinstance(node, ast.Import):
                for item in node.names:
                    module = item.name if item.asname else item.name.split(".")[0]
                    if module in modules:
                        pending.append((module, (owner, item.asname or module)))
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module in modules:
                for item in node.names:
                    if item.name != "*":
                        aliases[node.module, item.name].add((owner, item.asname or item.name))
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and isinstance(node.value, ast.Name):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                aliases[owner, node.value.id].update(
                    (owner, target.id) for target in targets if isinstance(target, ast.Name)
                )
            elif (isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
                  and isinstance(node.value, ast.Name)):
                writes[owner, node.value.id].add(node.attr)
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id in {"setattr", "delattr"} and len(node.args) >= 2 and isinstance(node.args[0], ast.Name)):
                attr = node.args[1]
                writes[owner, node.args[0].id].add(attr.value if isinstance(attr, ast.Constant) else None)

    seen, changed = set(), set()
    while pending:
        module, name = pending.pop()
        if (module, name) in seen:
            continue
        seen.add((module, name))
        remaining -= len(writes[name]) + len(aliases[name])
        if remaining < 0:
            raise ValueError("Module write review limit")
        changed.update((module, member) for member in writes[name])
        pending.extend((module, alias) for alias in aliases[name])
    return changed


def _injection_sites(node, imports, counts, changed, gaps):
    """Inspect only declarations attached directly to the selected function."""
    def imported(expr, symbol, modules):
        if isinstance(expr, ast.Name):
            name = expr.id
            module, member = imports.get(name, (None, None))
            if member != symbol and name != symbol:
                return False
            valid = member == symbol and module in modules
        elif isinstance(expr, ast.Attribute) and expr.attr == symbol and isinstance(expr.value, ast.Name):
            name = expr.value.id
            module, member = imports.get(name, (None, None))
            valid = module in modules and member is None
        else:
            return False
        if (module, symbol) in changed:
            gaps.add("modified_" + symbol.lower())
            return False
        if not valid or counts[name] != 1:
            gaps.add("unverified_" + symbol.lower())
            return False
        return True

    def depends(expr):
        return isinstance(expr, ast.Call) and imported(expr.func, "Depends", {"fastapi"})

    args = node.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + args.defaults
    for arg, default in zip(positional + args.kwonlyargs, defaults + args.kw_defaults):
        annotation = arg.annotation
        sites = [(default, "parameter")] if depends(default) else []
        if isinstance(annotation, ast.Subscript) and imported(
                annotation.value, "Annotated", {"typing", "typing_extensions"}):
            if not isinstance(annotation.slice, ast.Tuple):
                gaps.add("unsupported_annotation")
                continue
            sites.extend((item, "annotation") for item in annotation.slice.elts[1:] if depends(item))
        if len(sites) > 1:
            gaps.add("ambiguous_parameter")
        elif sites:
            call, origin = sites[0]
            yield call, origin, arg.arg

    for decorator in node.decorator_list:
        dependencies = _options(decorator).get("dependencies")
        if dependencies is not None and len(node.decorator_list) != 1:
            gaps.add("ambiguous_registration")
        elif isinstance(dependencies, (ast.List, ast.Tuple)):
            for expr in dependencies.elts:
                if depends(expr):
                    yield expr, "decorator", None
                else:
                    gaps.add("unsupported_dependency")
        elif dependencies is not None:
            gaps.add("dynamic_dependencies")


def _local_providers(tree, scan, graph, handler, line, changed):
    imports, functions, siblings = {}, {}, {}
    for node in tree.body:
        if isinstance(node, _FUNCTIONS):
            if node.lineno == line:
                break
            functions[node.name] = node
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"fastapi", "typing", "typing_extensions"}:
                    imports[alias.asname or alias.name] = (alias.name, None)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if not node.level and _identifier(node.module) and node.module != scan.module:
                    siblings[alias.asname or alias.name] = (node.module, alias.name)
                if alias.name in {"Depends", "Annotated"}:
                    imports[alias.asname or alias.name] = (None if node.level else node.module, alias.name)
    else:
        return [], ["source_mismatch"]

    gaps, providers = set(), []
    sites = _injection_sites(node, imports, scan.counts, changed, gaps)
    for index, (call, origin, parameter) in enumerate(sites):
        if index >= 128:
            gaps.add("dependency_limit")
            break
        try:
            options = _options(call)
            provider = _argument(call, options, "dependency")
            cache = options.get("use_cache")
            if (not isinstance(provider, ast.Name) or options.keys() - {"dependency", "use_cache"}
                    or cache is not None and not (isinstance(cache, ast.Constant) and type(cache.value) is bool)):
                raise ValueError
        except ValueError:
            gaps.add("dynamic_provider")
            continue
        name = provider.id
        definition = functions.get(name)
        qualified = f"{scan.module}.{name}"
        if scan.counts[name] > 1:
            gaps.add("ambiguous_provider")
            continue
        if name in siblings:
            module, member = siblings[name]
            canonical = f"{module}.{member}"
            if not _qualified(qualified):
                gaps.add("unsupported_provider")
                continue
            if graph.aliases.get(qualified) != canonical:
                gaps.add("ambiguous_provider")
                continue
            qualified = canonical
            definition_line, reason = scan.siblings.resolve(graph, module, member)
            if reason:
                gaps.add(reason)
                continue
        else:
            if (not definition or definition.decorator_list or not _qualified(qualified)
                    or _entrypoint_error(graph, qualified)):
                gaps.add("unsupported_provider")
                continue
            symbol = graph.symbols[qualified]
            definition_line = definition.lineno
            if symbol["file"] != graph.symbols[handler]["file"] or symbol["line"] != definition_line:
                gaps.add("provider_source_mismatch")
                continue
        providers.append(dict(function=qualified, line=definition_line, depends_line=call.lineno,
                              origin=origin, parameter=parameter))
    return providers, sorted(gaps)


def _review_injections(root, source, text, tree, scan, report, handler, *, captured=None, changed=None):
    review = dict(handler=handler if _qualified(handler) else None, status="unknown", providers=[],
                  reasons=report["reasons"], runtime_proven=False)
    if not report["entries"]:
        return review, None
    lines = {entry["line"] for entry in report["entries"] if entry["function"] == handler}
    if not _qualified(handler) or len(lines) != 1:
        return dict(review, status="unsupported", reasons=["handler_not_discovered"]), None
    try:
        if captured is None:
            captured = _capture_graph(root, source, text, scan=scan)
        graph, reasons = _bound_handler(captured, lines, handler)
        if reasons:
            return dict(review, reasons=reasons), None
        if changed is None:
            changed = _changed_injection_imports(tree)
        providers, reasons = _local_providers(tree, scan, graph, handler, next(iter(lines)), changed)
    except (OSError, LookupError, ValueError, SyntaxError, OverflowError, RecursionError):
        return dict(review, reasons=["graph_input_unavailable"]), None
    if reasons:
        status = "partial" if providers else "unknown"
    else:
        status = "providers_found" if providers else "none_found"
    return dict(review, providers=providers, reasons=reasons, status=status), graph


def _review_path(root, source, text, entries, handler, target, *, captured=None):
    if not _qualified(handler) or not _qualified(target) or handler == target:
        return _review(handler, target, "unsupported", ["invalid_selection"])
    lines = {entry["line"] for entry in entries if entry["function"] == handler}
    if len(lines) != 1:
        return _review(handler, target, "unsupported", ["handler_not_discovered"])

    try:
        if captured is None:
            captured = _capture_graph(root, source, text)
        graph, reasons = _bound_handler(captured, lines, handler)
        if reasons:
            return _review(handler, target, "unknown", reasons)

        selected, info = select_entrypoints(graph, [handler])
        if info["resolved"] != [handler]:
            return _review(handler, target, "unknown", info["reasons"])
        return _graph_path(graph, selected, handler, target)
    except (OSError, LookupError, ValueError, SyntaxError, OverflowError, RecursionError):
        return _review(handler, target, "unknown", ["graph_input_unavailable"])


def _provider_path(graph, injection, provider, target):
    def refuse(status, reasons):
        return _review(provider, target, status, reasons, key="provider")

    if (not _qualified(provider) or not _qualified(target)
            or provider in (injection["handler"], target)):
        return refuse("unsupported", ["invalid_selection"])
    # Only the immediate sites already matched to a unique definition in this graph qualify.
    lines = {site["line"] for site in injection["providers"] if site["function"] == provider}
    if not lines:
        if injection["status"] in {"unknown", "partial", "unsupported"}:
            return refuse("unknown" if injection["status"] == "partial" else injection["status"],
                          injection["reasons"])
        return refuse("unsupported", ["provider_not_registered"])
    if len(lines) != 1:
        return refuse("unknown", ["ambiguous_provider"])
    try:
        selected, info = select_entrypoints(graph, [provider])
        if info["resolved"] != [provider]:
            return refuse("unknown", info["reasons"])
        return _graph_path(graph, selected, provider, target, key="provider")
    except (OSError, LookupError, ValueError, SyntaxError, OverflowError, RecursionError):
        return refuse("unknown", ["graph_input_unavailable"])


def _graph_path(graph, selected, name, target, *, key="handler"):
    def review(status, reasons, path=()):
        return _review(name, target, status, reasons, path, key=key)

    # Check the target as an exact first-party function without adding it
    # to the root set. An unresolved external call is not a local target.
    error = _entrypoint_error(graph, target)
    if error == "entrypoint_ambiguous":
        return review("unknown", ["ambiguous_target"])
    if error:
        if error == "entrypoint_not_found" and "parse_error" in selected.gaps():
            return review("unknown", ["parse_error"])
        return review("unsupported", [error.replace("entrypoint_", "target_")])

    path = selected.path([target], include_speculative=False)
    gaps = selected.gaps([target])
    if path:
        if any(name in graph.ambiguous_symbols for name in path):
            return review("unknown", ["ambiguous_path"])
        if len(path) > 128 or not all(_qualified(name) for name in path):
            return review("unknown", ["unsupported_path"])
        return review("path_found", gaps, path)
    if selected.path([target]):
        gaps.append("speculative_path_only")
    return review("unknown" if gaps else "no_path_found", gaps)


def _all_paths(root, source, text, report, target, *, tree, scan, depends):
    grouped = defaultdict(list)
    for entry in report["entries"]:
        grouped[entry["function"]].append(entry)
    result = {"handler_reviews": []}
    if depends:
        result.update(injection_reviews=[], provider_path_reviews=[])
    if not grouped:
        return result
    # Share failures too. A later handler must never retry against different files.
    captured = None, None, ["invalid_selection"]
    if _qualified(target):
        try:
            captured = _capture_graph(root, source, text, scan=scan if depends else None)
        except (OSError, LookupError, ValueError, SyntaxError, OverflowError, RecursionError):
            captured = None, None, ["graph_input_unavailable"]

    changed = _changed_injection_imports(tree) if depends and captured[0] is not None else None
    reviewed = set()
    for handler, routes in sorted(grouped.items()):
        review = _review_path(root, source, text, routes, handler, target, captured=captured)
        review["routes"] = [dict(verb=r["verb"], route=r["route"], line=r["line"]) for r in routes]
        result["handler_reviews"].append(review)
        if not depends:
            continue
        injection, graph = _review_injections(
            root, source, text, tree, scan, report, handler, captured=captured, changed=changed
        )
        result["injection_reviews"].append(injection)
        # Keep every validated registration, but traverse a shared provider only once.
        for site in injection["providers"]:
            provider = site["function"]
            if provider in reviewed:
                continue
            if len(reviewed) >= _MAX_PROVIDER_PATHS:
                if "provider_path_limit" not in injection["reasons"]:
                    injection["status"] = "partial"
                    injection["reasons"].append("provider_path_limit")
                continue
            reviewed.add(provider)
            result["provider_path_reviews"].append(_provider_path(graph, injection, provider, target))
    return result


def discover(root, source, app, *, handler=None, target=None, depends=False, provider=None, all_handlers=False):
    """Return bounded candidate evidence. Unknown or invalid input never selects graph roots."""
    try:
        if not _identifier(app):
            raise ValueError
        module, tree, text = _source(root, source)
        scan = _Discovery(module, app, tree)
        entries = scan.collect(tree)
        gaps = sorted(scan.gaps)
    except (OSError, ValueError, SyntaxError, OverflowError, RecursionError):
        entries, gaps, text, tree, scan = [], ["invalid_or_limited_input"], None, None, None
    if not entries:
        gaps = gaps or ["no_supported_routes"]
    status = ("partial" if gaps else "candidates") if entries else "unknown"
    report = dict(status=status, entries=entries, reasons=gaps, limitations=_LIMITATIONS.copy())
    if all_handlers:
        if handler is not None or provider is not None or target is None:
            raise ValueError("All-handler review requires a target and no individual selectors")
        report.update(_all_paths(root, source, text, report, target, tree=tree, scan=scan, depends=depends))
        return report
    if provider is not None and (not depends or handler is None or target is None):
        raise ValueError("Provider review requires a handler, Depends review and a target")
    if depends:
        injection, graph = _review_injections(root, source, text, tree, scan, report, handler)
        report["injection_review"] = injection
        if provider is not None:
            report["provider_path_review"] = _provider_path(graph, injection, provider, target)
    elif handler is not None or target is not None:
        report["path_review"] = (_review_path(root, source, text, entries, handler, target)
                                 if entries else _review(handler, target, "unknown", gaps))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path)
    parser.add_argument("--source", required=True, action="append", help="Python file relative to the project root")
    parser.add_argument("--app", required=True, action="append", help="Top-level FastAPI binding name")
    parser.add_argument("--handler", action="append", default=[], help="Discovered qualified handler to review")
    parser.add_argument("--all-handlers", action="count", default=0,
                        help="Review each discovered handler separately against one local target")
    parser.add_argument("--target", action="append", default=[], help="Local qualified Python function to look for")
    parser.add_argument("--depends", action="count", default=0,
                        help="Review immediate FastAPI Depends providers of the selected handler or all handlers")
    parser.add_argument("--provider", action="append", default=[],
                        help="Immediate qualified Depends provider to review with --target")
    args = parser.parse_args(argv)
    if len(args.source) != 1 or len(args.app) != 1:
        parser.error("Select exactly one source file and one app binding")
    selection = len(args.handler), args.depends, len(args.provider), len(args.target)
    if args.all_handlers:
        if args.all_handlers != 1 or selection not in {(0, 0, 0, 1), (0, 1, 0, 1)}:
            parser.error("Use --all-handlers with one --target and optional --depends")
    elif selection not in {(0, 0, 0, 0), (1, 0, 0, 1), (1, 1, 0, 0), (1, 1, 1, 1)}:
        parser.error("Use --handler with --target, --depends, or --depends --provider NAME --target NAME")
    result = discover(args.root, args.source[0], args.app[0], depends=bool(args.depends),
                      all_handlers=bool(args.all_handlers),
                      provider=args.provider[0] if args.provider else None,
                      handler=args.handler[0] if args.handler else None,
                      target=args.target[0] if args.target else None)
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    conclusive = {"path_found", "no_path_found"}
    if args.all_handlers:
        reviews = result["handler_reviews"]
        if args.depends:
            if any(row["status"] not in {"providers_found", "none_found"} for row in result["injection_reviews"]):
                return 3
            reviews = reviews + result["provider_path_reviews"]
        complete = result["status"] == "candidates" and reviews and all(
            row["status"] in conclusive and not row["reasons"] for row in reviews
        )
        return 0 if complete else 3
    if args.provider:
        complete = result["injection_review"]["status"] == "providers_found"
        return 0 if complete and result["provider_path_review"]["status"] in conclusive else 3
    if args.depends:
        return 0 if result["injection_review"]["status"] in {"providers_found", "none_found"} else 3
    if args.target:
        return 0 if result["path_review"]["status"] in conclusive else 3
    return 0 if result["entries"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
