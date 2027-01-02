"""Bounded Flask candidate discovery without importing application modules."""
import ast
import hashlib
from pathlib import Path

from scripts import fastapi_entries as py
from scripts.discovery import declaration_bytes

_LIMIT = 128
_ERRORS = (ValueError, SyntaxError, OSError, RecursionError, OverflowError, TypeError)


class Module:
    def __init__(self, root, source, framework):
        self.root = py._root(root)
        self.source = Path(source).as_posix()
        self.name, self.tree, text = py._source(self.root, self.source)
        raw = declaration_bytes(self.root / self.source, 256 * 1024)
        if raw.decode("utf-8-sig") != text:
            raise ValueError
        self.digest = hashlib.sha256(raw).hexdigest()
        self.counts = py._bindings(self.tree)
        self.imports = {}
        for folder in {self.root, (self.root / self.source).parent}:
            for candidate in (folder / framework, folder / (framework + ".py")):
                try:
                    candidate.lstat()
                except FileNotFoundError:
                    continue
                raise ValueError
        for node in ast.walk(self.tree):
            if isinstance(node, ast.alias) and node.name == "*":
                raise ValueError
        for node in self.tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    if isinstance(node, ast.ImportFrom):
                        name = alias.asname or alias.name
                        value = "." * node.level + (node.module + "." if node.module else "") + alias.name
                    else:
                        name = alias.asname or alias.name.split(".")[0]
                        value = alias.name if alias.asname else alias.name.split(".")[0]
                    if self.counts[name] == 1:
                        self.imports[name] = (value, node.lineno)

    def resolve(self, node):
        if isinstance(node, ast.Attribute):
            return self.resolve(node.value) + "." + node.attr
        if isinstance(node, ast.Name) and node.id in self.imports:
            value, line = self.imports[node.id]
            if line < node.lineno:
                return value
        return ""

    def identity(self, node):
        if self.counts[node.name] != 1 or not py._identifier(node.name):
            raise ValueError
        return dict(function=self.name + "." + node.name, source=self.source, sha256=self.digest,
                    line=node.lineno, is_async=isinstance(node, ast.AsyncFunctionDef))


def _constructors(module):
    bindings = {}
    for node in module.tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)):
            continue
        name, call = node.targets[0].id, node.value
        if module.counts[name] == 1 and module.resolve(call.func) == "flask.Flask":
            bindings[name] = node.lineno
    return bindings


_VERBS = {"get", "post", "put", "patch", "delete"}


def _verbs(options):
    if "methods" not in options:
        return ["GET"]
    values = options["methods"]
    if not isinstance(values, (ast.List, ast.Tuple)) or not 1 <= len(values.elts) <= 8:
        raise ValueError
    verbs = []
    for value in values.elts:
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)
                and value.value.isascii() and value.value.lower() in py._VERBS):
            raise ValueError
        verbs.append(value.value.upper())
    return list(dict.fromkeys(verbs))


def _decorators(module, app, line, gaps):
    entries = []
    for node in module.tree.body:
        if not isinstance(node, py._FUNCTIONS):
            continue
        decorators = [py._attribute(call) for call in node.decorator_list]
        if not any(receiver == app and kind in _VERBS | {"route"} for receiver, kind in decorators):
            continue
        if any(receiver != app or kind not in _VERBS | {"route"} for receiver, kind in decorators):
            gaps.add("unsupported_decorator")
            continue
        for call, (_, kind) in zip(node.decorator_list, decorators):
            try:
                options = py._options(call)
                if call.lineno <= line or set(options) - {"rule", "methods"} or kind != "route" and "methods" in options:
                    raise ValueError
                py._literal(py._argument(call, options, "rule"))
                verbs = _verbs(options) if kind == "route" else [kind.upper()]
                for verb in verbs:
                    entries.append(dict(module.identity(node), registration_line=call.lineno, verb=verb))
            except ValueError:
                gaps.add("unsupported_registration")
    return entries


def _rules(module, app, line, gaps):
    functions = {n.name: n for n in module.tree.body if isinstance(n, py._FUNCTIONS)}
    entries = []
    for node in module.tree.body:
        if not isinstance(node, ast.Expr) or py._attribute(node.value) != (app, "add_url_rule"):
            continue
        call = node.value
        try:
            options = py._options(call)
            if len(call.args) > 3 or set(options) - {"rule", "endpoint", "view_func", "methods"}:
                raise ValueError
            for key, arg in zip(("rule", "endpoint", "view_func"), call.args):
                if key in options:
                    raise ValueError
                options[key] = arg
            py._literal(options.get("rule"))
            endpoint = options.get("endpoint")
            if endpoint and not (isinstance(endpoint, ast.Constant)
                                 and (endpoint.value is None or isinstance(endpoint.value, str))):
                raise ValueError
            view = options.get("view_func")
            fn = functions.get(view.id) if isinstance(view, ast.Name) else None
            if not fn or fn.decorator_list or max(line, fn.lineno) >= node.lineno:
                raise ValueError
            for verb in _verbs(options):
                entries.append(dict(module.identity(fn), registration_line=node.lineno, verb=verb))
        except ValueError:
            gaps.add("unsupported_url_rule")
    return entries


def _registrations(module, app, line, gaps):
    entries = _decorators(module, app, line, gaps) + _rules(module, app, line, gaps)
    return sorted(entries, key=lambda row: row["registration_line"])


def _blueprints(module):
    bindings = {}
    for node in module.tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            continue
        name, value = node.targets[0].id, node.value
        if module.counts[name] != 1:
            continue
        if isinstance(value, ast.Name) and value.id in bindings:
            bindings[name] = (bindings[value.id][0], node.lineno)
        elif isinstance(value, ast.Call) and module.resolve(value.func) == "flask.Blueprint":
            options = py._options(value)
            if "url_prefix" in options:
                py._literal(options["url_prefix"], prefix=True)
            bindings[name] = (name, node.lineno)
        if len(bindings) > 16:
            raise ValueError
    return bindings


def _links(module, app, line, gaps, *, scope=None):
    scope = scope or module.tree
    links = {}
    direct = {n.value for n in scope.body if isinstance(n, ast.Expr)}
    for call in ast.walk(scope):
        if py._attribute(call) != (app, "register_blueprint"):
            continue
        if call not in direct:
            gaps.add("conditional_blueprint")
            continue
        try:
            options = py._options(call)
            if call.lineno <= line or set(options) - {"blueprint", "url_prefix"}:
                raise ValueError
            if "url_prefix" in options:
                py._literal(options["url_prefix"], prefix=True)
            arg = py._argument(call, options, "blueprint")
            if not isinstance(arg, ast.Name) or module.counts[arg.id] != 1:
                raise ValueError
            links.setdefault(arg.id, []).append(call.lineno)
        except ValueError:
            gaps.add("unsupported_blueprint")
    return links


def _linked(module, bindings, links, gaps, *, imported=False):
    entries = []
    for name, (origin, line) in bindings.items():
        if _receiver_changed(module, origin):
            gaps.add("modified_blueprint")
            continue
        rows = _registrations(module, name, line, gaps)
        if not rows:
            continue
        registered = sorted(site for alias, (key, defined) in bindings.items() if key == origin
                            for site in links.get(alias, []) if imported or site > defined)
        if not registered:
            gaps.add("unlinked_blueprint")
        for row in rows:
            if not imported and registered and registered[0] <= row["registration_line"]:
                gaps.add("late_blueprint_handler")
                continue
            for site in registered:
                entries.append(dict(row, blueprint=origin, blueprint_line=site))
                if len(entries) > _LIMIT:
                    return entries
    return entries


def sibling(module, name, framework, *, ancestors=()):
    """Resolve a single root-level module without consulting the import system."""
    if (Path(module.source).parent != Path(".") or not py._identifier(name)
            or name in {module.name, framework, *ancestors}):
        raise ValueError
    try:
        (module.root / name).lstat()
    except FileNotFoundError:
        pass
    else:
        raise ValueError
    child = Module(module.root, name + ".py", framework)
    for node in ast.walk(child.tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                raise ValueError
            modules = [node.module or ""]
        else:
            continue
        if any(value.split(".")[0] in {module.name, name, *ancestors} for value in modules):
            raise ValueError
    return child


def _imported(module, links, sources, gaps):
    if not links:
        return []
    if len(links) != 1:
        gaps.add("unsupported_blueprint_scope")
        return []
    try:
        alias, sites = next(iter(links.items()))
        target, line = module.imports.get(alias, ("", 0))
        owner, name = target.split(".")
        if _receiver_changed(module, alias):
            raise ValueError
        if min(sites) <= line or not any(isinstance(n, ast.ImportFrom) and n.lineno == line
                                         and n.module == owner and not n.level
                                         and any(a.name == name and (a.asname or a.name) == alias for a in n.names)
                                         for n in module.tree.body):
            raise ValueError
        child = sibling(module, owner, "flask")
        sources[child.source] = child.digest
        bindings = _blueprints(child)
        if name not in bindings:
            raise ValueError
        return _linked(child, bindings, {name: sites}, gaps, imported=True)
    except _ERRORS:
        gaps.add("unsupported_blueprint")
        return []


def _report(entries, gaps, sources):
    if len(entries) > _LIMIT:
        gaps.add("registration_limit")
    if not entries and not gaps:
        gaps.add("no_supported_registrations")
    return dict(status=("partial" if gaps else "candidates") if entries else "unknown",
                entries=entries[:_LIMIT], reasons=sorted(gaps), sources=sources,
                registration_proven=False, runtime_proven=False, is_reachable=None)


def _receiver_changed(module, app):
    # Seed the bounded alias walker with the selected receiver as an import root.
    seed = ast.Import(names=[ast.alias(name=app, asname=app)])
    writes = py._module_writes([(None, seed), (None, module.tree)], {app})
    methods = _VERBS | {"route", "register_blueprint", "add_url_rule", None}
    return any(member in methods for _, member in writes)


def _factory(module, fn):
    sources = {module.source: module.digest}
    args = fn.args
    if (module.counts[fn.name] != 1 or fn.decorator_list or args.posonlyargs or args.args
            or args.kwonlyargs or args.vararg or args.kwarg or not 3 <= len(fn.body) <= 4):
        return _report([], {"unresolved_factory"}, sources)
    first, *calls, last = fn.body
    if not (isinstance(first, ast.Assign) and len(first.targets) == 1
            and isinstance(first.targets[0], ast.Name) and isinstance(first.value, ast.Call)
            and module.resolve(first.value.func) == "flask.Flask" and not first.value.keywords
            and len(first.value.args) == 1 and isinstance(first.value.args[0], ast.Name)
            and first.value.args[0].id == "__name__" and not module.counts["__name__"]):
        return _report([], {"unresolved_construction"}, sources)
    app = first.targets[0].id
    if (module.counts[app] or app == "__name__" or not isinstance(last, ast.Return)
            or not isinstance(last.value, ast.Name) or last.value.id != app):
        return _report([], {"unresolved_factory_return"}, sources)
    if any(not isinstance(node, ast.Expr) or py._attribute(node.value) != (app, "register_blueprint")
           for node in calls):
        return _report([], {"unsupported_factory_body"}, sources)
    gaps = set()
    links = _links(module, app, first.lineno, gaps, scope=fn)
    bindings = _blueprints(module)
    local = links.keys() & bindings.keys()
    external = {key: sites for key, sites in links.items() if key not in bindings}
    if (gaps or len(links) != len(calls) or len(local) > 1 or len(external) > 1
            or any(bindings[key][1] >= fn.lineno for key in local)):
        return _report([], gaps | {"unresolved_factory_registration"}, sources)
    # The factory body runs on invocation. Module decorators may follow its definition.
    entries = _linked(module, bindings, links, gaps, imported=True)
    entries.extend(_imported(module, external, sources, gaps))
    if external and not any(row["source"] != module.source for row in entries):
        return _report([], gaps | {"unresolved_factory_registration"}, sources)
    return _report(sorted(entries, key=lambda row: row["blueprint_line"]), gaps, sources)


def discover(root, source, app, *, explain_factory=False):
    try:
        module = Module(root, source, "flask")
        if app == "create_app":
            for node in module.tree.body:
                if isinstance(node, ast.FunctionDef) and node.name == app:
                    report = _factory(module, node)
                    if explain_factory and report["entries"]:
                        report["factory"] = dict(module.identity(node), construction_line=node.body[0].lineno,
                                                 return_line=node.body[-1].lineno,
                                                 registration_lines=sorted({e["blueprint_line"]
                                                                            for e in report["entries"]}))
                    return report
        bindings = _constructors(module)
        if not py._identifier(app) or app not in bindings or _receiver_changed(module, app):
            return _report([], {"unresolved_application"}, {})
        gaps = set()
        entries = _registrations(module, app, bindings[app], gaps)
        blueprints = _blueprints(module)
        links = _links(module, app, bindings[app], gaps)
        entries.extend(_linked(module, blueprints, links, gaps))
        sources = {module.source: module.digest}
        entries.extend(_imported(module, {k: v for k, v in links.items() if k not in blueprints}, sources, gaps))
        return _report(entries, gaps, sources)
    except _ERRORS:
        return _report([], {"invalid_or_limited_input"}, {})
