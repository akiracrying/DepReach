"""Bounded Django URLconf inspection without executing application code."""
import ast

from scripts.fastapi_entries import _module_writes
from scripts.flask_entries import Module, _ERRORS, _LIMIT, _report, sibling


def _literal(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _patterns(module):
    if module.counts["urlpatterns"] != 1:
        raise ValueError
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Name) and node.id == "urlpatterns" and isinstance(node.ctx, ast.Load):
            raise ValueError
    for node in module.tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "urlpatterns"
                and isinstance(node.value, (ast.List, ast.Tuple))):
            return node.value.elts
    raise ValueError


def _function(module, name, before):
    for node in module.tree.body:
        if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == name and node.lineno < before and not node.decorator_list):
            return dict(module.identity(node), verb="UNSPECIFIED")
    raise ValueError


def _modified(module, name):
    seed = ast.Import(names=[ast.alias(name=name, asname=name)])
    return bool(_module_writes([(None, seed), (None, module.tree)], {name}))


def _base_modified(module):
    bases = {"django.views.View", "django.views.generic.base.View"}
    reflective = {"__base__", "__bases__", "__mro__", "mro"}
    callees = {node.func for node in ast.walk(module.tree) if isinstance(node, ast.Call)}
    for node in ast.walk(module.tree):
        # Reflective base access can expose the shared dispatch implementation
        # through a different class identity, including an alias in the URLconf.
        if node not in callees and (
                isinstance(node, ast.Name) and node.id == "getattr"
                or isinstance(node, ast.Attribute) and node.attr == "getattr"
                or isinstance(node, ast.alias) and node.name == "getattr"):
            return True
        if isinstance(node, ast.Attribute) and node.attr in reflective:
            return True
        if isinstance(node, ast.Call) and (
                isinstance(node.func, ast.Name) and node.func.id == "getattr"
                or isinstance(node.func, ast.Attribute) and node.func.attr == "getattr"):
            if len(node.args) < 2 or any(isinstance(arg, ast.Starred) for arg in node.args):
                return True
            key = node.args[1]
            if not isinstance(key, ast.Constant) or key.value in reflective:
                return True
        if isinstance(node, ast.ImportFrom) and not node.level:
            if any(f"{node.module}.{alias.name}" in bases and _modified(module, alias.asname or alias.name)
                   for alias in node.names):
                return True
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            if module.resolve(node.value) in bases or module.resolve(node) in bases:
                return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"setattr", "delattr"}:
            if node.args and module.resolve(node.args[0]) in bases:
                return True
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and module.resolve(node.value) in bases:
            return True
    return False


def _methods(module, call, gaps, sources, children):
    if (call.args or call.keywords or not isinstance(call.func, ast.Attribute)
            or call.func.attr != "as_view" or not isinstance(call.func.value, ast.Name)):
        raise ValueError
    urlconf = module
    receiver = call.func.value
    name = receiver.id
    before = call.lineno
    resolved = module.resolve(receiver)
    if resolved:
        owner, member = resolved.split(".")
        if (_modified(module, name) or not any(
                isinstance(node, ast.ImportFrom) and node.module == owner and not node.level
                and any(alias.name == member and (alias.asname or member) == name for alias in node.names)
                for node in module.tree.body)):
            raise ValueError
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Import) and any(a.name == owner for a in node.names):
                raise ValueError
            if (isinstance(node, ast.ImportFrom) and node.module == owner and
                    any(a.name == member and (a.asname or member) != name for a in node.names)):
                raise ValueError
        module = _child(module, owner, member, sources, children)
        name, before = member, float("inf")
    for cls in module.tree.body:
        if not isinstance(cls, ast.ClassDef) or cls.name != name or cls.lineno >= before:
            continue
        if cls.decorator_list or cls.keywords or len(cls.bases) != 1:
            gaps.add("unsupported_view_composition")
            raise ValueError
        base = cls.bases[0]
        if (module.resolve(base) not in {"django.views.View", "django.views.generic.base.View"}
                or _base_modified(module) or module is not urlconf and _base_modified(urlconf)):
            gaps.add("unresolved_view_base")
            raise ValueError
        if _modified(module, name):
            gaps.add("modified_view")
            raise ValueError
        identity = module.identity(cls)
        result = []
        modes = set()
        seen = set()
        for node in cls.body:
            if isinstance(node, ast.Pass) or isinstance(node, ast.Expr) and _literal(node.value):
                continue
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                raise ValueError
            if node.name in {"dispatch", "as_view", "setup", "__init__", "__getattribute__", "__new__",
                             "__getattr__", "__setattr__", "http_method_not_allowed"}:
                gaps.add("custom_dispatch")
                raise ValueError
            if node.name in seen or node.decorator_list:
                raise ValueError
            seen.add(node.name)
            if node.name in {"get", "post", "put", "patch", "delete", "head", "options", "trace"}:
                modes.add(isinstance(node, ast.AsyncFunctionDef))
                if len(node.args.posonlyargs) + len(node.args.args) < 2:
                    gaps.add("unsupported_method_signature")
                    continue
                result.append(dict(identity, function=identity["function"] + "." + node.name,
                                   is_async=isinstance(node, ast.AsyncFunctionDef),
                                   line=node.lineno, verb=node.name.upper()))
        if result:
            if len(modes) == 1:
                return result
            gaps.add("mixed_view_dispatch")
    raise ValueError


def _child(module, name, member, sources, children):
    writes = _module_writes([(module.name, module.tree)], {name})
    if (name, member) in writes or (name, None) in writes:
        raise ValueError
    if not children:
        child = sibling(module, name, "django")
        if child.source in sources:
            raise ValueError
        children[name] = child
        sources[child.source] = child.digest
    if name not in children:
        raise ValueError
    return children[name]


def _views(module, callback, sources, children, gaps):
    if isinstance(callback, ast.Call):
        return _methods(module, callback, gaps, sources, children)
    resolved = module.resolve(callback)
    if resolved:
        name, member = resolved.split(".")
        return [_function(_child(module, name, member, sources, children), member, float("inf"))]
    if isinstance(callback, ast.Name):
        return [_function(module, callback.id, callback.lineno)]
    raise ValueError


def _scan(module, gaps, sources, *, ancestors=()):
    included = False
    entries = []
    children = {}
    patterns = _patterns(module)
    if len(patterns) > _LIMIT:
        gaps.add("registration_limit")
    for call in patterns[:_LIMIT]:
        if (not isinstance(call, ast.Call) or module.resolve(call.func) not in {"django.urls.path", "django.urls.re_path"}
                or len(call.args) != 2 or not _literal(call.args[0]) or len(call.keywords) > 1
                or any(k.arg != "name" or not _literal(k.value) for k in call.keywords)):
            gaps.add("unsupported_pattern")
            continue
        callback = call.args[1]
        if isinstance(callback, ast.Call) and module.resolve(callback.func) == "django.urls.include":
            try:
                if (included or ancestors or callback.keywords or len(callback.args) != 1
                        or not _literal(callback.args[0])):
                    raise ValueError
                included = True
                child = sibling(module, callback.args[0].value, "django", ancestors=ancestors)
                if child.source in sources:
                    raise ValueError
                sources[child.source] = child.digest
                nested = _scan(child, gaps, sources, ancestors=(module.name,))
                entries.extend(dict(row, include_line=call.lineno, root_urlconf=module.source) for row in nested)
            except _ERRORS:
                gaps.add("unresolved_include")
            continue
        try:
            views = _views(module, callback, sources, children, gaps)
            entries.extend(dict(view, registration_line=call.lineno, urlconf=module.source) for view in views)
        except _ERRORS:
            gaps.add("unresolved_view")
    return entries


def discover(root, source):
    try:
        module = Module(root, source, "django")
        sources = {module.source: module.digest}
        gaps = set()
        return _report(_scan(module, gaps, sources), gaps, sources)
    except _ERRORS:
        return _report([], {"invalid_urlconf"}, {})
