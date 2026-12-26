"""Find explicit synchronous Python call paths in captured bytes only.

The graph here intentionally excludes inferred types, descriptors, callback
dispatch and dynamic imports. Reaching a definition is a static candidate.
No runtime conditions, argument values or package installations are inferred.
"""
import ast
import builtins
import hashlib
import io
import keyword
import re
import sys
import tokenize
import warnings
from collections import deque
from dataclasses import dataclass, field

from scripts.python_graph import DYNAMIC, SourceSnapshot


_MAX_FILES = 3024
_MAX_BYTES = 48 * 1024 * 1024
_MAX_FILE = 2 * 1024 * 1024
_MAX_NODES = 250_000
_MAX_DEPTH = 24
_MAX_IMPORTS = 32
_MAX_CALLS = 32_768
_CODING = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_DYNAMIC = DYNAMIC | {"vars", "delattr", "compile"}


class _Gap(Exception):
    """A fixed diagnostic code, never a path, identifier or parser message."""


def _identifier(name):
    return name.isascii() and name.isidentifier() and not keyword.iskeyword(name)


@dataclass(frozen=True)
class _Import:
    module: str
    member: str | None = None


@dataclass
class _Scope:
    names: dict = field(default_factory=dict)
    loaded: set = field(default_factory=set)

    def bind(self, name, value=None):
        if name in self.names and self.names[name] != value:
            value = None
        self.names[name] = value

    def load(self, module):
        if len(module) > 256 or module.count(".") >= 32:
            raise _Gap("import_depth_limit")
        while module and module not in self.loaded:
            self.loaded.add(module)
            module = module.rpartition(".")[0]

    def imports(self, statement, package):
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                root = alias.name.split(".")[0]
                self.bind(alias.asname or root, _Import(alias.name if alias.asname else root))
                self.load(alias.name)
            return
        origin = statement.module or ""
        if statement.level:
            base = package.split(".") if package else []
            if statement.level > len(base):
                raise _Gap("invalid_relative_import")
            origin = ".".join(base[:len(base) + 1 - statement.level] + ([origin] if origin else []))
        for alias in statement.names:
            if alias.name == "*":
                raise _Gap("star_import")
            self.bind(alias.asname or alias.name, _Import(origin, alias.name))
        self.load(origin)


@dataclass
class _Module:
    name: str
    file: str
    purl: str | None
    digest: str
    package: str
    scope: _Scope = field(default_factory=_Scope)


@dataclass(eq=False)
class _Function:
    module: _Module
    node: ast.FunctionDef

    @property
    def symbol(self):
        return self.module.name + "." + self.node.name

    def identity(self):
        return {"relative_file": self.module.file, "purl": self.module.purl, "symbol": self.symbol,
                "module_source_sha256": self.module.digest}


def _write(scope, statement):
    targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
    for target in targets:
        if not isinstance(target, ast.Name):
            raise _Gap("unsupported_write")
        scope.bind(target.id)


def _main_guard(statement):
    if not isinstance(statement, ast.If) or statement.orelse:
        return False
    test = statement.test
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__"
            and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
            and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value == "__main__"
            and all(isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                    and isinstance(n.value.func, ast.Name) and n.value.func.id not in _DYNAMIC
                    and not n.value.args and not n.value.keywords for n in statement.body))


def _index(module, tree):
    scope = module.scope
    for statement in tree.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            scope.imports(statement, module.package)
        elif isinstance(statement, ast.FunctionDef):
            if (not _identifier(statement.name) or len(statement.name) + len(module.name) >= 256
                    or statement.decorator_list or any(isinstance(n, (ast.Yield, ast.YieldFrom))
                                                       for n in ast.walk(statement))):
                scope.bind(statement.name)
            else:
                scope.bind(statement.name, _Function(module, statement))
        elif isinstance(statement, (ast.ClassDef, ast.AsyncFunctionDef)):
            scope.bind(statement.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            _write(scope, statement)
            if any(isinstance(n, (ast.NamedExpr, ast.Call)) for n in ast.walk(statement)):
                raise _Gap("dynamic_module_binding")
        elif isinstance(statement, ast.Pass) or (isinstance(statement, ast.Expr)
                                                 and isinstance(statement.value, ast.Constant)):
            continue
        elif _main_guard(statement):
            continue  # Explicit roots, never infer an entry from the script guard.
        else:
            raise _Gap("unsupported_module_statement")
    # A helper can replace a global or mutate an imported object before a
    # different helper uses it. No execution order is inferred between them.
    for node in ast.walk(tree):
        if isinstance(node, ast.Global):
            for name in node.names:
                scope.bind(name)
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            base = node.value
            while isinstance(base, ast.Attribute):
                base = base.value
            if isinstance(base, ast.Name) and isinstance(scope.names.get(base.id), _Import):
                scope.bind(base.id)


def _body(function):
    """Resolve local bindings before any edge, including later lexical writes."""
    scope = _Scope()
    args = function.node.args
    if any(isinstance(n, ast.NamedExpr) for n in ast.walk(function.node)):
        raise _Gap("unsupported_expression")
    for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
        if arg:
            scope.bind(arg.arg)
    calls = []
    returned = False
    for statement in function.node.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            if calls:
                raise _Gap("late_local_import")
            scope.imports(statement, function.module.package)
            continue
        if isinstance(statement, (ast.Assign, ast.AnnAssign)):
            _write(scope, statement)
        elif not isinstance(statement, (ast.Expr, ast.Return, ast.Pass)):
            raise _Gap("unsupported_function_statement")
        if returned:
            continue
        returned = isinstance(statement, ast.Return)
        value = getattr(statement, "value", None)
        if value is None:
            continue
        for node in ast.walk(value):
            # A failed comparison short-circuits the remaining operands in a chain.
            if (isinstance(node, (ast.Lambda, ast.comprehension, ast.BoolOp, ast.IfExp))
                    or isinstance(node, ast.Compare) and len(node.ops) > 1):
                raise _Gap("unsupported_expression")
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in _DYNAMIC:
                    raise _Gap("dynamic_call")
                calls.append(node)
    return scope, sorted(calls, key=lambda n: (n.lineno, n.col_offset))


def _module_path(snapshot, path, first_party, source_layout):
    relative = path.relative_to(snapshot.root)
    parts = list(relative.with_suffix("").parts)
    if relative.suffix != ".py" or not parts or not all(_identifier(part) for part in parts):
        raise _Gap("unsupported_module_path")
    if first_party and snapshot.root_is_package:
        if not _identifier(snapshot.root.name):
            raise _Gap("unsupported_module_path")
        parts.insert(0, snapshot.root.name)
    elif first_party and len(parts) > 1 and parts[0] in source_layout:
        parts.pop(0)
    package = parts[-1] == "__init__"
    if package:
        parts.pop()
    name = ".".join(parts)
    if not name or len(name) > 256 or len(parts) > 32 or len(relative.as_posix()) > 512:
        raise _Gap("unsupported_module_path")
    return name, relative.as_posix(), name if package else name.rpartition(".")[0]


def _parse(raw):
    # Never look up a codec named by a scanned source file.
    for line in raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n", 2)[:2]:
        match = _CODING.match(line.removeprefix(b"\xef\xbb\xbf"))
        if match:
            encoding = match[1].lower().replace(b"_", b"-")
            if encoding not in {b"utf-8", b"utf8"} and not (encoding == b"ascii" and raw.isascii()):
                raise _Gap("unsupported_encoding")
    text = raw.decode("utf-8-sig")
    # Limit large, token-dense sources *before* allocating their syntax trees.
    if len(raw) > 128 * 1024:
        try:
            for i, _ in enumerate(tokenize.generate_tokens(io.StringIO(text).readline), 1):
                if i > _MAX_NODES:
                    raise _Gap("syntax_tree_limit")
        except tokenize.TokenError:
            raise _Gap("parse_error") from None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text, filename="<snapshot>")


class _Graph:
    def __init__(self):
        self.modules = {}
        self.prefixes = set()
        self.gaps = set()
        self.calls = 0

    def capture(self, app, wheels):
        # Index all origins before resolving anything. A second owner of a
        # namespace can mask even a differently named child of the first.
        if len(wheels) > 64 or len(app.files) + sum(len(w.files) for w in wheels.values()) > _MAX_FILES:
            raise _Gap("source_limit")
        if any(not isinstance(p, str) or not p.startswith("pkg:pypi/") or len(p) > 512 for p in wheels):
            raise _Gap("invalid_wheel_identity")
        total = nodes = 0
        owners, files, blocked = {}, {}, set()
        for purl, snapshot in [(None, app), *wheels.items()]:
            if purl is not None and snapshot.root_is_package:
                raise _Gap("invalid_wheel_root")
            layout = {key for key in ("src", "lib") if not any(
                path == snapshot.root / key / "__init__.py" for path, _ in snapshot.files)}
            for path, raw in snapshot.files:
                total += len(raw)
                if total > _MAX_BYTES or len(raw) > _MAX_FILE:
                    raise _Gap("source_limit")
                name, relative, package = _module_path(snapshot, path, purl is None, layout)
                root = name.split(".")[0]
                if owners.setdefault(root, purl) != purl or name in files or root in sys.stdlib_module_names:
                    self.gaps.add("duplicate_module")
                    blocked.add(root)
                    continue
                files[name] = (_Module(name, relative, purl, hashlib.sha256(raw).hexdigest(), package), raw)
        for name, (module, raw) in sorted(files.items()):
            parts = name.split(".")
            ancestors = [".".join(parts[:i]) for i in range(1, len(parts))]
            if name in blocked or blocked.intersection(ancestors):
                continue
            if any(parent in files and files[parent][0].package != parent for parent in ancestors):
                self.gaps.add("duplicate_module")
                continue
            parent, _, child = name.rpartition(".")
            if parent in self.modules:
                scope = self.modules[parent].scope
                if child in scope.names and scope.names[child] not in (_Import(parent, child), _Import(name)):
                    # The package explicitly binds the same name as a submodule.
                    # Without import order we cannot choose either interpretation.
                    scope.bind(child)
                    blocked.add(name)
                    self.gaps.add("ambiguous_import")
                    continue
            try:
                tree = _parse(raw)
                nodes += sum(1 for _ in ast.walk(tree))
                if nodes > _MAX_NODES:
                    raise _Gap("syntax_tree_limit")
                _index(module, tree)
            except _Gap as gap:
                if str(gap) == "syntax_tree_limit":
                    raise
                blocked.add(name)
                self.gaps.add(str(gap))
            except (SyntaxError, UnicodeError, ValueError, RecursionError, OverflowError):
                blocked.add(name)
                self.gaps.add("parse_error")
            else:
                self.modules[name] = module
                self.prefixes.update([*ancestors, name])

    def definition(self, name):
        module, _, member = name.rpartition(".")
        if module not in self.modules:
            return None
        value = self.modules[module].scope.names.get(member)
        if isinstance(value, _Function) and name not in self.prefixes:
            return value
        return None

    def resolve(self, function, local, call):
        node, attributes = call.func, []
        while isinstance(node, ast.Attribute):
            attributes.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            raise _Gap("dynamic_call")
        outer = function.module.scope
        names = local.names if node.id in local.names else outer.names
        if node.id not in names:
            if node.id in vars(builtins) and not attributes:
                return None
            raise _Gap("unresolved_call")
        value = names[node.id]
        for _ in range(_MAX_IMPORTS):
            if value is None:
                raise _Gap("shadowed_binding")
            if isinstance(value, _Function):
                if attributes or value.symbol in self.prefixes:
                    raise _Gap("unresolved_call")
                return value
            module = self.modules.get(value.module)
            if value.module not in self.prefixes or not (value.member or attributes):
                raise _Gap("unresolved_call")
            member = value.member or attributes.pop()
            child = value.module + "." + member
            exports = module.scope.names if module else {}
            exported_child = exports.get(member) == _Import(value.module, member)
            if member in exports and not exported_child:
                value = exports[member]
            elif "__getattr__" in exports:
                raise _Gap("dynamic_module_attributes")
            elif child in self.prefixes and (exported_child or value.member or child in local.loaded
                                             or child in outer.loaded or module and child in module.scope.loaded):
                value = _Import(child)
            else:
                raise _Gap("unresolved_call")
        raise _Gap("import_depth_limit")

    def edges(self, function):
        try:
            scope, calls = _body(function)
        except _Gap as gap:
            self.gaps.add(str(gap))
            return
        for call in calls:
            self.calls += 1
            if self.calls > _MAX_CALLS:
                raise _Gap("call_limit")
            try:
                target = self.resolve(function, scope, call)
            except _Gap as gap:
                self.gaps.add(str(gap))
            else:
                if target is not None:
                    yield target, call.lineno

    def search(self, entries, targets):
        pending, visited, wanted, found = deque(), set(), {}, {}
        for symbol in sorted(set(entries)):
            start = self.definition(symbol)
            if start is None or start.module.purl is not None:
                self.gaps.add("entrypoint_not_found")
                continue
            visited.add(start)
            pending.append((start, symbol, []))
        for key in targets:
            purl, relative, symbol, line = key
            end = self.definition(symbol)
            if (end is None or purl is None or end.module.purl != purl or end.module.file != relative
                    or type(line) is not int or end.node.lineno != line):
                self.gaps.add("target_not_found")
            else:
                wanted[end] = key
        while pending and wanted:
            caller, entry, steps = pending.popleft()
            for target, line in self.edges(caller):
                if target in visited:
                    continue
                if len(steps) >= _MAX_DEPTH:
                    self.gaps.add("path_depth_limit")
                    break
                visited.add(target)
                path = [*steps, {"caller": caller.identity(), "target": target.identity(), "line": line}]
                if target in wanted:
                    found[wanted.pop(target)] = [{"entry": entry, "steps": path}]
                pending.append((target, entry, path))
        return found


def analyze(app: SourceSnapshot, wheels: dict[str, SourceSnapshot], entries: list[str],
            targets: list[tuple[str, str, str, int]]) -> tuple[dict[tuple, list[dict]], list[str]]:
    """Return one shortest explicit call path per matched coordinate and bounded gaps."""
    graph = _Graph()
    try:
        if not entries:
            raise _Gap("entrypoint_not_found")
        if len(entries) > 32 or len(targets) > 512:
            raise _Gap("input_limit")
        graph.capture(app, wheels)
        found = graph.search(entries, targets)
    except _Gap as gap:
        graph.gaps.add(str(gap))
        found = {}
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        graph.gaps.add("invalid_snapshot")
        found = {}
    return found, sorted(graph.gaps)
