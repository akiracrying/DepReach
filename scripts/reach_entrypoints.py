"""Infer a single candidate entry point for an explicitly selected project.

A candidate seeds the existing static analyzer. Only that analyzer can attest
a modeled call path. This module never executes or imports application code.
"""
import ast
import json
import os
from pathlib import Path
import re
import stat

from packaging.version import Version

from scripts.discovery import check_path, redirected
from scripts.polyglot import _invalid_constant, _unique
from scripts.python_locks import tomllib, tool_configuration_only


_MAX_CONFIG = 256 * 1024
_COMMAND = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_DEVICE = re.compile(r"con|prn|aux|nul|com[0-9]|lpt[0-9]", re.I)
_NODE_DEFAULTS = ("index.js", "main.js", "main.cjs", "main.mjs")
_TYPED_DEFAULTS = tuple(f"{base}.{ext}" for base in ("index", "main")
                        for ext in ("ts", "cts", "mts", "js", "cjs", "mjs"))
_PY_DEFAULTS = ("main.py", "app.py", "src/main.py", "src/app.py")


class _Rejected(ValueError):
    """Fixed diagnostic codes only."""


def _root(path):
    path = Path(path).absolute()
    if ".." in path.parts or str(path).startswith(("\\\\", "//")):
        raise _Rejected("entrypoint_unsafe")
    check_path(path)
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise _Rejected("entrypoint_invalid")
    return path


def _file(path, limit):
    try:
        check_path(path)
        info = path.lstat()
    except FileNotFoundError:
        return None
    if redirected(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise _Rejected("entrypoint_unsafe")
    if info.st_size > limit:
        raise _Rejected("entrypoint_limit")
    return info


def _config(path):
    info = _file(path, _MAX_CONFIG)
    if info is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        current = os.fstat(stream.fileno())
        if not os.path.samestat(info, current) or current.st_nlink != 1:
            raise _Rejected("entrypoint_unsafe")
        raw = stream.read(info.st_size + 1)
        if len(raw) != info.st_size or os.fstat(stream.fileno()).st_mtime_ns != info.st_mtime_ns:
            raise _Rejected("entrypoint_unsafe")
    return raw.decode("utf-8-sig")


def _one(mapping):
    if not isinstance(mapping, dict) or not mapping:
        raise _Rejected("entrypoint_invalid")
    if len(mapping) != 1:
        raise _Rejected("entrypoint_ambiguous")
    name, value = next(iter(mapping.items()))
    if not _COMMAND.fullmatch(name) or not isinstance(value, str):
        raise _Rejected("entrypoint_invalid")
    return value


def _typed_entry(root, name, package):
    from scripts.node_reviewed import typescript_entry

    if not typescript_entry(name):
        raise _Rejected("entrypoint_unsupported")
    if not name.endswith(".ts"):
        return
    # A nested package shadows the outer module type even when it omits
    # its own type. Do not infer the format from syntax in the entry file.
    parent = (root / name).parent
    while parent != root:
        raw = _config(parent / "package.json")
        if raw is not None:
            package = json.loads(raw, object_pairs_hook=_unique, parse_constant=_invalid_constant)
            break
        parent = parent.parent
    if not isinstance(package, dict) or package.get("type") not in ("module", "commonjs"):
        raise _Rejected("entrypoint_unsupported")


def _npm(root, typescript):
    from scripts.node_entrypoints import validate_entry_files
    from scripts.node_resolution import MAX_SOURCE_FILE_BYTES

    raw = _config(root / "package.json")
    if raw is None:
        raise _Rejected("entrypoint_missing")
    data = json.loads(raw, object_pairs_hook=_unique, parse_constant=_invalid_constant)
    if not isinstance(data, dict) or not isinstance(data.get("scripts", {}), dict):
        raise _Rejected("entrypoint_invalid")
    if "type" in data and data["type"] not in ("module", "commonjs"):
        raise _Rejected("entrypoint_unsupported")
    if "exports" in data or "module" in data or "start" in data.get("scripts", {}):
        # Conditional exports, bundler fields and shell programs need an explicit selection.
        raise _Rejected("entrypoint_unsupported")
    choices = []
    if "main" in data:
        choices.append(data["main"])
    if "bin" in data:
        binary = data["bin"]
        choices.append(binary if isinstance(binary, str) else _one(binary))
    if not choices:
        defaults = _TYPED_DEFAULTS if typescript else _NODE_DEFAULTS
        choices = [name for name in defaults if _file(root / name, MAX_SOURCE_FILE_BYTES)]
    if not choices:
        raise _Rejected("entrypoint_missing")
    normalized = validate_entry_files(choices)
    if len(normalized) != 1:
        raise _Rejected("entrypoint_ambiguous")
    name, = normalized
    parts = name.split("/")
    if (len(parts) > 16 or (not typescript and not name.endswith((".js", ".cjs", ".mjs")))
            or any(not _COMMAND.fullmatch(part) or part.endswith(".")
                   or _DEVICE.fullmatch(part.split(".")[0]) or part.lower() in {"venv", "__pycache__"}
                   for part in parts)):
        raise _Rejected("entrypoint_unsupported")
    if typescript:
        _typed_entry(root, name, data)
    if not _file(root / name, MAX_SOURCE_FILE_BYTES):
        raise _Rejected("entrypoint_missing")
    if typescript and (root / name).resolve(strict=True).relative_to(root.resolve(strict=True)).parts != tuple(parts):
        raise _Rejected("entrypoint_unsafe")
    return normalized


def _script(data):
    from scripts.python_reviewed import validate_entries

    project = data.get("project")
    if (data.keys() != {"project"} or not isinstance(project, dict)
            or not project.keys() <= {"scripts", "name", "version"} or "scripts" not in project):
        raise _Rejected("entrypoint_unsupported")
    if "name" in project and not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?", project["name"]):
        raise _Rejected("entrypoint_invalid")
    if "version" in project:
        version = project["version"]
        if not isinstance(version, str) or len(version) > 128:
            raise _Rejected("entrypoint_invalid")
        Version(version)
    module, separator, function = _one(project["scripts"]).partition(":")
    if not separator or "." in function:
        raise _Rejected("entrypoint_unsupported")
    return validate_entries([module + "." + function])[0]


def script_only_project(root: Path) -> bool:
    """Identify a supplemental script declaration without ignoring package inputs."""
    try:
        raw = _config(_root(root) / "pyproject.toml")
        if raw is None:
            return False
        _script(tomllib.loads(raw))
        return True
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return False


def _python(root):
    from scripts import python_reviewed, python_witness

    if not _file(root / "requirements.txt", 32 * 1024 * 1024):
        raise _Rejected("entrypoint_missing")
    path = root / "pyproject.toml"
    raw = _config(path)
    symbol = source = None
    if raw is not None:
        data = tomllib.loads(raw)
        if set(data) != {"tool"} or not tool_configuration_only(path):
            symbol = _script(data)

    # Reuse the witness reader's bounded first-party snapshot and module index.
    # This catches collisions across source layouts and shadowed definitions.
    snapshot = python_reviewed._capture(root, None)
    if symbol is None:
        candidates = [p for p, _ in snapshot.files if p.relative_to(root).as_posix() in _PY_DEFAULTS]
        if not candidates:
            raise _Rejected("entrypoint_missing")
        if len(candidates) != 1:
            raise _Rejected("entrypoint_ambiguous")
        source, = candidates
        symbol = source.stem + ".main"
    graph = python_witness._Graph()
    graph.capture(snapshot, {})
    entry = graph.definition(symbol)
    if entry is None:
        raise _Rejected("entrypoint_unsupported")
    args = entry.node.args
    if len(args.posonlyargs) + len(args.args) > len(args.defaults) or None in args.kw_defaults:
        raise _Rejected("entrypoint_unsupported")
    if source is not None:
        if entry.module.file != source.relative_to(root).as_posix():
            raise _Rejected("entrypoint_ambiguous")
        tree = python_witness._parse(dict(snapshot.files)[source])
        # The index above only accepts simple script guards in module scope.
        guards = [node for node in tree.body if isinstance(node, ast.If)]
        if guards:
            if (len(guards) != 1 or not python_witness._main_guard(guards[0])
                    or guards[0].lineno <= entry.node.lineno):
                raise _Rejected("entrypoint_ambiguous")
            match guards[0].body:
                case [ast.Expr(value=ast.Call(func=ast.Name(id="main")))]:
                    pass
                case _:
                    raise _Rejected("entrypoint_ambiguous")
    return [symbol]


def discover(root: Path, ecosystem: str, *, typescript: str | None = None) -> list[str]:
    """Return one normalized first-party candidate or a path-free diagnostic."""
    try:
        if typescript is not None and (typescript != "node24-strip" or ecosystem != "npm"):
            raise _Rejected("entrypoint_unsupported")
        if ecosystem == "npm":
            return _npm(_root(root), typescript)
        if ecosystem == "pypi":
            from scripts.python_witness import _Gap
            try:
                return _python(_root(root))
            except _Gap:
                raise _Rejected("entrypoint_unsupported") from None
        raise _Rejected("entrypoint_unsupported")
    except _Rejected:
        raise
    except (OSError, RuntimeError, OverflowError, TypeError, ValueError, SyntaxError):
        raise ValueError("entrypoint_invalid") from None
