"""Review a direct Express handler call through one explicit sibling ESM import."""
from hashlib import sha256
from pathlib import PurePosixPath
import re

from scripts import express_entries as entries
from scripts import express_paths as paths
from scripts.javascript_syntax import _literal
from scripts.node_entrypoints import validate_entry_files
from scripts.reach_entrypoints import _file, _root


_LIMIT = "Static direct calls only. Module loading, runtime execution and exploitability are unverified."


def _unknown(reason):
    return dict(status="unknown", path=[], calls=[], routes=[], reasons=[reason],
                limitations=[_LIMIT], runtime_proven=False)


def _identity(root, source):
    info = _file(root / source, paths.MAX_BYTES)
    if info is None:
        raise ValueError
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _siblings(source, target_source):
    names = [source, target_source]
    if (any(not isinstance(s, str) or not s.isprintable() or s.startswith("./") for s in names)
            or source.casefold() == target_source.casefold()):
        return False
    validate_entry_files(names)
    left, right = map(PurePosixPath, names)
    return (left.parent == right.parent and left.suffix == right.suffix
            and left.suffix in {".js", ".mjs", ".ts", ".mts"}
            and all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part)
                    for path in (left, right) for part in path.parts))


def _import(bindings, specifier, target):
    raw = bindings.syntax.raw
    imports = []
    for node in bindings.syntax.tree.root_node.named_children:
        if node.type != "import_statement":
            continue
        module = _literal(node.child_by_field_name("source"), raw)
        if module == "express":
            continue
        if module != specifier or any(child.type == "type" for child in node.children):
            return None
        imports.append(node)
    if len(imports) != 1:
        return None
    statement = imports[0]
    parts = entries._children(statement)
    if len(parts) != 2 or parts[0].type != "import_clause":
        return None
    group = entries._children(parts[0])
    if len(group) != 1 or group[0].type != "named_imports":
        return None
    items = entries._children(group[0])
    if len(items) != 1 or items[0].type != "import_specifier":
        return None
    item = items[0]
    original = item.child_by_field_name("name")
    if entries._name(original, raw) != target or any(child.type == "type" for child in item.children):
        return None
    binding = item.child_by_field_name("alias") or original
    local = entries._name(binding, raw)
    if not paths._valid_name(local) or not entries._stable(bindings, local):
        return None
    declaration, = bindings.root.bindings[local]
    if declaration["kind"] != "import" or declaration["start_byte"] != binding.start_byte:
        return None
    return local, statement


def _export(bindings, target, offset):
    nodes = bindings.syntax.tree.root_node.named_children
    exports = [node for node in nodes if node.type == "export_statement"]
    if len(exports) != 1 or any(node.type == "import_statement" for node in nodes):
        return None
    statement = exports[0]
    function = paths._definitions(bindings).get(target)
    if (function is None or statement.child_by_field_name("declaration") != function
            or any(child.type == "default" for child in statement.children)
            or function.start_byte != offset):
        return None
    return function


def _trace(caller, sibling, app, handler, target, offset, helper):
    routes, gaps, functions = entries._discover(caller, app)
    selected = [row for row in routes if row["handler"] == handler]
    if gaps or not selected:
        return _unknown("unverified_registration")
    source, target_source = caller.syntax.file, sibling.syntax.file
    imported = _import(caller, "./" + PurePosixPath(target_source).name, target)
    if imported is None:
        return _unknown("unverified_import")
    local, statement = imported
    function = _export(sibling, target, offset)
    if function is None:
        return _unknown("unverified_export")
    owner, definition = handler, functions[handler]
    steps = []
    if helper is not None:
        intermediate = paths._definitions(caller).get(helper)
        if intermediate is None or helper == handler:
            return _unknown("unverified_helper")
        steps.append((owner, definition, helper, helper, source))
        owner, definition = helper, intermediate
    steps.append((owner, definition, local, target, target_source))

    budget = iter(range(paths.MAX_CALLS))
    path, calls = [], []
    for owner, definition, binding, callee, destination in steps:
        path.append(dict(source=source, name=owner, **paths._position(definition)))
        for call in paths._calls(definition):
            if next(budget, None) is None:
                return _unknown("call_limit")
            name, reason = paths._callee(caller, call)
            if not reason and name == binding:
                calls.append(dict(source=source, caller=owner, local=binding, callee=callee,
                                  target_source=destination, **paths._position(call)))
                break
        else:
            return _unknown("no_supported_direct_call")
    path.append(dict(source=target_source, name=target, **paths._position(function)))
    return dict(
        status="path_found", reasons=[], runtime_proven=False, limitations=[_LIMIT],
        routes=[dict(row, source=source) for row in selected], path=path, calls=calls,
        import_site=dict(source=source, local=local, exported=target, target_source=target_source,
                         **paths._position(statement)),
        source_sha256=caller.facts["source_sha256"], target_sha256=sibling.facts["source_sha256"],
    )


def review(root, *, source, app, handler, target_source, target, target_start_byte,
           source_sha256, target_sha256, helper=None):
    """Review a pinned export directly or through one explicitly named local helper."""
    try:
        if (not _siblings(source, target_source) or type(target_start_byte) is not int
                or not 0 <= target_start_byte < paths.MAX_BYTES
                or (helper is not None and not paths._valid_name(helper))
                or not all(paths._valid_name(name) for name in (app, handler, target))):
            return _unknown("invalid_selection")
        root = _root(root)
        names = (source, target_source)
        before = [_identity(root, name) for name in names]
        captures = [entries._capture(root, name, app) for name in names]
        for name, binding, identity, digest in zip(names, captures, before, (source_sha256, target_sha256)):
            if (binding.syntax.file != name or len(binding.syntax.raw) != identity[2]
                    or sha256(binding.syntax.raw).hexdigest() != digest):
                return _unknown("source_mismatch")
            error = paths._binding_error(binding)
            if error:
                return _unknown(error)
        result = _trace(*captures, app, handler, target, target_start_byte, helper)
        if before != [_identity(root, name) for name in names]:
            return _unknown("source_mismatch")
        return result
    except RecursionError:
        return _unknown("syntax_limit")
    except (RuntimeError, ImportError):
        return _unknown("parser_unavailable")
    except (OSError, ValueError, TypeError, LookupError, OverflowError):
        return _unknown("invalid_or_limited_input")
