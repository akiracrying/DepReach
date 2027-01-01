"""Discover direct Express route registrations in one local JS or TS file without running it."""
import argparse
import json
from collections import ChainMap, Counter
from pathlib import Path

from scripts import express_paths
from scripts.express_paths import trace_path, trace_paths
from scripts.javascript_bindings import JavaScriptBindings
from scripts.javascript_syntax import _identifier_text, _literal, parse_javascript
from scripts.node_entrypoints import validate_entry_files
from scripts.reach_entrypoints import _config, _root


_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
_LIMITATIONS = [
    "Static registration candidates only. Runtime dispatch and package identity are unverified.",
    "One file, direct app or mounted router methods and named handlers only. No call path or policy verdict.",
]


def _children(node):
    return [child for child in node.named_children if child.type != "comment"]


def _name(node, raw):
    if node is not None and node.type == "identifier":
        return _identifier_text(node, raw)


def _call(node):
    if (node is None or node.type != "call_expression" or node.child_by_field_name("optional_chain")
            or any(child.type == "?." for child in node.children)):
        return None, None
    args = node.child_by_field_name("arguments")
    if args is None or args.type != "arguments":
        return None, None
    return node.child_by_field_name("function"), _children(args)


def _check_tree(root):
    if root.has_error:
        raise ValueError
    remaining = 20_000
    stack = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        remaining -= 1
        if remaining < node.child_count or depth > 128:
            raise ValueError
        stack.extend((child, depth + 1) for child in node.children)


def _stable(bindings, name):
    return (len(bindings.root.bindings.get(name, ())) == 1 and name not in bindings.wrapper_writes
            and (id(bindings.root), name) not in bindings.annex_b_names)


def _require(node, bindings):
    raw = bindings.syntax.raw
    fn, args = _call(node)
    return (_name(fn, raw) == "require" and len(args) == 1 and _literal(args[0], raw) == "express"
            and not bindings.root.bindings.get("require") and "require" not in bindings.wrapper_writes
            and (id(bindings.root), "require") not in bindings.annex_b_names
            and not bindings.syntax.file.endswith((".mjs", ".mts")))


def _declarations(bindings, app):
    raw = bindings.syntax.raw
    factories, functions = {}, {}
    constructors, routers = {}, {}
    known_imports = True
    application = None
    for node in bindings.syntax.tree.root_node.named_children:
        if node.type == "export_statement":
            node = node.child_by_field_name("declaration")
            if node is None:
                continue
        if node.type == "function_declaration":
            functions[_name(node.child_by_field_name("name"), raw)] = node
        elif node.type == "import_statement":
            if (_literal(node.child_by_field_name("source"), raw) != "express"
                    or any(child.type == "type" for child in node.children)):
                continue
            for clause in _children(node):
                if clause.type == "import_clause":
                    for part in _children(clause):
                        if part.type == "identifier":
                            factories[_name(part, raw)] = part.start_byte
                        elif part.type == "named_imports":
                            for item in _children(part):
                                original = item.child_by_field_name("name")
                                if any(child.type == "type" for child in item.children):
                                    continue
                                if original is None:
                                    known_imports = False
                                    continue
                                local = item.child_by_field_name("alias") or original
                                # JS parses default as a keyword and TS as an identifier.
                                if (original.type == "default" or _name(original, raw) == "default"
                                        or _literal(original, raw) == "default"):
                                    factories[_name(local, raw)] = local.start_byte
                                elif _name(original, raw) == "Router":
                                    constructors[_name(local, raw)] = local.start_byte
                                else:
                                    known_imports = False
                        else:
                            # A namespace can expose the same factory through arbitrary aliases.
                            known_imports = False
        elif node.type == "lexical_declaration" and node.children[0].type == "const":
            for decl in _children(node):
                if decl.type != "variable_declarator":
                    continue
                name = _name(decl.child_by_field_name("name"), raw)
                value = decl.child_by_field_name("value")
                if name and value is not None and value.type == "arrow_function":
                    functions[name] = value
                    continue
                if name and _require(value, bindings):
                    factories[name] = decl.child_by_field_name("name").start_byte
                factory, args = _call(value)
                if not name or args != []:
                    continue
                alias = _name(factory, raw)
                if name == app:
                    if _require(factory, bindings) or (alias in factories and _stable(bindings, alias)):
                        application = decl
                elif alias in constructors and _stable(bindings, alias):
                    routers[name] = decl
                elif factory.type == "member_expression" and not factory.child_by_field_name("optional_chain"):
                    receiver = factory.child_by_field_name("object")
                    owner = _name(receiver, raw)
                    if (_identifier_text(factory.child_by_field_name("property"), raw) == "Router"
                            and (_require(receiver, bindings) or (owner in factories and _stable(bindings, owner)))):
                        routers[name] = decl
    verified_factories = {**factories, **constructors} if known_imports else None
    return application, functions, routers, verified_factories


def _member_call(node):
    member = node.parent
    if member.type != "member_expression" or member.child_by_field_name("object") != node:
        return None
    call = member.parent
    if call.type == "call_expression" and call.child_by_field_name("function") == member:
        return call
    return None


def _mounts(bindings, app, declaration, routers, factories, gaps):
    """Match literal mounts and reject escaped or modified router bindings before expansion."""
    raw = bindings.syntax.raw
    mounts, references, handled = {}, set(), set()
    for statement in bindings.syntax.tree.root_node.named_children:
        if statement.type != "expression_statement" or statement.start_byte < declaration.end_byte:
            continue
        call = _children(statement)[0]
        member, args = _call(call)
        if (member is None or member.type != "member_expression" or member.child_by_field_name("optional_chain")
                or _name(member.child_by_field_name("object"), raw) != app
                or _identifier_text(member.child_by_field_name("property"), raw) != "use"):
            continue
        handled.add(call.id)
        router = _name(args[1], raw) if len(args) == 2 else None
        if (router not in routers or len(router) > 128 or not _stable(bindings, router)
                or call.start_byte < routers[router].end_byte):
            gaps.add("unverified_router")
            continue
        references.add(args[1].id)
        prefix = _literal(args[0], raw)
        if (not prefix or len(prefix) > 512 or not prefix.startswith("/") or not prefix.isprintable()
                or any(c in prefix for c in ":*?+()[]{}#") or "//" in prefix):
            gaps.add("unsupported_mount")
            continue
        mounts.setdefault(router, []).append((prefix, call.start_point.row + 1))

    if not mounts:
        return mounts, handled
    if factories is None:
        gaps.add("ambiguous_router_factory")
        return {}, handled
    for node in bindings.nodes.values():
        inline = node.type == "call_expression" and _require(node, bindings)
        if inline:
            parent = node.parent
            if (parent.type == "variable_declarator" and parent.child_by_field_name("value") == node
                    and _name(parent.child_by_field_name("name"), raw) in factories):
                continue
            name = None
        elif node.type in {"identifier", "shorthand_property_identifier"}:
            name = _identifier_text(node, raw)
        else:
            continue
        if inline or name in factories:
            # Unknown references may expose the shared Router constructor to mutation.
            if not inline and node.start_byte == factories[name]:
                continue
            parent = node.parent
            if parent.type == "call_expression" and parent.child_by_field_name("function") == node:
                continue
            if _member_call(node) is not None:
                continue
            gaps.add("ambiguous_router_factory")
            return {}, handled
        if name not in mounts or node.id in references or node == routers[name].child_by_field_name("name"):
            continue
        if _member_call(node) is None:
            gaps.add("ambiguous_router")
            del mounts[name]
    return mounts, handled


def _registrations(bindings, app, declaration, functions, routers, factories):
    raw = bindings.syntax.raw
    entries, gaps, counts = [], set(), Counter()
    mounts, handled = _mounts(bindings, app, declaration, routers, factories, gaps)
    remaining = 512
    for node in bindings.nodes.values():
        if node.type == "shorthand_property_identifier" and _identifier_text(node, raw) == app:
            return [], {"unsupported_app_reference"}
        owner = _name(node, raw)
        if owner != app and owner not in mounts:
            continue
        binding = declaration if owner == app else routers[owner]
        if node == binding.child_by_field_name("name"):
            continue
        call = _member_call(node)
        if call is None:
            if owner == app:
                return [], {"unsupported_app_reference"}
            continue
        if call.id in handled:
            continue
        member = node.parent
        method = _identifier_text(member.child_by_field_name("property"), raw)
        if method == "listen":
            continue
        statement = call.parent
        if (statement.type != "expression_statement" or statement.parent.type != "program"
                or call.start_byte < binding.end_byte or method not in _METHODS
                or member.child_by_field_name("optional_chain")):
            gaps.add("unsupported_registration")
            continue
        _, args = _call(call)
        if not args:
            gaps.add("unsupported_callback")
            continue
        route = _literal(args[0], raw)
        if not route or not route.startswith("/") or len(route) > 512 or not route.isprintable():
            gaps.add("unsupported_route")
            continue
        handler = _name(args[1], raw) if len(args) == 2 else None
        problem = None
        if not handler or len(handler) > 128 or handler not in functions:
            problem = "unsupported_callback"
        elif (not _stable(bindings, handler)
              or (functions[handler].type == "arrow_function" and call.start_byte < functions[handler].end_byte)):
            problem = "ambiguous_handler"
        for prefix, mount_line in mounts.get(owner, [("", None)]):
            if not remaining:
                return [], {"registration_limit"}
            remaining -= 1
            expanded = prefix.rstrip("/") + route
            # A skipped callback can still compete with another registration.
            counts[method.upper(), expanded] += 1
            if problem:
                gaps.add(problem)
                continue
            row = dict(verb=method.upper(), route=expanded, handler=handler,
                       registration_line=call.start_point.row + 1,
                       definition_line=functions[handler].start_point.row + 1)
            if mount_line is not None:
                row.update(router=owner, router_line=binding.start_point.row + 1,
                           router_route=route, mount_prefix=prefix, mount_line=mount_line)
            entries.append(row)
    if any(count > 1 for count in counts.values()):
        gaps.add("ambiguous_route")
        entries = [row for row in entries if counts[row["verb"], row["route"]] == 1]
    return entries, gaps


def _capture(root, source, app):
    source, = validate_entry_files([source])
    if (not app or len(app) > 128 or not app.replace("$", "_").isidentifier()
            or Path(source).suffix not in {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}
            or source.endswith((".d.ts", ".d.mts", ".d.cts"))):
        raise ValueError
    text = _config(_root(root) / source)
    if text is None:
        raise ValueError
    syntax = parse_javascript(source, text.encode("utf-8"))
    _check_tree(syntax.tree.root_node)
    return JavaScriptBindings(syntax)


def _discover(bindings, app):
    if not bindings.complete or bindings.dynamic_reasons or not _stable(bindings, app):
        return [], {"ambiguous_binding"}, {}
    # TypeScript can introduce value bindings beyond ordinary JS declarations.
    if any(node.type in {"internal_module", "enum_declaration", "import_require_clause", "import_alias",
                         "ambient_declaration", "with_statement"} for node in bindings.nodes.values()):
        return [], {"unsupported_binding"}, {}
    for _, target in bindings.writes:
        if target is None or target.type not in {"identifier", "member_expression", "subscript_expression",
                                                "object_pattern", "array_pattern"}:
            return [], {"unsupported_write"}, {}
    declaration, functions, routers, factories = _declarations(bindings, app)
    if declaration is None:
        return [], {"unverified_app"}, {}
    entries, gaps = _registrations(bindings, app, declaration, functions, routers, factories)
    return entries, gaps, functions


def _trace_registered(bindings, functions, handlers, target, *, overview):
    """Allow a verified arrow only as a search root, keeping the helper subset unchanged."""
    offsets = {name: functions[name].start_byte for name in handlers}
    if not any(functions[name].type == "arrow_function" for name in offsets):
        if overview:
            return trace_paths(bindings, handlers=offsets, target=target)
        name, = offsets
        return {name: trace_path(bindings, handler=name, definition_start_byte=offsets[name], target=target)}

    error = express_paths._binding_error(bindings)
    if error:
        return {name: express_paths._unknown(error) for name in offsets}
    helpers = express_paths._definitions(bindings)
    budget = iter(range(express_paths.MAX_CALLS))
    limit = "overview_call_limit" if overview else "call_limit"
    sites, results = {}, {}
    for name, offset in offsets.items():
        if not express_paths._valid_name(name) or not express_paths._valid_name(target) or name == target:
            results[name] = express_paths._unknown("invalid_selection")
            continue
        definitions = helpers
        if functions[name].type == "arrow_function":
            definitions = ChainMap({name: functions[name]}, helpers)
        results[name] = express_paths._search(bindings, definitions, name, offset, target,
                                              express_paths.MAX_DEPTH, budget, sites, limit)
    return results


def _review(bindings, functions, entries, handler, target):
    routes = [row for row in entries if row["handler"] == handler]
    selection = dict(handler=handler if isinstance(handler, str) and len(handler) <= 128 else None,
                     target=target if isinstance(target, str) and len(target) <= 128 else None,
                     routes=routes)
    if not routes:
        return dict(selection, status="unknown", path=[], calls=[], reasons=["handler_not_discovered"],
                    runtime_proven=False)
    evidence = _trace_registered(bindings, functions, [handler], target, overview=False)[handler]
    return dict(selection, **evidence)


def discover(root, source, app, *, handler=None, target=None):
    """Return bounded file-relative evidence with one-based source lines."""
    if handler is not None and target is None:
        raise ValueError("Select both a handler and a target")
    bindings, functions = None, {}
    try:
        bindings = _capture(root, source, app)
        entries, gaps, functions = _discover(bindings, app)
    except RecursionError:
        entries, gaps = [], {"syntax_limit"}
    except RuntimeError:
        entries, gaps = [], {"parser_unavailable"}
    except (OSError, ValueError, TypeError, OverflowError):
        entries, gaps = [], {"invalid_or_limited_input"}
    if not entries:
        gaps = gaps or {"no_supported_routes"}
    status = ("partial" if gaps else "candidates") if entries else "unknown"
    report = dict(status=status, entries=entries, reasons=sorted(gaps), limitations=_LIMITATIONS.copy(),
                  runtime_proven=False)
    if target is not None:
        report["limitations"][-1] = "Same-file direct calls only. A path does not establish runtime impact."
    if handler is not None:
        report["path_review"] = _review(bindings, functions, entries, handler, target)
    elif target is not None:
        grouped = {}
        for row in entries:
            grouped.setdefault(row["handler"], []).append(row)
        paths = _trace_registered(bindings, functions, grouped, target, overview=True) if grouped else {}
        label = target if isinstance(target, str) and len(target) <= 128 else None
        report["handler_reviews"] = [
            dict(handler=name, target=label, routes=routes, **paths[name]) for name, routes in grouped.items()
        ]
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path)
    parser.add_argument("--source", required=True, action="append", help="Project-relative JS or TS file")
    parser.add_argument("--app", required=True, action="append", help="Top-level Express application name")
    parser.add_argument("--handler", action="append", default=[], help="Registered function to review")
    parser.add_argument("--target", action="append", default=[], help="Distinct named function in the same file")
    args = parser.parse_args(argv)
    if len(args.source) != 1 or len(args.app) != 1:
        parser.error("Select exactly one source file and one app binding")
    if len(args.handler) != len(args.target) or len(args.handler) > 1:
        parser.error("Supply exactly one --handler and one --target together")
    report = discover(args.root, args.source[0], args.app[0],
                      handler=args.handler[0] if args.handler else None,
                      target=args.target[0] if args.target else None)
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    if args.handler and report["path_review"]["status"] != "path_found":
        return 3
    return 0 if report["status"] == "candidates" else 3


if __name__ == "__main__":
    raise SystemExit(main())
