"""Discover direct Express route registrations in one local JS or TS file without running it."""
import argparse
import json
from collections import Counter
from pathlib import Path

from scripts.express_paths import trace_path, trace_paths
from scripts.javascript_bindings import JavaScriptBindings
from scripts.javascript_syntax import _identifier_text, _literal, parse_javascript
from scripts.node_entrypoints import validate_entry_files
from scripts.reach_entrypoints import _config, _root


_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
_LIMITATIONS = [
    "Static registration candidates only. Runtime dispatch and package identity are unverified.",
    "One file, direct app methods and named function declarations only. No call path or policy verdict.",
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
    factories, functions = set(), {}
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
                    factories.update(_name(part, raw) for part in _children(clause) if part.type == "identifier")
        elif node.type == "lexical_declaration" and node.children[0].type == "const":
            for decl in _children(node):
                if decl.type != "variable_declarator":
                    continue
                name = _name(decl.child_by_field_name("name"), raw)
                value = decl.child_by_field_name("value")
                if name and _require(value, bindings):
                    factories.add(name)
                if name == app:
                    factory, args = _call(value)
                    alias = _name(factory, raw)
                    if args == [] and (_require(factory, bindings)
                                       or (alias in factories and _stable(bindings, alias))):
                        application = decl
    return application, functions


def _registrations(bindings, app, declaration, functions):
    raw = bindings.syntax.raw
    entries, gaps, counts = [], set(), Counter()
    name = declaration.child_by_field_name("name")
    for node in bindings.nodes.values():
        if node.type == "shorthand_property_identifier" and _identifier_text(node, raw) == app:
            return [], {"unsupported_app_reference"}
        if _name(node, raw) != app or node == name:
            continue
        member = node.parent
        if member.type != "member_expression" or member.child_by_field_name("object") != node:
            return [], {"unsupported_app_reference"}
        call = member.parent
        if call.type != "call_expression" or call.child_by_field_name("function") != member:
            return [], {"unsupported_app_reference"}
        method = _identifier_text(member.child_by_field_name("property"), raw)
        if method == "listen":
            continue
        statement = call.parent
        if (statement.type != "expression_statement" or statement.parent.type != "program"
                or call.start_byte < declaration.end_byte or method not in _METHODS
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
        # A skipped callback can still compete with another registration.
        counts[method.upper(), route] += 1
        if len(args) != 2:
            gaps.add("unsupported_callback")
            continue
        handler = _name(args[1], raw)
        if not handler or len(handler) > 128 or handler not in functions:
            gaps.add("unsupported_callback")
            continue
        if not _stable(bindings, handler):
            gaps.add("ambiguous_handler")
            continue
        if len(entries) >= 512:
            return [], {"registration_limit"}
        entries.append(dict(verb=method.upper(), route=route, handler=handler,
                            registration_line=call.start_point.row + 1,
                            definition_line=functions[handler].start_point.row + 1))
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
    declaration, functions = _declarations(bindings, app)
    if declaration is None:
        return [], {"unverified_app"}, {}
    entries, gaps = _registrations(bindings, app, declaration, functions)
    return entries, gaps, functions


def _review(bindings, functions, entries, handler, target):
    routes = [row for row in entries if row["handler"] == handler]
    selection = dict(handler=handler if isinstance(handler, str) and len(handler) <= 128 else None,
                     target=target if isinstance(target, str) and len(target) <= 128 else None,
                     routes=routes)
    if not routes:
        return dict(selection, status="unknown", path=[], calls=[], reasons=["handler_not_discovered"],
                    runtime_proven=False)
    # Registration already checked uniqueness. Keep the exact declaration node,
    # including when two declarations start on the same line.
    definition = functions[handler]
    evidence = trace_path(bindings, handler=handler, definition_start_byte=definition.start_byte, target=target)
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
        offsets = {name: functions[name].start_byte for name in grouped}
        paths = trace_paths(bindings, handlers=offsets, target=target) if offsets else {}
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
