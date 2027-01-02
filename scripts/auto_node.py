"""Find syntactic calls through explicit npm imports in captured application bytes.

These are API usage hints. A call inside an unused function is still a call
site. The lock, runtime loader and advisory target are separate evidence.
"""
from pathlib import Path
import re

from scripts.javascript_syntax import EXTENSIONS, parse_javascript
from scripts.javascript_values import ModuleValues
from scripts.node_resolution import BUILTINS
from scripts.npm_inventory import NAME
from scripts.typescript_strip import project


_LIMIT = 256
_SEGMENT = re.compile(r"[A-Za-z0-9_~-][A-Za-z0-9_.~-]*")


def _package(specifier):
    if not specifier or len(specifier) > 256:
        return None
    parts = specifier.split("/")
    count = 2 if specifier.startswith("@") else 1
    name = "/".join(parts[:count])
    if not NAME.fullmatch(name) or name in BUILTINS:
        return None
    if any(not _SEGMENT.fullmatch(part) or part.lower() == "node_modules"
           for part in specifier.removeprefix("@").split("/")):
        return None
    return name


def _target(value, bindings, *, mutation=False):
    """Follow lexical bindings and literal properties only, including destructuring."""
    properties = []
    for _ in range(16):
        kind = value["kind"]
        if kind == "module":
            specifier = value["specifier"]
            package = _package(specifier)
            if not package or (not mutation and value["mode"] == "import" and not properties):
                return None
            symbol = ".".join([specifier, *reversed(properties)])
            return (package, symbol) if len(symbol) <= 512 else None
        if kind == "property":
            name = value["name"]
            if not name or len(name) > 128 or not name.replace("$", "_").isidentifier():
                return None
            properties.append(name)
            value = value["base"]
        elif kind == "binding":
            item = bindings[value["id"]]
            if (item["declaration_count"] != 1 or item["written"] or item["ready_after"] > value["at_byte"]
                    or (not mutation and item["object_mutated"] and properties)):
                return None
            value = item["value"]
        else:
            return None
    return None


class _CallValues(ModuleValues):
    """Retain the exact call behind each opaque result, even inside an object."""

    def __init__(self, syntax, *, facts):
        self.wrappers = {}
        super().__init__(syntax, facts=facts)

    def expr(self, node, depth=0):
        value = super().expr(node, depth)
        if node and node.type == "call_expression" and value.get("reason") == "returned_value_flow_not_modeled":
            # Hold a reference so that a later expression cannot reuse this id.
            self.wrappers[id(value)] = (value, node)
        return value


def _wrapper_call(node, *, require_member=False):
    while node:
        if node.type == "parenthesized_expression":
            node, = (child for child in node.named_children if child.type != "comment")
        elif node.type in {"member_expression", "subscript_expression"}:
            require_member = False
            node = node.child_by_field_name("object")
        else:
            return node if node.type == "call_expression" and not require_member else None
    return None


def _wrapper_inputs(call, values, visited):
    """A shallow wrapper can expose its arguments, including values returned by getters.

    The returned field is opaque. A write can therefore withhold hints for
    other imports in the same wrapper, even when only one field was changed.
    """
    args = call.child_by_field_name("arguments")
    stack = [args] if args else []
    while stack:
        node = stack.pop()
        if node.id in visited:
            continue
        visited.add(node.id)
        if node.type in {"identifier", "shorthand_property_identifier", "call_expression"}:
            value = values.expr(node)
            if value["kind"] in {"binding", "module"}:
                yield value
        stack.extend(node.named_children)


def _mutated_packages(ir, values):
    pending = list(ir["mutations"])
    visited = set()
    # A property passed to a callee can be mutated without a local assignment.
    for node in values.lexical.nodes.values():
        if node.type == "arguments":
            for arg in node.named_children:
                if call := _wrapper_call(arg, require_member=True):
                    pending.extend(_wrapper_inputs(call, values, visited))
    # The value graph does not retain array elements or late member stores.
    # Include package objects escaping through those containers in mutation review.
    if pending:
        for node in values.lexical.nodes.values():
            if node.type in {"array", "spread_element"}:
                pending.extend(values.expr(child) for child in node.named_children)
            elif node.type == "object" and any(c.type == "spread_element" for c in node.named_children):
                # A spread can make the whole literal opaque, including adjacent fields.
                for field in node.named_children:
                    if field.type == "shorthand_property_identifier":
                        pending.append(values.expr(field))
                    elif field.type == "pair":
                        pending.append(values.expr(field.child_by_field_name("value")))
            elif node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                if left and left.type in {"member_expression", "subscript_expression"}:
                    pending.append(values.expr(node.child_by_field_name("right")))
                    if call := _wrapper_call(left):
                        pending.extend(_wrapper_inputs(call, values, visited))
    changed, seen = set(), {}
    remaining = 32000
    while pending:
        remaining -= 1
        if remaining < 0:
            raise ValueError("Mutation analysis limit")
        value = pending.pop()
        if id(value) in seen:
            continue
        # Retain dynamically lowered inputs so their identities cannot be reused.
        seen[id(value)] = value
        if id(value) in values.wrappers:
            pending.extend(_wrapper_inputs(values.wrappers[id(value)][1], values, visited))
        if value["kind"] == "object":
            pending.extend(ir["objects"][value["id"]].values())
        elif value["kind"] == "binding":
            pending.append(ir["bindings"][value["id"]]["value"])
        elif value["kind"] == "property":
            pending.append(value["base"])
        elif value["kind"] == "module":
            changed.add(_package(value["specifier"]))
    return changed


def _bounded(root):
    # Bound lowering work before collecting scope facts. Destructuring can
    # otherwise lower a large initializer once per name in the pattern.
    stack = [(root, 0)]
    remaining = 32_000
    while stack:
        node, depth = stack.pop()
        remaining -= 1
        if remaining < 0 or depth > 96:
            return False
        if node.type == "variable_declarator":
            pattern = node.child_by_field_name("name")
            if pattern is not None and pattern.descendant_count > 128:
                return False
        stack.extend((child, depth + 1) for child in node.named_children)
    return True


def _calls(file, raw, gaps, *, imports=None, detect_commonjs=False, categories=None):
    path = Path(file)
    if path.suffix not in EXTENSIONS or file.lower().endswith((".d.ts", ".d.mts", ".d.cts")):
        return
    if path.suffix in {".ts", ".cts"} and b"require" in raw:
        # A wrapper binding needs a verified JS projection. Plain TS syntax
        # still provides ESM import sites when erasure cannot be established.
        try:
            syntax = project(path, raw)
        except ValueError:
            gaps.add("node_projection_unsupported")
            syntax = parse_javascript(path, raw)
    else:
        syntax = parse_javascript(path, raw)
    if syntax.tree is None or syntax.tree.root_node.has_error:
        gaps.add("node_source_invalid")
        return
    if not _bounded(syntax.tree.root_node):
        gaps.add("node_syntax_limit")
        return
    facts = syntax.facts()
    if not facts["parse_complete"]:
        gaps.add("node_source_invalid")
        return
    if any(ref["kind"] == "dynamic_import" or not ref.get("specifier") for ref in facts["imports"]):
        gaps.add("node_dynamic_import")
    values = _CallValues(syntax, facts=facts)
    if (not values.complete or values.lexical.dynamic_reasons
            or (path.suffix in {".cjs", ".cts"} and values.lexical.esm_syntax)
            or any(node.type in {"enum_declaration", "internal_module", "import_require_clause",
                                 "import_alias", "ambient_declaration", "with_statement",
                                 "abstract_class_declaration", "object_assignment_pattern"}
                   for node in values.lexical.nodes.values())):
        gaps.add("node_binding_ambiguous")
        return
    # A module can be required more than once. Reject projections through
    # any alias of a potentially modified namespace in this source file.
    if imports is not None:
        cjs = path.suffix == ".cjs"
        if detect_commonjs and path.suffix == ".js":
            cjs = values.lexical.module_profile("javascript_auto")[0] == "commonjs"
            if not cjs:
                gaps.add("module_format_unverified")
        for ref in facts["imports"]:
            name = _package(ref.get("specifier"))
            verified = (ref["kind"] == "esm" and not ref.get("type_only") and path.suffix == ".mjs"
                        or ref["kind"] == "commonjs_candidate" and cjs
                        and values.lexical.commonjs_reference(ref, "commonjs")["status"] == "verified_commonjs_wrapper")
            if categories is not None:
                spec = ref.get("specifier") or ""
                if spec.startswith("node:") or spec.split("/")[0] in BUILTINS:
                    categories["builtin"] += 1
                    continue
                if spec.startswith((".", "/")) or ref.get("type_only"):
                    categories["excluded"] += 1
                    continue
                if spec.startswith("#"):
                    categories["alternate"] += 1
                    continue
            imports.append(name if verified else None)
    ir = values.ir()
    changed = _mutated_packages(ir, values)
    for call in ir["calls"]:
        if call["value"]["kind"] == "builtin":
            continue
        target = _target(call["value"], ir["bindings"])
        if (not target or target[0] in changed
                or (path.suffix in {".mjs", ".mts"} and not values.lexical.esm_syntax)):
            gaps.add("node_call_unresolved")
            continue
        yield {"package": target[0], "symbol": target[1], "file": file, "line": call["line"]}


def source_order(files):
    """Give smaller files the first opportunity within the shared call limit."""
    return sorted(files, key=lambda file: (len(files[file]), file))


def analyze(files: dict[str, bytes]) -> tuple[list[dict], list[str]]:
    """Return bounded application call sites and path-free coverage gaps."""
    calls = []
    gaps = set()
    for file in source_order(files):
        try:
            for call in _calls(file, files[file], gaps):
                if len(calls) >= _LIMIT:
                    return sorted(calls, key=lambda c: c["file"]), sorted(gaps | {"node_call_limit"})
                calls.append(call)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
            gaps.add("node_source_invalid")
        except (RuntimeError, ImportError):
            gaps.add("node_parser_unavailable")
            break
    return sorted(calls, key=lambda c: c["file"]), sorted(gaps)
