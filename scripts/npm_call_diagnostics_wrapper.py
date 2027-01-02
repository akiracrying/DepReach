"""A narrow CommonJS entry to local wrapper observation, without execution."""
from pathlib import Path
import re

from scripts import auto_node


def _pair(name, raw):
    syntax = auto_node.parse_javascript(Path(name), raw)
    tree = syntax.tree.root_node
    if tree.has_error or not auto_node._bounded(tree):
        raise ValueError
    declaration, statement = tree.named_children
    if (declaration.type != "lexical_declaration" or declaration.children[0].type != "const"
            or statement.type != "expression_statement"):
        raise ValueError
    binding, = declaration.named_children
    name_node = binding.child_by_field_name("name")
    value = binding.child_by_field_name("value")
    if name_node.type != "identifier" or value.type != "call_expression":
        raise ValueError
    facts = syntax.facts()
    values = auto_node.ModuleValues(syntax, facts=facts)
    ir = values.ir()
    first, call = ir["calls"]
    if (not ir["complete"] or ir["dynamic_reasons"] or ir["cjs_export_issues"]
            or first["value"]["kind"] != "builtin" or first["start_byte"] != value.start_byte):
        raise ValueError
    return ir, call, statement.named_children[0]


def observe(entry, files, records, commonjs):
    """Only explicit relative files and one unconditional exported return."""
    try:
        if not entry or not re.fullmatch(r"(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+\.(?:cjs|js)", entry):
            return None
        ir, site, node = _pair(entry, files[entry])
        if (node.type != "call_expression" or node.start_byte != site["start_byte"]
                or site["value"]["kind"] != "binding"):
            return None
        binding = ir["bindings"][site["value"]["id"]]
        value = binding["value"]
        if (binding["written"] or binding["declaration_count"] != 1 or value["kind"] != "module"
                or value["mode"] != "require" or not re.fullmatch(r"\./[a-zA-Z0-9_-]+\.(?:cjs|js)", value["specifier"])):
            return None
        wrapper = (Path(entry).parent / value["specifier"]).as_posix()
        if wrapper == entry or any(
                not records[name]["parsed"] or "custom_resolution_unchecked" in records[name]["gaps"]
                or "module_format_unverified" in records[name]["gaps"]
                or (name.endswith(".js") and not commonjs) for name in (entry, wrapper)):
            return None
        ir, call, assignment = _pair(wrapper, files[wrapper])
        fn, = ir["functions"]
        if (assignment.type != "assignment_expression" or fn["generator"] or fn["async"]
                or ir["cjs_default"] != {"kind": "function", "symbol": fn["symbol"]}
                or call["owner"] != fn["symbol"] or not records[wrapper]["direct_refs"]):
            return None
        body = assignment.child_by_field_name("right").child_by_field_name("body")
        if body.type == "statement_block":
            ret, = body.named_children
            if ret.type != "return_statement":
                return None
            body, = ret.named_children
        if body.type != "call_expression" or body.start_byte != call["start_byte"]:
            return None
        return entry, site["line"], wrapper, call["line"]
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, ImportError, RuntimeError, RecursionError):
        return None
