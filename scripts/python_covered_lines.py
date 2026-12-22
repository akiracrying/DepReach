"""Attribute coverage.py lines to a verified Python function without running it."""
import ast
import re
import warnings
from types import CodeType

from scripts import python_witness


_MAX_SOURCE = 256 * 1024
_MAX_LINES = 16_384
_MAX_NODES = 32_768
_MAX_FUNCTIONS = 2_048
_FIELDS = ("executed_lines", "missing_lines", "excluded_lines")
_UNSUPPORTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.comprehension,
                ast.Yield, ast.YieldFrom, ast.Await, ast.NamedExpr, ast.IfExp, ast.BoolOp)


class _Gap(Exception):
    def __init__(self, reason, status="unknown"):
        self.reason, self.status = reason, status


def _result(status, reason=None, lines=()):
    return {"status": status, "reason": reason, "first_line": min(lines, default=None), "lines_reported": len(lines)}


def _definition(tree, name, line):
    matches = []
    for count, item in enumerate(ast.walk(tree), 1):
        if count > _MAX_NODES:
            raise _Gap("source_limit")
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and item.name == name:
            matches.append(item)
        if ((isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)) and item.id == name)
                or (isinstance(item, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and item.name == name)
                or (isinstance(item, ast.MatchMapping) and item.rest == name)
                or (isinstance(item, ast.alias) and (item.asname or item.name.split(".")[0]) in ("*", name))):
            raise _Gap("ambiguous_definition")
    if len(matches) > 1:
        raise _Gap("ambiguous_definition")
    if not matches or matches[0].lineno != line:
        raise _Gap("definition_mismatch")
    node = matches[0]
    if (node not in tree.body or not isinstance(node, ast.FunctionDef) or node.decorator_list
            or getattr(node, "type_params", None) or node.body[0].lineno <= line):
        raise _Gap("unsupported_function", "unsupported")
    return node


def _statements(node):
    """Keep distinct physical statements and exclude docstrings and subsidiary code objects."""
    parameters = {arg.arg for arg in ast.walk(node.args) if isinstance(arg, ast.arg)}
    for item in ast.walk(node):
        if (item is not node and isinstance(item, _UNSUPPORTED)
                or isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and item.func.id in parameters):
            raise _Gap("unsupported_function", "unsupported")
    lines = set()
    previous = node.lineno
    for index, statement in enumerate(node.body):
        if (statement.lineno <= previous
                or isinstance(statement, (ast.Return, ast.Raise)) and statement is not node.body[-1]):
            raise _Gap("ambiguous_body_line", "unsupported")
        previous = statement.end_lineno
        if (index == 0 and isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)
                and isinstance(statement.value.value, str)):
            continue
        if (statement.lineno != statement.end_lineno
                or not (isinstance(statement, (ast.Assign, ast.AugAssign, ast.Return, ast.Raise))
                        or isinstance(statement, ast.AnnAssign) and statement.value is not None
                        or isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call))):
            raise _Gap("unsupported_body", "unsupported")
        lines.add(statement.lineno)
    if not lines:
        raise _Gap("no_supported_body_lines", "unsupported")
    return lines


def _executable_lines(source, name, line):
    if type(source) is not bytes or not source:
        raise _Gap("invalid_source")
    if len(source) > _MAX_SOURCE:
        raise _Gap("source_limit")
    physical = source.replace(b"\r\n", b"\n").replace(b"\r", b"\n").removesuffix(b"\n").split(b"\n")
    if len(physical) > _MAX_LINES or any(len(row) > 4096 for row in physical):
        raise _Gap("source_limit")
    tree = python_witness._parse(source)
    node = _definition(tree, name, line)
    # A multiline header can share its last physical line with the first statement.
    first = node.body[0]
    if (not physical[line - 1].partition(b"#")[0].rstrip().endswith(b":")
            or physical[first.lineno - 1][:first.col_offset].strip()):
        raise _Gap("unsupported_function", "unsupported")
    lines = _statements(node)
    # Validate semantic syntax and reject statements dropped by the compiler.
    # Inspect line tables only. Never load a target module or invoke its bytecode.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        module = compile(tree, "<verified>", "exec", dont_inherit=True, optimize=0)
    codes = [obj for obj in module.co_consts if isinstance(obj, CodeType) and obj.co_name == name]
    if len(codes) != 1 or codes[0].co_firstlineno != line:
        raise _Gap("ambiguous_definition")
    compiled = {n for start, end, n in codes[0].co_lines() if start < end and n and n != line}
    outer = {n for start, end, n in module.co_lines() if start < end}
    if compiled != lines or line not in outer or lines & outer:
        raise _Gap("ambiguous_body_line", "unsupported")
    return lines, len(physical)


def _coverage(record, name, line, candidates, last):
    """Require a complete, nonoverlapping account of every candidate at both levels."""
    if type(record) is not dict or type(record.get("functions")) is not dict:
        raise _Gap("coverage_function_missing")
    functions = record["functions"]
    if len(functions) > _MAX_FUNCTIONS:
        raise _Gap("coverage_limit")
    if name not in functions:
        raise _Gap("coverage_function_missing")
    budget = 8 * _MAX_LINES

    def partitions(data):
        nonlocal budget
        result, seen = [], set()
        for field in _FIELDS:
            values = data.get(field)
            if type(values) is not list:
                raise _Gap("invalid_coverage_lines")
            budget -= len(values)
            if len(values) > _MAX_LINES or budget < 0:
                raise _Gap("coverage_limit")
            for value in values:
                if type(value) is not int or not 1 <= value <= last or value in seen:
                    raise _Gap("invalid_coverage_lines")
                seen.add(value)
            result.append(set(values))
        return result

    file_lines = partitions(record)
    function = functions[name]
    if type(function) is not dict or type(function.get("start_line")) is not int or function["start_line"] != line:
        raise _Gap("coverage_function_mismatch")
    body = partitions(function)
    if line in file_lines[2] or body[2]:
        raise _Gap("coverage_excluded")
    if (any(values - candidates for values in body)
            or any(values & candidates != selected for values, selected in zip(file_lines, body))
            or body[0] | body[1] != candidates):
        raise _Gap("inconsistent_coverage_lines")
    for key, other in functions.items():
        if key == name:
            continue
        if (type(key) is not str or len(key) > 512 or type(other) is not dict
                or name in key.split("@", 1)[0].split(".") or key and other.get("start_line") == line
                or any(values & candidates for values in partitions(other))):
            raise _Gap("ambiguous_coverage_function")
    return body[0]


def assess(source: bytes, function_name: str, definition_line: int, record: dict) -> dict:
    """Report only matching body lines. A miss is limited to this supplied run."""
    try:
        if (type(function_name) is not str or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,255}", function_name)
                or type(definition_line) is not int or definition_line < 1):
            raise _Gap("invalid_target")
        candidates, last = _executable_lines(source, function_name, definition_line)
        hits = _coverage(record, function_name, definition_line, candidates, last)
        return _result("body_line_reported" if hits else "not_observed", lines=hits)
    except _Gap as gap:
        return _result(gap.status, gap.reason)
    except python_witness._Gap as gap:
        if str(gap) == "unsupported_encoding":
            return _result("unsupported", "unsupported_encoding")
        if str(gap) == "syntax_tree_limit":
            return _result("unknown", "source_limit")
        return _result("unknown", "invalid_source")
    except (SyntaxError, ValueError, TypeError, RecursionError, OverflowError):
        return _result("unknown", "invalid_source")
