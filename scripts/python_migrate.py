"""Rename explicit calls in one captured Python wrapper. No imports of project code.

The caller binds the file digest, old/new distribution versions and migration
rule. This module checks syntax and bindings only, never runtime equivalence.
"""
import ast
import io
import keyword
import re
import tokenize
import unicodedata
import warnings


_BOM = b"\xef\xbb\xbf"
_COOKIE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_MAX_BYTES = 256 * 1024
_MAX_EDITS = 128


class _Reject(Exception):
    """Only fixed reason codes, never parser details or supplied identifiers."""


def _check(condition, reason):
    if not condition:
        raise _Reject(reason)


def _identifier(name):
    return (isinstance(name, str) and 0 < len(name) <= 128 and name.isascii()
            and name.isidentifier() and not keyword.iskeyword(name) and not name.startswith("__"))


def _parse(raw):
    _check(isinstance(raw, bytes) and 0 < len(raw) <= _MAX_BYTES and raw.count(b"\n") <= 16_384, "source_limit")
    source = raw.removeprefix(_BOM)
    # CPython 3.12 can raise SystemError while constructing a token after
    # a NUL-byte syntax error. Reject it before either parser sees it.
    _check(b"\x00" not in source, "invalid_python")
    _check(not re.search(rb"\r(?!\n)", source), "invalid_encoding")
    # Never resolve a codec from a scanned source's magic comment.
    for line in source.split(b"\n", 2)[:2]:
        match = _COOKIE.match(line)
        if match:
            codec = match[1].lower().replace(b"_", b"-")
            _check(codec in (b"utf-8", b"utf8") or codec == b"ascii" and raw.isascii(), "invalid_encoding")
    try:
        text = source.decode("utf-8")
    except UnicodeError:
        raise _Reject("invalid_encoding") from None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for i, token in enumerate(tokenize.generate_tokens(io.StringIO(text).readline), 1):
            _check(i <= 32_768, "source_limit")
            # The AST alone can conflate visually distinct bindings after NFKC.
            if token.type == tokenize.NAME:
                _check(token.string == unicodedata.normalize("NFKC", token.string), "invalid_source_span")
        tree = ast.parse(text, filename="<migration>")
    stack, count = [(tree, 0)], 0
    while stack:
        node, depth = stack.pop()
        count += 1
        _check(count <= 16_384 and depth <= 64, "source_limit")
        stack.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    return tree


def _expression(node, *, bound, protected, alias, api, selected, sites):
    """Consume the receiver only as the immediate callee of an explicit call."""
    pending = [node]
    while pending:
        value = pending.pop()
        if isinstance(value, ast.Name):
            _check(value.id not in protected, "module_escape")
            _check(value.id in bound, "unresolved_binding")
        elif isinstance(value, ast.Call):
            func = value.func
            _check(isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                   and func.value.id == alias and func.attr == api, "unsupported_expression")
            _check(selected, "api_outside_wrapper")
            keys = [k.arg for k in value.keywords]
            _check(None not in keys and len(set(keys)) == len(keys), "unsupported_expression")
            _check(len(sites) < _MAX_EDITS, "edit_limit")
            sites.append(func)
            pending.extend(value.args)
            pending.extend(k.value for k in value.keywords)
        elif isinstance(value, ast.Attribute):
            raise _Reject("module_escape")
        elif isinstance(value, (ast.Constant, ast.Load, ast.operator, ast.unaryop)):
            continue
        elif isinstance(value, (ast.Tuple, ast.List, ast.BinOp, ast.UnaryOp, ast.Subscript, ast.Slice)):
            pending.extend(ast.iter_child_nodes(value))
        else:
            raise _Reject("unsupported_expression")


def _assignment(stmt, protected):
    _check(len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name), "unsupported_statement")
    name = stmt.targets[0].id
    _check(name not in protected and not name.startswith("__"), "shadowed_binding")
    return name


def _function(fn, constants, protected, alias, api, wrapper, sites):
    args = fn.args
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    _check(not fn.decorator_list and not fn.returns and not getattr(fn, "type_params", None)
           and not args.defaults and not any(args.kw_defaults) and not args.vararg and not args.kwarg
           and not any(p.annotation for p in params), "unsupported_function")
    names = {p.arg for p in params}
    _check(len(names) == len(params) and not names.intersection(protected), "shadowed_binding")
    # Even a later assignment makes a name local throughout the function.
    assigned = {_assignment(s, protected) for s in fn.body if isinstance(s, ast.Assign)}
    bound = names | (constants - assigned)
    for i, stmt in enumerate(fn.body):
        if isinstance(stmt, ast.Pass):
            continue
        _check(isinstance(stmt, (ast.Assign, ast.Expr, ast.Return)), "unsupported_statement")
        if isinstance(stmt, ast.Return):
            _check(i == len(fn.body) - 1, "unsupported_statement")
        if stmt.value is not None:
            _expression(stmt.value, bound=bound, protected=protected, alias=alias, api=api,
                        selected=fn.name == wrapper, sites=sites)
        if isinstance(stmt, ast.Assign):
            bound.add(stmt.targets[0].id)


def _calls(tree, module, api, wrapper):
    imports = [s for s in tree.body if isinstance(s, (ast.Import, ast.ImportFrom))]
    _check(len(imports) == 1 and isinstance(imports[0], ast.Import) and len(imports[0].names) == 1,
           "unsupported_import")
    imported = imports[0].names[0]
    alias = imported.asname or imported.name
    _check(imported.name == module and _identifier(alias), "unsupported_import")
    protected = {alias, module, wrapper}
    _check(wrapper not in {alias, module}, "shadowed_binding")
    constants, functions, sites = set(), {}, []
    for stmt in tree.body:
        if stmt is imports[0] or isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant):
            name = _assignment(stmt, protected)
            _check(name not in functions and name not in constants, "shadowed_binding")
            constants.add(name)
        elif isinstance(stmt, ast.FunctionDef):
            _check(stmt.name not in functions and stmt.name not in constants
                   and stmt.name not in {alias, module} and not stmt.name.startswith("__"), "shadowed_binding")
            functions[stmt.name] = stmt
        else:
            raise _Reject("unsupported_module_statement")
    _check(wrapper in functions, "wrapper_not_found")
    for fn in functions.values():
        _function(fn, constants, protected, alias, api, wrapper, sites)
    _check(sites, "no_matching_call")
    return sites


def _spans(raw, sites, api):
    # AST offsets count UTF-8 bytes from the physical start of each decoded
    # line. Absolute offsets refer to the original bytes, including any BOM.
    starts = [len(_BOM) if raw.startswith(_BOM) else 0]
    starts.extend(m.end() for m in re.finditer(rb"\n", raw))
    spans = []
    for node in sites:
        line = node.end_lineno
        column = node.end_col_offset - len(api)
        _check(1 <= line <= len(starts) and column >= 0, "invalid_source_span")
        start = starts[line - 1] + column
        end = start + len(api)
        _check(raw[start:end] == api.encode("ascii"), "invalid_source_span")
        spans.append((line, column + 1, start, end))
    return sorted(spans)


def rename_calls(raw: bytes, *, module: str, old: str, new: str, wrapper: str) -> tuple[bytes, list[dict]]:
    """Return edited bytes and original positions or raise a redacted ValueError.

    Lines and UTF-8 byte columns start at one. File byte ranges are zero-based,
    end-exclusive. Both syntax trees must differ only in the selected names.
    """
    try:
        _check(all(_identifier(s) for s in (module, old, new, wrapper)) and old != new, "invalid_selector")
        tree = _parse(raw)
        sites = _calls(tree, module, old, wrapper)
        spans = _spans(raw, sites, old)
        chunks, edits, cursor = [], [], 0
        for line, column, start, end in spans:
            _check(cursor <= start, "invalid_source_span")
            chunks.extend((raw[cursor:start], new.encode("ascii")))
            edits.append({"line": line, "column": column, "start_byte": start, "end_byte": end,
                          "before": old, "after": new})
            cursor = end
        updated = b"".join([*chunks, raw[cursor:]])
        for site in sites:
            site.attr = new
        checked = _parse(updated)
        _check(ast.dump(checked) == ast.dump(tree), "rewrite_validation_failed")
        reparsed = _spans(updated, _calls(checked, module, new, wrapper), new)
        _check(len(reparsed) == len(spans), "rewrite_validation_failed")
        for i, (line, _, start, end) in enumerate(reparsed):
            shift = i * (len(new) - len(old))
            _check(line == spans[i][0] and start == spans[i][2] + shift and end == start + len(new),
                   "rewrite_validation_failed")
        return updated, edits
    except _Reject as exc:
        raise ValueError(str(exc)) from None
    except (SyntaxError, ValueError, tokenize.TokenError, OverflowError, RecursionError):
        raise ValueError("invalid_python") from None
