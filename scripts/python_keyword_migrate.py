"""Find authorized keyword labels without importing or evaluating the application."""
import ast
from copy import copy
import io
import tokenize

from scripts import python_migrate as syntax
from scripts.temporary_protection import _require


def _sites(raw, *, module, function, wrapper, old):
    _require(all(syntax._identifier(s) for s in (module, function, wrapper, old)))
    tree = syntax._parse(raw)
    scope = copy(tree)
    scope.body = []
    for stmt in tree.body:
        if isinstance(stmt, ast.FunctionDef) and stmt.name != wrapper:
            # Keep the module binding and signature checks but never edit another body.
            for node in ast.walk(stmt):
                _require(not isinstance(node, (ast.Global, ast.Nonlocal)))
                if isinstance(node, ast.Attribute):
                    _require(isinstance(node.ctx, ast.Load))
            stmt = copy(stmt)
            stmt.body = [ast.Pass()]
        scope.body.append(stmt)
    receivers = set(syntax._calls(scope, module, function, wrapper))
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and node.func in receivers]
    _require(1 <= len(calls) <= 128)
    source = raw.removeprefix(syntax._BOM)
    lines = source.decode("utf-8").split("\n")
    starts = [len(raw) - len(source)]
    starts.extend(i + 1 for i, byte in enumerate(raw) if byte == 10)
    tokens = {tok.start for tok in tokenize.generate_tokens(io.StringIO(source.decode("utf-8")).readline)
              if tok.type == tokenize.NAME and tok.string == old}
    sites = []
    for call in calls:
        _require(not call.args and all(k.arg is not None for k in call.keywords))
        label, = [k for k in call.keywords if k.arg == old]
        # A nested edit would invalidate the outer regression's expression fingerprint.
        _require(not any(isinstance(node, ast.Call) and node.func in receivers for node in ast.walk(label.value)))
        row, col = label.lineno, label.col_offset
        start = starts[row - 1] + col
        end = start + len(old)
        column = len(lines[row - 1].encode()[:col].decode())
        _require((row, column) in tokens and raw[start:end] == old.encode("ascii"))
        sites.append((start, end, label, call))
    return tree, sorted(sites)


def discover(raw, **selector):
    """Report one-based lines and zero-based, end-exclusive UTF-8 byte ranges."""
    try:
        _, sites = _sites(raw, **selector)
        return [dict(line=k.lineno, start_byte=a, end_byte=b) for a, b, k, _ in sites]
    except Exception:
        pass
    raise ValueError("Keyword selection withheld")


def rename(raw, *, new, **selector):
    """Return edited bytes and exact original offsets. Never unparse source."""
    try:
        _require(syntax._identifier(new) and new != selector["old"])
        tree, sites = _sites(raw, **selector)
        chunks, edits, cursor = [], [], 0
        for start, end, label, call in sites:
            _require(start >= cursor and all(k.arg != new for k in call.keywords))
            chunks.extend((raw[cursor:start], new.encode("ascii")))
            edits.append(dict(line=label.lineno, start_byte=start, end_byte=end, before=label.arg, after=new))
            label.arg = new
            cursor = end
        updated = b"".join([*chunks, raw[cursor:]])
        checked, verified = _sites(updated, **dict(selector, old=new))
        _require(len(verified) == len(edits) and ast.dump(checked) == ast.dump(tree))
        return updated, edits
    except Exception:
        pass
    raise ValueError("Keyword change withheld")
