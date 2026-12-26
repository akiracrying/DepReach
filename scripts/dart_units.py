"""Verify approved Dart function and invocation offsets against bounded source snapshots."""
import re

from scripts import dart_tokens, pub_lock
from scripts.build_calls import require
from scripts.dart_tokens import space as _space
from scripts.review_catalog import _SHA, _exact, _text


_URI = re.compile(r"(?:bin|lib|package:([a-z_][a-z0-9_]{0,255}))(?:/[a-zA-Z0-9_]+)+\.dart")
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_GAPS = {"dart_dynamic_dispatch", "dart_unresolved_call", "dart_unsupported_body", "dart_unselected_source"}
_LIMIT = 2 << 20


def location(data):
    require(_exact(data, {"uri", "offset"}) and _text(data["uri"], 512, _URI)
            and type(data["offset"]) is int and 0 <= data["offset"] < _LIMIT)
    return data["uri"], data["offset"]


def _token(text, pos, token):
    require(text.startswith(token, pos))
    return _space(text, pos + len(token))


def _signature(text, pos, symbol):
    require(pos == 0 or not (text[pos - 1].isalnum() or text[pos - 1] in "_$"))
    end = _token(text, pos, symbol)
    return _token(text, _token(text, end, "("), ")")


def _body(text, pos, row, uri, symbols, local, imported):
    """Recheck the captured straight-line prefix. The analyzer supplies binding and dispatch."""
    calls = row["calls"]
    if not calls and row["gaps"]:
        require(text.startswith(("=>", "{", "async", "sync"), pos))
        return pos
    arrow = text.startswith("=>", pos)
    if arrow:
        require(len(calls) == 1 and not row["gaps"])
    pos = _token(text, pos, "=>" if arrow else "{")
    for call in calls:
        require(_exact(call, {"offset", "target"}) and type(call["offset"]) is int)
        target = location(call["target"])
        require(target in symbols)
        symbol = symbols[target]
        prefix = None
        if pos != call["offset"]:
            receiver = _SYMBOL.match(text, pos)
            require(receiver and len(receiver[0]) <= 256)
            prefix = receiver[0]
            pos = _token(text, _space(text, receiver.end()), ".")
        if target[0] == uri:
            require(prefix is None)
        else:
            require((prefix or symbol not in local) and imported.get((prefix, symbol)) == target[0])
        require(pos == call["offset"])
        pos = _token(text, _signature(text, pos, symbol), ";")
    if not arrow and not row["gaps"]:
        pos = _token(text, pos, "}")
    return pos


def _index(units, entry):
    require(type(units) is list and 1 <= len(units) <= 512)
    symbols, sources, folded = {}, set(), set()
    remaining = 100_000
    for unit in units:
        require(_exact(unit, {"uri", "purl", "sha256", "functions"}))
        uri, purl, digest = unit["uri"], unit["purl"], unit["sha256"]
        require(_text(uri, 512, _URI) and uri.lower() not in folded and _text(digest, 64, _SHA))
        folded.add(uri.lower())
        name = _URI.fullmatch(uri)[1]
        if name:
            require(_text(purl, 1024) and purl.startswith(f"pkg:pub/{name}@"))
        else:
            require(purl is None and (uri == entry[0] or uri.startswith("lib/")))
        require((purl, digest) not in sources)
        sources.add((purl, digest))
        functions, seen = unit["functions"], set()
        require(type(functions) is list and len(functions) <= 20_000 and len(symbols) + len(functions) <= 50_000)
        for row in functions:
            require(_exact(row, {"symbol", "offset", "calls", "gaps"}))
            symbol, gaps = row["symbol"], row["gaps"]
            require(_text(symbol, 256, _SYMBOL) and symbol not in pub_lock._RESERVED and symbol not in seen
                    and type(row["offset"]) is int and 0 <= row["offset"] < _LIMIT
                    and type(row["calls"]) is list and len(row["calls"]) <= remaining
                    and type(gaps) is list and len(gaps) <= len(_GAPS)
                    and all(type(g) is str and g in _GAPS for g in gaps) and gaps == sorted(set(gaps)))
            remaining -= len(row["calls"])
            seen.add(symbol)
            key = uri, row["offset"]
            require(key not in symbols)
            symbols[key] = symbol
    require(entry[0].startswith("bin/") and units[0]["uri"] == entry[0] and symbols.get(entry) == "main")
    return symbols


def read(inputs, sources, units, entry, app):
    require(_text(app, 256, pub_lock._NAME))
    symbols = _index(units, entry)
    names = {u["uri"]: {row["symbol"] for row in u["functions"]} for u in units}
    binding_budget = 200_000
    functions, packages, snapshots = {}, {}, {}
    deferred = set()
    remaining = 32 << 20
    for unit in units:
        uri, digest = unit["uri"], unit["sha256"]
        packages[uri] = unit["purl"]
        if digest not in snapshots:
            raw, actual = inputs.capture(sources / (digest + ".dart"), _LIMIT)
            require(raw and actual == digest and not raw.startswith(b"\xef\xbb\xbf")
                    and b"\0" not in raw and not re.search(rb"\r(?!\n)", raw))
            snapshots[digest] = raw
        raw = snapshots[digest]
        remaining -= len(raw)
        require(remaining >= 0)
        # Preserve CRLF and count each supplementary scalar as two Dart code units.
        text = re.sub(r"[\U00010000-\U0010ffff]", "\ufffd\ufffd", raw.decode("utf-8"))
        imported, binding_budget = dart_tokens.bindings(text, uri, app, unit["functions"], names, binding_budget)
        cursor = previous = 0
        line = 1
        for row in unit["functions"]:
            pos = row["offset"]
            require(cursor <= pos < len(text))
            start = _signature(text, pos, row["symbol"])
            if text.startswith(("async", "sync"), start):
                require(row["gaps"] == ["dart_unsupported_body"])
                deferred.add((uri, pos))
            cursor = _body(text, start, row, uri, symbols, names[uri], imported)
            line += text.count("\n", previous, pos)
            previous = pos
            step = {"package": _URI.fullmatch(uri)[1] or "application", "purl": unit["purl"],
                    "symbol": row["symbol"], "offset": pos, "sha256": digest, "line": line}
            calls = []
            for call in row["calls"]:
                at = call["offset"]
                line += text.count("\n", previous, at)
                previous = at
                calls.append((location(call["target"]), (line, at)))
            functions[uri, pos] = {"step": step, "calls": calls, "gaps": row["gaps"]}
    require(all(target not in deferred for node in functions.values() for target, _ in node["calls"]))
    return packages, functions
