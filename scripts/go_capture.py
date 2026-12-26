"""Validate a trusted Go call capture against one build and an independent review."""
import hashlib
import re
import unicodedata

from scripts import go_graph, go_list, polyglot
from scripts.review_catalog import _ID, _SHA, _exact, _text


_GAPS = frozenset({"interface_dispatch", "indirect_call", "closure", "reflection", "unsupported_call",
                   "standard_library", "type_error", "missing_body"})
_KEYWORDS = frozenset(("break case chan const continue default defer else fallthrough for func go goto if "
                       "import interface map package range return select struct switch type var _").split())
_TAG = re.compile(r"[A-Za-z0-9_.]{1,128}")
_GO_VERSION = re.compile(r"go1\.[1-9][0-9]{0,2}(?:\.(?:0|[1-9][0-9]{0,2}))?")
_PLATFORM = re.compile(r"[a-z0-9]{1,32}")
# Supported build pairs from 'go tool dist list' on the Go 1.27.5 fixture SDK.
# A matching declaration does not attest that a particular toolchain was used.
_PAIRS = frozenset("""
aix/ppc64 android/386 android/amd64 android/arm android/arm64 darwin/amd64 darwin/arm64
dragonfly/amd64 freebsd/386 freebsd/amd64 freebsd/arm freebsd/arm64 illumos/amd64
ios/amd64 ios/arm64 js/wasm linux/386 linux/amd64 linux/arm linux/arm64 linux/loong64
linux/mips linux/mips64 linux/mips64le linux/mipsle linux/ppc64 linux/ppc64le linux/riscv64
linux/s390x netbsd/386 netbsd/amd64 netbsd/arm netbsd/arm64 openbsd/386 openbsd/amd64
openbsd/arm openbsd/arm64 openbsd/ppc64 openbsd/riscv64 plan9/386 plan9/amd64 plan9/arm
solaris/amd64 wasip1/wasm windows/386 windows/amd64 windows/arm64
""".split())
_MAX_LINE = 2 * 1024 * 1024 + 1


def _check(ok):
    if not ok:
        raise ValueError


def _identifier(name):
    return (_text(name, 256) and name not in _KEYWORDS and not name[0].isdecimal()
            and all(c == "_" or c.isalpha() or c.isdecimal() for c in name))


def _line(n):
    return type(n) is int and 1 <= n <= _MAX_LINE


def _build(build):
    _check(_exact(build, {"go_version", "goos", "goarch", "tags", "cgo"}) and build["cgo"] is False)
    _check(_text(build["go_version"], 32, _GO_VERSION) and _text(build["goos"], 32, _PLATFORM)
           and _text(build["goarch"], 32, _PLATFORM))
    _check(int(build["go_version"].split(".")[1]) >= 24 and f'{build["goos"]}/{build["goarch"]}' in _PAIRS)
    tags = build["tags"]
    _check(type(tags) is list and len(tags) <= 64 and "cgo" not in tags and all(_text(tag, 128, _TAG) for tag in tags)
           and tags == sorted(set(tags)))


def _headers(raw, calls, review, digest):
    common = {"format", "schema_version", "entry", "build"}
    _check(_exact(calls, common | {"input_sha256", "files", "functions"})
           and _exact(review, common | {"calls_sha256", "targets"}))
    for data, kind in ((calls, "calls"), (review, "review")):
        _check(data["format"] == "depreach.go." + kind and type(data["schema_version"]) is int
               and data["schema_version"] == 1)
        _build(data["build"])
    _check(calls["build"] == review["build"] and calls["entry"] == review["entry"])
    _check(_text(digest, 64, _SHA) and review["calls_sha256"] == digest)
    _check(type(raw) is bytes and len(raw) <= go_list._MAX_BYTES
           and calls["input_sha256"] == hashlib.sha256(raw).hexdigest())


def _packages(text, entry):
    """Keep local packages in the call graph, even when inventory collapses their edges."""
    graph = go_list.parse(text)
    _check(graph["roots"] == {entry} and len(graph["packages"]) + len(graph["local"]) <= 1024)
    inventory = polyglot._Inventory("go-list", True)
    go_graph.project(inventory, graph, polyglot._ROOT)
    _check(not inventory.reasons)
    expected, modules = set(), set()
    for record in go_list._records(text):
        package = record["ImportPath"]
        if package in graph["standard"]:
            continue
        name = record["Name"]
        _check(_identifier(name) and (name == "main") == (package == entry))
        if package in graph["local"]:
            modules.add(record["Module"]["Path"])
        _check(record.get("CgoFiles") in (None, []) and record.get("InvalidGoFiles") in (None, [])
               and record.get("ImportMap") in (None, {}))
        names = record["GoFiles"]
        _check(type(names) is list and 0 < len(names) <= 4096 - len(expected))
        folded = set()
        for file in names:
            _check(_text(file, 255) and len(file.encode()) <= 255 and file.endswith(".go")
                   and not file.endswith("_test.go") and (file[0].isalpha() or file[0].isdecimal())
                   and all(c in "._+-" or c.isalpha() or c.isdecimal() for c in file))
            _check(file.casefold() not in folded)
            folded.add(file.casefold())
            expected.add((package, file))
    _check(len(modules) == 1)
    return graph, expected


def _sources(files, expected):
    _check(type(files) is list and len(files) == len(expected))
    sources = {}
    for item in files:
        _check(_exact(item, {"package", "file", "sha256"}) and _text(item["sha256"], 64, _SHA))
        key = item["package"], item["file"]
        _check(key in expected and key not in sources)
        sources[key] = item["sha256"]
    return sources


def _functions(rows, graph, sources, entry):
    _check(type(rows) is list and 1 <= len(rows) <= 20_000)
    functions, remaining = {}, 100_000
    for item in rows:
        _check(_exact(item, {"package", "symbol", "file", "line", "calls", "gaps"}))
        package, symbol = item["package"], item["symbol"]
        _check((package, item["file"]) in sources and _line(item["line"]))
        _check(_text(symbol, 256) and symbol != "init" and symbol.count(".") <= 1
               and all(_identifier(part) for part in symbol.split(".")))
        _check((package, symbol) not in functions)
        gaps = item["gaps"]
        _check(type(gaps) is list and len(gaps) <= len(_GAPS) and len(gaps) == len(set(gaps))
               and set(gaps) <= _GAPS)
        edges = item["calls"]
        _check(type(edges) is list and len(edges) <= remaining and (not edges or "missing_body" not in gaps))
        remaining -= len(edges)
        functions[package, symbol] = item
    _check("missing_body" not in functions[entry, "main"]["gaps"])
    # Check edges against direct package imports, never the transitive Deps field.
    imports = {key: set(paths) for key, paths in graph["imports"].items()}
    for (caller, _), item in functions.items():
        sites = set()
        for call in item["calls"]:
            _check(_exact(call, {"package", "symbol", "line"}))
            package, symbol, line = call["package"], call["symbol"], call["line"]
            _check((package, symbol) in functions and _line(line) and line >= item["line"])
            if package != caller:
                _check(package in imports[caller] and unicodedata.category(symbol.rpartition(".")[2][0]) == "Lu")
            _check((package, symbol, line) not in sites)
            sites.add((package, symbol, line))
    return functions


def _targets(targets, graph, functions, sources):
    _check(type(targets) is list and 1 <= len(targets) <= 256)
    seen = set()
    for item in targets:
        _check(_exact(item, {"purl", "package", "symbol", "file", "line", "sha256", "advisory"}))
        package, symbol = item["package"], item["symbol"]
        _check(_text(item["advisory"], 192, _ID) and graph["packages"][package] == item["purl"])
        function = functions[package, symbol]
        _check(_line(item["line"]) and function["line"] == item["line"] and function["file"] == item["file"]
               and sources[package, item["file"]] == item["sha256"])
        key = item["advisory"], package, symbol
        _check(key not in seen)
        seen.add(key)


def validate(raw: bytes, calls: dict, review: dict, calls_sha256: str) -> dict:
    """The supplied digest must come from the exact bytes decoded into calls."""
    try:
        _headers(raw, calls, review, calls_sha256)
        graph, expected = _packages(raw.decode("utf-8"), calls["entry"])
        sources = _sources(calls["files"], expected)
        functions = _functions(calls["functions"], graph, sources, calls["entry"])
        _targets(review["targets"], graph, functions, sources)
        return dict(graph, entry=calls["entry"], build=calls["build"], functions=functions,
                    sources=sources, targets=review["targets"])
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        raise ValueError("invalid_go_capture") from None
