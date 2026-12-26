"""Bind raw NODE_V8_COVERAGE to reviewed bytes in one external installation.

V8 URLs only index records. The only paths opened after loading the snapshot
come from validated, installation-relative targets supplied by the caller.
"""
import hashlib
import json
import os
import posixpath
import re
import unicodedata
from collections import Counter
from pathlib import Path
from urllib.parse import quote, unquote

from scripts.node_reviewed import _FUNCTION, _PACKAGE, _module
from scripts.polyglot import _invalid_constant, _unique
from scripts.python_coverage import (_DEVICE, _bounds, _checked, _directories, _integer, _number,
                                     _read, _regular)
from scripts.review_catalog import _SHA, _text


_MIB = 1024 * 1024
_MAX_REPORT = 32 * _MIB
_MAX_SOURCE = 2 * _MIB
_MAX_TOTAL = 32 * _MIB
_MAX_FILES = 512
_MAX_TARGETS = 2048
_MAX_SCRIPTS = 20_000
_MAX_FUNCTIONS = 16_384
_MAX_RANGES = 65_536
_ERROR = "invalid_node_coverage"
_MAPPED = re.compile(rb"(?://|/\*)[#@]\s*source(?:Mapping)?URL\s*=")


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


def _url(path, esm):
    _require(path.is_absolute())
    prefix = "file:///" if os.name == "nt" else "file://"
    # Node's CommonJS and ESM loaders differ on brackets and tildes.
    safe = "/!$&'()*+,-.:;=@_" + ("" if esm else "[]")
    encoded = quote(path.as_posix(), safe=safe)
    return prefix + (encoded.replace("~", "%7E") if esm else encoded)


def file_url(path: Path) -> str:
    """Canonical V8 file URL for a CommonJS path or explicit .mjs file."""
    return _url(path, path.suffix == ".mjs")


def _label(url):
    """Detect competing spellings as text only. Never accept aliases as evidence."""
    if url[:5].lower() != "file:":
        return None
    label = unquote(url[5:].split("?", 1)[0].split("#", 1)[0]).replace("\\", "/")
    label = unicodedata.normalize("NFC", label).casefold()
    if label.startswith("//localhost/"):
        label = label[len("//localhost"):]
    return posixpath.normpath("/" + label.lstrip("/"))


def _parse(raw):
    _require(raw.count(b"[") + raw.count(b"{") <= 250_000 and raw.count(b",") <= 2_000_000)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant,
                      parse_float=_number, parse_int=_integer)
    _bounds(data)
    _require(isinstance(data, dict) and data.keys() <= {"result", "timestamp", "source-map-cache"}
             and isinstance(data.get("result"), list) and len(data["result"]) <= _MAX_SCRIPTS
             and isinstance(data.get("source-map-cache", {}), dict))
    stamp = data.get("timestamp", 0)
    _require(type(stamp) in (float, int) and stamp >= 0)
    mapped = {_label(url) for url in data.get("source-map-cache", {})}
    scripts, ids = {}, Counter()
    for row in data["result"]:
        _require(isinstance(row, dict) and row.keys() == {"scriptId", "url", "functions"}
                 and _text(row["scriptId"], 20, re.compile("[0-9]+"))
                 and isinstance(row["url"], str) and row["url"].isprintable()
                 and isinstance(row["functions"], list))
        ids[row["scriptId"]] += 1
        key = _label(row["url"])
        if key is not None:
            scripts[key] = row if key not in scripts else None
    for key, row in scripts.items():
        if row and ids[row["scriptId"]] > 1:
            scripts[key] = None
    return scripts, mapped


def _target(row):
    if not isinstance(row, dict):
        return None
    instance, module = row.get("instance"), row.get("relative_file")
    start, end = row.get("start_byte"), row.get("end_byte")
    if not (_text(instance, 512) and instance.startswith("node_modules/") and _module(module)
            and _text(row.get("qualified_name"), 256, _FUNCTION)
            and all(_text(row.get(k), 64, _SHA) for k in ("module_source_sha256", "source_sha256"))
            and type(start) is type(end) is int and 0 <= start < end <= _MAX_SOURCE):
        return None
    names = instance[len("node_modules/"):].split("/node_modules/")
    relative = instance + "/" + module
    parts = relative.split("/")
    if (len(parts) > 64 or not all(_text(n, 214, _PACKAGE) and n.split("/")[-1].lower() != "node_modules"
                                   for n in names)
            or any(len(p) > 255 or p.startswith(".") or p.endswith(".")
                   or _DEVICE.fullmatch(p.split(".")[0]) for p in parts)):
        return None
    return relative


def _ranges(fn, length):
    _require(isinstance(fn, dict) and fn.keys() == {"functionName", "ranges", "isBlockCoverage"}
             and isinstance(fn["functionName"], str) and type(fn["isBlockCoverage"]) is bool
             and isinstance(fn["ranges"], list) and fn["ranges"]
             and (fn["isBlockCoverage"] or len(fn["ranges"]) == 1))
    stack = []
    for i, item in enumerate(fn["ranges"]):
        _require(isinstance(item, dict) and item.keys() == {"startOffset", "endOffset", "count"}
                 and all(type(value) is int for value in item.values()))
        start, end, count = item["startOffset"], item["endOffset"], item["count"]
        _require(0 <= start < end <= length and 0 <= count <= 2**31 - 1)
        if i:
            while stack and start >= stack[-1][1]:
                stack.pop()
            _require(stack and stack[-1][0] <= start and end <= stack[-1][1] and stack[-1] != (start, end))
        stack.append((start, end))
    return stack[0]


def _functions(raw, functions):
    """Convert all UTF-16 boundaries in one pass. Retain digests, never source text."""
    utf16 = raw.decode("utf-8").encode("utf-16-le")
    length = len(utf16) // 2
    _require(1 <= len(functions) <= _MAX_FUNCTIONS)
    spans, offsets = {}, set()
    size = ranges = 0
    for i, fn in enumerate(functions):
        start, end = _ranges(fn, length)
        ranges += len(fn["ranges"])
        _require(ranges <= _MAX_RANGES)
        for item in fn["ranges"]:
            offsets.update((item["startOffset"], item["endOffset"]))
        count = fn["ranges"][0]["count"]
        if not i:
            _require(fn["functionName"] == "" and (start, end) == (0, length) and count > 0)
            continue
        size += end - start
        _require(size <= 16 * length and (start, end) not in spans)
        spans[start, end] = fn["functionName"], count
    # A boundary splitting a surrogate pair fails strict decoding.
    by_byte = {}
    previous = total = 0
    for offset in sorted(offsets):
        total += len(utf16[previous * 2:offset * 2].decode("utf-16-le").encode("utf-8"))
        by_byte[offset] = total
        previous = offset
    result = {}
    for (start, end), (name, count) in spans.items():
        begin, finish = by_byte[start], by_byte[end]
        result[begin, finish] = name, count, hashlib.sha256(memoryview(raw)[begin:finish]).hexdigest()
    return result


class Coverage:
    def __init__(self, root, supplied, parents, raw):
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self._root, self._supplied, self._parents = root, supplied, parents
        self._scripts, self._mapped = _parse(raw)
        self._remaining = _MAX_TOTAL
        self._sources, self._targets = {}, set()

    def _capture(self, path, row):
        parents = _directories(path.parent)
        _require(parents[:len(self._parents)] == self._parents)
        info = path.lstat()
        state = _regular(info)
        if os.name == "nt":
            _require(path.resolve(strict=True).parts == path.parts)
        if path in self._sources:
            previous, result = self._sources[path]
            _require(previous == state and result is not None)
            return result
        if (len(self._sources) >= _MAX_FILES or info.st_size > _MAX_SOURCE or info.st_size > self._remaining):
            return None, None, "source_limit"
        self._remaining -= info.st_size
        self._sources[path] = state, None
        raw = _read(path, info)
        _require(_directories(path.parent) == parents)
        digest = hashlib.sha256(raw).hexdigest()
        if _MAPPED.search(raw):
            result = digest, None, "source_map_unsupported"
        else:
            try:
                functions = _functions(raw, row["functions"])
                result = digest, functions, None
            except ValueError:
                result = digest, None, "invalid_script_coverage"
        self._sources[path] = state, result
        return result

    def observe(self, target: dict) -> tuple[int | None, str | None]:
        relative = _target(target)
        if relative is None:
            return None, "invalid_target"
        start, end = target["start_byte"], target["end_byte"]
        identity = relative, start, end
        if identity not in self._targets and len(self._targets) >= _MAX_TARGETS:
            return None, "target_limit"
        self._targets.add(identity)
        path = self._root / relative
        url = file_url(path)
        key = _label(url)
        if key not in self._scripts:
            return None, "coverage_file_missing"
        row = self._scripts[key]
        # A .js file can be either ESM or CommonJS. Only the original trusted
        # directory spelling and its resolved absolute spelling are eligible.
        eligible = {url, file_url(self._supplied / relative)}
        if path.suffix == ".js":
            eligible.update((_url(path, True), _url(self._supplied / relative, True)))
        if row is None or row["url"] not in eligible:
            return None, "ambiguous_coverage_file"
        if key in self._mapped:
            return None, "source_map_unsupported"
        try:
            digest, functions, error = self._capture(path, row)
        except FileNotFoundError:
            return None, "source_missing"
        except (OSError, ValueError, RuntimeError, OverflowError):
            return None, "source_unsafe"
        if digest is not None and digest != target["module_source_sha256"]:
            return None, "source_mismatch"
        if error:
            return None, error
        observed = functions.get((start, end))
        if observed is None or observed[0] != target["qualified_name"]:
            return None, "function_mismatch"
        if observed[2] != target["source_sha256"]:
            return None, "function_source_mismatch"
        return observed[1], None


def load_coverage(report: Path, source_root: Path, excluded_roots: tuple[Path, ...]) -> Coverage:
    """Load one raw Node report and bind the external installation directory."""
    try:
        supplied = Path(source_root)
        _require(supplied.is_absolute())
        path, root = _checked(report), _checked(supplied)
        parents, sources = _directories(path.parent), _directories(root / "node_modules")
        for excluded in excluded_roots:
            if excluded is None:
                continue
            other = _checked(excluded, optional=True)
            _require(not path.is_relative_to(other) and not root.is_relative_to(other)
                     and not other.is_relative_to(root))
            if other.exists():
                boundaries = _directories(other)
                _require(boundaries[-1] not in parents + sources and sources[-2] not in boundaries)
        before = path.lstat()
        _require(0 < before.st_size <= _MAX_REPORT)
        raw = _read(path, before)
        _require(_directories(path.parent) == parents and _directories(root / "node_modules") == sources)
        return Coverage(root, supplied, sources, raw)
    except (OSError, TypeError, ValueError, RuntimeError, OverflowError):
        raise ValueError(_ERROR) from None
