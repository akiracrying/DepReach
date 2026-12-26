"""Synthetic raw V8 snapshots. No JavaScript, resolver or HTTP client is run."""
import hashlib
import json
import os
import stat
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import node_coverage as coverage


_PREFIX = "// пример 🟢\r\n"
_FUNCTION = "function run(x) { if (x) return '🐱'; return 0; }"
_SOURCE = (_PREFIX + _FUNCTION + "\r\nrun(1);\r\n").encode()
_START = len(_PREFIX.encode())
_END = _START + len(_FUNCTION.encode())
_INSTANCE = "node_modules/@org/parent/node_modules/inner"
_MODULE = "src/index.cjs"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _units(text):
    return len(text.encode("utf-16-le")) // 2


def _range(start, end, count):
    return {"startOffset": start, "endOffset": end, "count": count}


def _script(url):
    start = _units(_PREFIX)
    end = start + _units(_FUNCTION)
    return {
        "scriptId": "90", "url": url,
        "functions": [
            {"functionName": "", "isBlockCoverage": True, "ranges": [_range(0, _units(_SOURCE.decode()), 1)]},
            {"functionName": "run", "isBlockCoverage": True,
             "ranges": [_range(start, end, 3), _range(end - 11, end - 2, 0)]},
        ],
    }


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls, commands or imported project code")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "runpy.run_path"):
        monkeypatch.setattr(operation, forbidden)


@pytest.fixture
def case(tmp_path):
    root = tmp_path / "trusted [v8] #!"
    source = root / _INSTANCE / _MODULE
    source.parent.mkdir(parents=True)
    source.write_bytes(_SOURCE)
    target = {"instance": _INSTANCE, "relative_file": _MODULE, "qualified_name": "run",
              "start_byte": _START, "end_byte": _END, "module_source_sha256": _sha(_SOURCE),
              "source_sha256": _sha(_FUNCTION.encode())}
    url = coverage.file_url(source.resolve())
    script = _script(url)
    data = {"result": [{"scriptId": "5", "url": "node:internal/modules", "functions": []}, script],
            "timestamp": 173441.75}
    excluded = (tmp_path / "project", tmp_path / "other", tmp_path / "new-output")
    for path in excluded[:-1]:
        path.mkdir()
    return SimpleNamespace(root=root, source=source, target=target, script=script, url=url, excluded=excluded,
                           report=tmp_path / "coverage-snapshot.json", data=data)


def _load(case):
    case.report.write_bytes(json.dumps(case.data, indent=2).replace("\n", "\r\n").encode())
    return coverage.load_coverage(case.report, case.root, case.excluded)


@pytest.mark.parametrize("filename", ["src/index.js", "src/index.cjs", "src/index~.mjs"])
def test_exact_utf16_offsets_and_only_function_entry_count(case, filename):
    path = case.root / _INSTANCE / filename
    path.write_bytes(_SOURCE)
    case.script["url"] = coverage.file_url(path)
    assert case.script["url"].endswith("/node_modules/@org/parent/node_modules/inner/" +
                                         filename.replace("~", "%7E"))
    assert "%20%23!" in case.script["url"]
    target = dict(case.target, relative_file=filename, symbol="run@" + str(_START))
    report = _load(case)
    assert report.sha256 == _sha(case.report.read_bytes())
    assert report.observe(target) == (3, None)
    fn = case.script["functions"][1]
    fn["isBlockCoverage"] = False
    fn["ranges"] = [dict(fn["ranges"][0], count=0)]
    assert _load(case).observe(target) == (0, None)


def test_only_the_trusted_location_is_read_once_and_other_copies_are_independent(case, monkeypatch):
    real_open = os.open
    calls = []

    def checked(path, flags, *args, **kwargs):
        assert path in (case.report.resolve(), case.source.resolve()) and not flags & (os.O_WRONLY | os.O_RDWR)
        calls.append(path)
        return real_open(path, flags, *args, **kwargs)

    other = deepcopy(case.script)
    other.update(scriptId="91", url=coverage.file_url(case.root / "node_modules/inner" / _MODULE))
    other["functions"][1]["ranges"][0]["count"] = 789
    case.data["result"].extend([other, dict(other, scriptId="92", url="file:///private/secret.js")])
    monkeypatch.setattr(os, "open", checked)
    report = _load(case)
    assert report.observe(dict(case.target, instance="node_modules/new")) == (None, "coverage_file_missing")
    assert calls == [case.report.resolve()]
    for _ in range(10):
        assert report.observe(case.target) == (3, None)
    assert calls == [case.report.resolve(), case.source.resolve()]
    case.source.write_bytes(_SOURCE + b"// changed")
    assert report.observe(case.target) == (None, "source_unsafe")


@pytest.mark.parametrize("alias", ["same", "other_case", "query", "fragment", "encoded", "dot", "script_id"])
def test_ambiguous_v8_record_never_selects_a_winner(case, alias):
    url = {"same": case.url, "other_case": case.url.upper(), "query": case.url + "?build=2",
           "fragment": case.url + "#second", "encoded": case.url.replace("@org", "%40org"),
           "dot": case.url.replace("/inner/", "/sibling/../inner/"), "script_id": "file:///unrelated.js"}[alias]
    case.data["result"].append(dict(case.script, scriptId="90" if alias == "script_id" else "91", url=url))
    assert _load(case).observe(case.target) == (None, "ambiguous_coverage_file")


@pytest.mark.parametrize("url", ["other", "relative", "http", "case", "encoded", "query", "file"])
def test_labels_cannot_select_paths_or_fall_back_to_suffixes(case, monkeypatch, url):
    case.script["url"] = {
        "other": coverage.file_url(case.root / "node_modules/inner" / _MODULE),
        "relative": _INSTANCE + "/" + _MODULE, "http": "https://private.invalid/" + _INSTANCE + "/" + _MODULE,
        "case": case.url.upper(), "encoded": case.url.replace("@org", "%40org"), "query": case.url + "?q=1",
        "file": "file://untrusted.invalid/share/" + _INSTANCE + "/" + _MODULE,
    }[url]
    report = _load(case)
    monkeypatch.setattr(coverage, "_directories", lambda *_: pytest.fail("Read from a label"))
    assert report.observe(case.target)[1] in {"coverage_file_missing", "ambiguous_coverage_file"}


@pytest.mark.parametrize("change", ["map", "map_alias", "directive", "virtual_source"])
def test_transformed_or_virtual_sources_are_unknown(case, change):
    if change in ("map", "map_alias"):
        key = case.url if change == "map" else case.url.upper()
        case.data["source-map-cache"] = {key: {"url": "file:///private-value", "data": {"version": 3}}}
    else:
        directive = b"sourceMappingURL" if change == "directive" else b"sourceURL"
        source = _SOURCE + b"//# " + directive + b"=private-value\n"
        case.source.write_bytes(source)
        case.target["module_source_sha256"] = _sha(source)
    assert _load(case).observe(case.target) == (None, "source_map_unsupported")


@pytest.mark.parametrize("change,reason", [
    ({"qualified_name": "Run"}, "function_mismatch"),
    ({"qualified_name": "other.run"}, "function_mismatch"),
    ({"end_byte": _END - 1}, "function_mismatch"),
    ({"start_byte": _START + 1}, "function_mismatch"),
    ({"source_sha256": "0" * 64}, "function_source_mismatch"),
    ({"module_source_sha256": "0" * 64}, "source_mismatch"),
])
def test_both_hashes_named_function_and_exact_boundaries_are_required(case, change, reason):
    report = _load(case)
    assert report.observe(dict(case.target, **change)) == (None, reason)
    assert report.observe(case.target) == (3, None)


@pytest.mark.parametrize("change", [
    "byte_offsets", "python_offsets", "duplicate_function", "duplicate_span", "wrong_name", "anonymous",
    "wrong_script", "wrong_length", "empty_script", "empty_ranges", "inner_only", "not_boolean", "surrogate",
    "negative", "count_bool", "count_string", "count_float", "count_limit", "inverted", "outside",
    "extra_field", "block_start", "overlap", "not_object", "integer_name", "non_block_ranges",
])
def test_invalid_or_unrelated_ranges_are_not_function_observations(case, change):
    functions = case.script["functions"]
    script, fn = functions
    parent, inner = fn["ranges"]
    if change == "byte_offsets":
        parent.update(startOffset=_START, endOffset=_END)
    elif change == "python_offsets":
        parent.update(startOffset=len(_PREFIX), endOffset=len(_PREFIX + _FUNCTION))
    elif change in ("duplicate_function", "duplicate_span"):
        functions.append(dict(fn, functionName="run" if change == "duplicate_function" else "other"))
    elif change in ("wrong_name", "anonymous", "integer_name"):
        fn["functionName"] = {"wrong_name": "irrelevant", "anonymous": "", "integer_name": 10}[change]
    elif change == "wrong_script":
        script["functionName"] = "run"
    elif change == "wrong_length":
        script["ranges"][0]["endOffset"] += 1
    elif change == "empty_script":
        functions.clear()
    elif change == "empty_ranges":
        fn["ranges"] = []
    elif change == "inner_only":
        fn["ranges"] = [_range(0, parent["endOffset"] + 1, 0), parent]
    elif change in ("not_boolean", "non_block_ranges"):
        fn["isBlockCoverage"] = 1 if change == "not_boolean" else False
    elif change == "surrogate":
        inner["startOffset"] = _units(_PREFIX + _FUNCTION.split("🐱")[0]) + 1
    elif change in ("negative", "count_bool", "count_string", "count_float", "count_limit"):
        parent["count"] = {"negative": -1, "count_bool": True, "count_string": "3",
                           "count_float": 3.0, "count_limit": 2**31}[change]
    elif change == "inverted":
        parent["endOffset"] = parent["startOffset"]
    elif change == "outside":
        parent["endOffset"] += 8192
    elif change == "extra_field":
        fn["sourceMapURL"] = "private-value"
    elif change == "block_start":
        inner["startOffset"] = 0
    elif change == "overlap":
        fn["ranges"].append(_range(inner["startOffset"] + 1, inner["endOffset"] + 1, 1))
    elif change == "not_object":
        functions[1] = None
    count, reason = _load(case).observe(case.target)
    assert count is None and reason in {"invalid_script_coverage", "function_mismatch"}


@pytest.mark.parametrize("kind", ["changed", "missing", "replaced"])
def test_module_must_still_match_the_captured_archive(case, kind):
    report = _load(case)
    if kind == "missing":
        case.source.unlink()
        assert report.observe(case.target) == (None, "source_missing")
    else:
        case.source.write_bytes(_SOURCE.replace(b"run(1)", b"run(2)") if kind == "changed" else b"")
        assert report.observe(case.target) == (None, "source_mismatch")


@pytest.mark.parametrize("change", [
    {"instance": value} for value in (
        None, [], {}, "vendor/inner", "/node_modules/inner", "//private-value/inner", "node_modules/",
        "node_modules/@scope", "node_modules/@bad/node_modules", "node_modules/../inner", "node_modules//inner",
        "node_modules/inner/x", "node_modules/aux", "node_modules/@g/con", "node_modules/AUX.txt",
        "node_modules/inner.", "node_modules/private-value:stream", "node_modules/x\\inner",
        "node_modules/" + "x" * 215, "node_modules/x/" * 35 + "node_modules/demo")
] + [
    {"relative_file": value} for value in (
        None, False, [], ".", "../bad.js", "/x.js", "c:/x.js", "file:///x.js", "x.js:private-value",
        "NUL.js", "src/COM1/file.js", ".config/x.js", "a//b.js", "opaque.ts", "src/node_modules/inner/mod.js",
        "NODE_MODULES/other/index.cjs", "a/" * 64 + "index.js")
] + [
    {"qualified_name": ""}, {"qualified_name": "run()"}, {"start_byte": False}, {"end_byte": 25.0},
    {"start_byte": _END}, {"end_byte": _START - 1}, {"module_source_sha256": None},
    {"source_sha256": "A" * 64}, {"module_source_sha256": "1" * 65},
])
def test_only_validated_target_components_can_reach_disk(case, monkeypatch, change):
    report = _load(case)
    monkeypatch.setattr(coverage, "_directories", lambda *_: pytest.fail("Unsafe path access"))
    assert report.observe(dict(case.target, **change)) == (None, "invalid_target")
    assert report.observe(None) == (None, "invalid_target")


@pytest.mark.parametrize("raw", [
    b"private-value", b"\xff", b"[]", b"{}", b'{"result":{}}', b'{"result":[null]}',
    b'{"result":[],"timestamp":true}', b'{"result":[],"timestamp":NaN}', b'{"result":[],"timestamp":1e9999}',
    b'{"result":[{"url":"x","url":"y","scriptId":"1","functions":[]}]}',
    b'{"result":[],"result":[]}', b'{"result":[],"untrusted":0}', b'{"result":[],"source-map-cache":[]}',
    b'{"result":[{"url":"x","scriptId":1,"functions":[]}]}',
    b'{"result":[{"url":"x","scriptId":"1","functions":true}]}',
    b'{"result":[{"url":"x","scriptId":"1","functions":[{"ranges":[{"count":1,"count":3}]}]}]}',
    b'{"result":[{"url":"' + b"x" * 4097 + b'","scriptId":"1","functions":[]}]}',
    b'{"result":[],"source-map-cache":{"x":' + b"[" * 30 + b"]" * 30 + b"}}",
])
def test_malformed_snapshot_has_one_bounded_error(case, raw):
    case.report.write_bytes(raw)
    with pytest.raises(ValueError, match="^invalid_node_coverage$") as caught:
        coverage.load_coverage(case.report, case.root, case.excluded)
    assert caught.value.__cause__ is None


@pytest.mark.parametrize("where", ["report", "checkout", "output", "ancestor", "no_install", "relative"])
def test_external_inputs_are_disjoint_from_checkouts_and_outputs(case, where):
    if where == "report":
        case.report = case.excluded[0] / "report.json"
    elif where == "checkout":
        case.excluded = (case.root.parent,)
    elif where == "output":
        case.excluded = (case.root / "future-output",)
    elif where == "ancestor":
        case.excluded = (case.root / "node_modules",)
    elif where == "no_install":
        case.root = case.source.parent
    elif where == "relative":
        case.root = Path("trusted")
    with pytest.raises(ValueError, match="^invalid_node_coverage$"):
        _load(case)


@pytest.mark.parametrize("where,kind", [
    ("report", "hardlink"), ("report", "reparse"), ("root", "symlink"), ("modules", "reparse"),
    ("parent", "symlink"), ("source", "hardlink"), ("source", "symlink"), ("source", "fifo"),
])
def test_links_and_special_files_are_rejected_before_open(case, monkeypatch, where, kind):
    case.modules, case.parent = case.root / "node_modules", case.source.parent
    target = getattr(case, where)
    loaded = _load(case)
    actual = Path.lstat

    def altered(path):
        state = actual(path)
        if path != target:
            return state
        mode = {"symlink": stat.S_IFLNK, "fifo": stat.S_IFIFO}.get(kind, state.st_mode)
        return SimpleNamespace(st_mode=mode, st_size=state.st_size, st_nlink=2 if kind == "hardlink" else 1,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT if kind == "reparse" else 0)

    monkeypatch.setattr(Path, "lstat", altered)
    monkeypatch.setattr(os, "open", lambda *_: pytest.fail("Unsafe file opened"))
    if where in {"parent", "source"}:
        assert loaded.observe(case.target) == (None, "source_unsafe")
    else:
        with pytest.raises(ValueError, match="^invalid_node_coverage$"):
            coverage.load_coverage(case.report, case.root, case.excluded)


@pytest.mark.parametrize("field", ["_MAX_REPORT", "_MAX_SCRIPTS", "_MAX_SOURCE", "_MAX_TARGETS",
                                   "_MAX_FILES", "_MAX_FUNCTIONS", "_MAX_RANGES"])
def test_limits_are_explicit(case, monkeypatch, field):
    monkeypatch.setattr(coverage, field, _END if field == "_MAX_SOURCE" else 0)
    if field in {"_MAX_REPORT", "_MAX_SCRIPTS"}:
        with pytest.raises(ValueError, match="^invalid_node_coverage$"):
            _load(case)
    else:
        reason = "invalid_script_coverage" if field in {"_MAX_FUNCTIONS", "_MAX_RANGES"} else (
            "target_limit" if field == "_MAX_TARGETS" else "source_limit")
        assert _load(case).observe(case.target) == (None, reason)


def test_aggregate_read_limit_is_shared_across_files_but_cached_targets_still_work(case, monkeypatch):
    monkeypatch.setattr(coverage, "_MAX_TOTAL", len(_SOURCE))
    other = case.source.with_name("other.cjs")
    other.write_bytes(_SOURCE)
    case.data["result"].append(dict(case.script, scriptId="93", url=coverage.file_url(other)))
    report = _load(case)
    assert report.observe(case.target) == (3, None)
    assert report.observe(dict(case.target, relative_file="src/other.cjs")) == (None, "source_limit")
    assert report.observe(case.target) == (3, None)
