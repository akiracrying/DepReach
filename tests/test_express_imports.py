from hashlib import sha256
from unittest.mock import Mock

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from scripts import express_imports as api


JS = """import express from "express";
import { parse as read } from "./util.js";
const app = express();
function submit(req) { read(req); }
app.post("/items", submit);
throw Error("never execute");
"""
TS = """import express from "express";
import { parse } from "./util.ts";
const app = express();
const router = express.Router();
const submit = async (req: Request) => parse(req);
router.post("/items", submit);
app.use("/v1", router);
"""
LIB = "export function parse(req) {}\n"
TYPED = "export function parse(req: Request) {}\n"


def _files(root, text=JS, lib=LIB, extension="js"):
    caller = root / ("api." + extension)
    sibling = root / ("util." + extension)
    caller.write_bytes(text.encode())
    sibling.write_bytes(lib.encode())
    return dict(source=caller.name, target_source=sibling.name, app="app", handler="submit", target="parse",
                target_start_byte=lib.encode().find(b"function parse"), source_sha256=sha256(text.encode()).hexdigest(),
                target_sha256=sha256(lib.encode()).hexdigest())


@pytest.mark.parametrize("text,lib,ext,local,line,route", [
    (JS, LIB, "js", "read", 4, "/items"),
    (TS, TYPED, "ts", "parse", 5, "/v1/items"),
    (JS.replace("util.js", "util.mjs").replace("\n", "\r\n"), "// caf\u00e9\n" + LIB, "mjs", "read", 4, "/items"),
])
def test_direct_import(tmp_path, monkeypatch, text, lib, ext, local, line, route):
    args = _files(tmp_path, text, lib, ext)
    capture = Mock(wraps=api.entries._capture)
    monkeypatch.setattr(api.entries, "_capture", capture)
    report = api.review(tmp_path, **args)
    assert capture.call_count == 2
    assert report["status"] == "path_found" and report["runtime_proven"] is False
    assert [row["name"] for row in report["path"]] == ["submit", "parse"]
    assert [row["source"] for row in report["path"]] == [args["source"], args["target_source"]]
    assert report["path"][1]["start_byte"] == args["target_start_byte"]
    assert report["routes"][0]["route"] == route
    assert report["import_site"]["line"] == 2 and report["import_site"]["local"] == local
    site, = report["calls"]
    assert site["line"] == line and site["start_byte"] == text.encode().index((local + "(req)").encode())
    assert site["source"] == args["source"] and site["target_source"] == args["target_source"]
    for field in ("source_sha256", "target_sha256"):
        assert report[field] == args[field]


def _unknown(report):
    assert report["status"] == "unknown" and report["runtime_proven"] is False
    assert not report["path"] and not report["calls"] and report["reasons"]


@pytest.mark.parametrize("change", [
    "function submit(read) { read(); }", "function submit() { const read = other; read(); }",
    "function submit() { later(() => read()); }", "function submit() { read?.(); }",
    "function submit() { obj.read(); }", "function submit() { helper(); } function helper() { read(); }",
    "function submit() { const f = read; f(); }", "function submit() { read(); } read = other;",
])
def test_no_supported_call(tmp_path, change):
    args = _files(tmp_path, JS.replace("function submit(req) { read(req); }", change))
    _unknown(api.review(tmp_path, **args))


@pytest.mark.parametrize("change", [
    'import { parse as read } from "./util";', 'import read from "./util.js";',
    'import { other as read } from "./util.js";', 'import { parse as read } from "./other.js";',
    'import { parse as read, second } from "./util.js";', 'import * as read from "./util.js";',
    'import { parse as read } from "./util.js"; import { parse } from "./util.js";',
    'import { parse as read } from "./util.js"; const read = other;',
])
def test_unverified_module(tmp_path, change):
    args = _files(tmp_path, JS.replace(JS.splitlines()[1], change))
    _unknown(api.review(tmp_path, **args))


@pytest.mark.parametrize("lib", [
    "function parse(req) {}", "export default function parse() {}", LIB + "parse = other;",
    LIB + "function parse() {}", LIB + "export function other() {}", 'export { parse } from "./else.js";',
])
def test_unverified_target(tmp_path, lib):
    args = _files(tmp_path, lib=lib)
    args["target_start_byte"] = max(0, args["target_start_byte"])
    _unknown(api.review(tmp_path, **args))


@pytest.mark.parametrize("prefix", ["import type { parse }", "import { type parse }"])
def test_type_only(tmp_path, prefix):
    args = _files(tmp_path, TS.replace("import { parse }", prefix), TYPED, "ts")
    _unknown(api.review(tmp_path, **args))


@pytest.mark.parametrize("changes", [
    {"target_start_byte": 8}, {"target_start_byte": True}, {"target_sha256": "0" * 64},
    {"source_sha256": "0" * 64}, {"target_source": "../util.js"}, {"target_source": "api.js"},
    {"handler": "other"}, {"app": "other"}, {"target_source": "sub/util.js"},
])
def test_wrong_selection(tmp_path, changes):
    args = _files(tmp_path)
    _unknown(api.review(tmp_path, **{**args, **changes}))


def test_drift_between_captures(tmp_path, monkeypatch):
    args = _files(tmp_path)
    capture = api.entries._capture

    def change(root, source, app):
        binding = capture(root, source, app)
        if source == "util.js":
            (root / "api.js").write_bytes(b"// changed")
        return binding

    monkeypatch.setattr(api.entries, "_capture", change)
    report = api.review(tmp_path, **args)
    _unknown(report)
    assert report["reasons"] == ["source_mismatch"]


def test_limit_and_no_implicit_discovery(tmp_path, monkeypatch):
    args = _files(tmp_path, JS.replace("read(req)", "other(); read(req)"))
    monkeypatch.setattr(api.paths, "MAX_CALLS", 1)
    report = api.review(tmp_path, **args)
    _unknown(report)
    assert report["reasons"] == ["call_limit"]
    (tmp_path / "util.js").rename(tmp_path / "util.mjs")
    _unknown(api.review(tmp_path, **args))


VIA_JS = JS.replace("read(req)", "prepare(req)") + "function prepare(req) { read(req); }\n"
VIA_TS = TS.replace("parse(req)", "prepare(req)") + "function prepare(req: Request) { parse(req); }\n"


@pytest.mark.parametrize("caller,lib,ext,local", [
    (VIA_JS, LIB, "js", "read"), (VIA_TS, "// café\n" + TYPED, "ts", "parse"),
])
def test_one_named_helper(tmp_path, caller, lib, ext, local):
    args = _files(tmp_path, caller, lib, ext)
    _unknown(api.review(tmp_path, **args))
    report = api.review(tmp_path, **args, helper="prepare")
    assert report["status"] == "path_found" and report["runtime_proven"] is False
    assert [row["name"] for row in report["path"]] == ["submit", "prepare", "parse"]
    assert [row["source"] for row in report["path"]] == [args["source"]] * 2 + [args["target_source"]]
    assert report["path"][1]["start_byte"] == caller.encode().index(b"function prepare")
    assert report["path"][2]["start_byte"] == args["target_start_byte"]
    assert report["import_site"]["local"] == local and report["routes"][0]["handler"] == "submit"
    for field in ("source_sha256", "target_sha256"):
        assert report[field] == args[field]
    first, second = report["calls"]
    assert (first["caller"], first["local"], first["callee"]) == ("submit", "prepare", "prepare")
    assert (second["caller"], second["local"], second["callee"]) == ("prepare", local, "parse")
    for call, dest in zip((first, second), ("source", "target_source")):
        assert call["source"] == args["source"] and call["target_source"] == args[dest]
        assert call["start_byte"] == caller.encode().index((call["local"] + "(req)").encode())


@pytest.mark.parametrize("text", [
    VIA_JS.replace("submit(req)", "submit(prepare)"),
    VIA_JS.replace("function prepare(req)", "function prepare(read)"),
    VIA_JS + "function prepare() {}",
    VIA_JS + "prepare = other;",
    VIA_JS.replace("prepare(req);", "later(() => prepare(req));"),
    VIA_JS.replace("read(req);", "later(() => read(req));"),
    VIA_JS.replace("prepare(req);", "read(req);"),
    VIA_JS.replace("read(req);", "parse(req);"),
    VIA_TS.replace("prepare(req)", "later(() => prepare(req))"),
    VIA_TS.replace("parse(req);", "const parse = other; parse(req);"),
])
def test_helper_requires_both_scoped_calls(tmp_path, text):
    args = _files(tmp_path, text, TYPED, "ts") if "./util.ts" in text else _files(tmp_path, text)
    _unknown(api.review(tmp_path, **args, helper="prepare"))


def test_helper_shares_budget_and_checks_all_pins(tmp_path, monkeypatch):
    args = _files(tmp_path, VIA_JS)
    for change in ({"helper": "submit"}, {"helper": ""}, {"helper": True}, {"helper": "other"},
                   {"source_sha256": "0" * 64}, {"target_sha256": "0" * 64}, {"target_start_byte": 8}):
        _unknown(api.review(tmp_path, **{**args, "helper": "prepare", **change}))
    monkeypatch.setattr(api.paths, "MAX_CALLS", 1)
    report = api.review(tmp_path, **args, helper="prepare")
    _unknown(report)
    assert report["reasons"] == ["call_limit"]


BRIDGE = 'export { parse as decode } from "./util.js";'
BRIDGED = JS.replace("parse as read", "decode as read").replace("./util.js", "./bridge.js")


def _bridge(root, bridge=BRIDGE, caller=BRIDGED, ext="js"):
    text = bridge.replace(".js", "." + ext)
    args = _files(root, caller.replace(".js", "." + ext), TYPED if ext == "ts" else LIB, ext)
    source = "bridge." + ext
    (root / source).write_bytes(text.encode())
    return dict(args, reexport_source=source, reexport_sha256=sha256(text.encode()).hexdigest())


@pytest.mark.parametrize("ext", ["js", "ts"])
def test_named_reexport_preserves_alias_and_definition(tmp_path, ext):
    args = _bridge(tmp_path, ext=ext)
    report = api.review(tmp_path, **args)
    assert report["status"] == "path_found" and not report["runtime_proven"]
    assert [step["name"] for step in report["path"]] == ["submit", "parse"]
    call, = report["calls"]
    assert (call["local"], call["callee"], call["target_source"]) == ("read", "parse", args["target_source"])
    assert report["import_site"]["exported"] == "decode"
    assert report["import_site"]["target_source"] == args["reexport_source"]
    site = report["reexport_site"]
    assert site["source"] == args["reexport_source"] and site["start_byte"] == 0
    assert site["source_sha256"] == args["reexport_sha256"]
    assert (site["exported"], site["original"], site["target_source"]) == ("decode", "parse", args["target_source"])
    assert report["target_sha256"] == args["target_sha256"]


@pytest.mark.parametrize("caller", [
    BRIDGED.replace("submit(req)", "submit(read)"),
    BRIDGED.replace("read(req)", "const read = other; read(req)"),
    BRIDGED.replace("decode as read", "other as read"),
    BRIDGED.replace("./bridge.js", "./missing.js"),
])
def test_named_reexport_needs_matching_unshadowed_import(tmp_path, caller):
    _unknown(api.review(tmp_path, **_bridge(tmp_path, caller=caller)))


@pytest.mark.parametrize("bridge", [
    BRIDGE.replace("parse", "other"), BRIDGE.replace("./util.js", "./missing.js"),
    BRIDGE.replace("./util.js", "../util.js"), BRIDGE.replace("export", "export type"),
    BRIDGE.replace("parse", "type parse"), BRIDGE + BRIDGE, 'export * from "./util.js";',
])
def test_unverified_reexport(tmp_path, bridge):
    _unknown(api.review(tmp_path, **_bridge(tmp_path, bridge=bridge, ext="ts")))


def test_named_reexport_needs_three_distinct_pinned_sources(tmp_path):
    args = _bridge(tmp_path)
    for changes in ({"reexport_source": None}, {"reexport_sha256": None},
                    {"reexport_source": "util.js"}, {"reexport_source": "../bridge.js"},
                    {"reexport_source": "missing.js"}, {"target_start_byte": 8}):
        _unknown(api.review(tmp_path, **{**args, **changes}))
    (tmp_path / "bridge.js").write_bytes((BRIDGE + " ").encode())
    report = api.review(tmp_path, **args)
    _unknown(report)
    assert report["reasons"] == ["source_mismatch"]


def test_bridge_is_never_discovered_and_drift_discards_witness(tmp_path, monkeypatch):
    args = _bridge(tmp_path)
    calls = []
    capture = api.entries._capture

    def observe(root, source, app):
        calls.append(source)
        binding = capture(root, source, app)
        if source == "bridge.js":
            (root / source).write_bytes(b"// changed after capture")
        return binding

    monkeypatch.setattr(api.entries, "_capture", observe)
    _unknown(api.review(tmp_path, **{k: v for k, v in args.items() if not k.startswith("reexport_")}))
    assert calls == ["api.js", "util.js"]
    report = api.review(tmp_path, **args)
    _unknown(report)
    assert report["reasons"] == ["source_mismatch"]


@pytest.mark.parametrize("ext", ["ts", "mts"])
@pytest.mark.parametrize("marker", ["d", "D"])
def test_review_refuses_declaration_only_bridge(tmp_path, ext, marker):
    bridge = f"bridge.{marker}.{ext}"
    caller = BRIDGED.replace("bridge.js", bridge)
    args = _files(tmp_path, caller, TYPED, ext)
    text = BRIDGE.replace("util.js", "util." + ext).encode()
    (tmp_path / bridge).write_bytes(text)
    report = api.review(tmp_path, **args, reexport_source=bridge, reexport_sha256=sha256(text).hexdigest())
    _unknown(report)
    assert report["reasons"] == ["invalid_selection"]
