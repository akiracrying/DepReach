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
