import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from scripts import express_entries as api


JS = '''const express = require("express");
const app = express();
const router = express.Router();
function submit() { parse(); }
function parse() {}
router.post("/items", submit);
app.use("/v1", router);
'''
TS = '''import express, { Router as makeRouter } from "express";
const app = express();
const router = makeRouter();
export async function submit(req: Request) { parse(req); }
function parse(req: Request) {}
app.use("/v1", router);
router.post("/items", submit);
'''


def _scan(root, text):
    (root / "api.js").write_text(text, encoding="utf-8")
    return api.discover(root, "api.js", "app", target="parse")


@pytest.mark.parametrize("filename,source,mount,registration", [
    ("api.js", JS, 7, 6), ("api.ts", TS, 6, 7),
    ("api.ts", TS.replace("makeRouter()", "express.Router()"), 6, 7),
])
def test_unified_cli_reviews_handler_without_mount_edge(tmp_path, filename, source, mount, registration):
    (tmp_path / filename).write_text(source + "throw Error('never execute');", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-B", "-m", "depreach", "routes", str(tmp_path), "--framework", "express",
         "--source", filename, "--app", "app", "--target", "parse", "--json"],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, (result.stderr, result.stdout)
    report = json.loads(result.stdout)
    assert report["entries"] == [dict(verb="POST", route="/v1/items", handler="submit", definition_line=4,
                                      registration_line=registration, router="router", router_line=3,
                                      router_route="/items", mount_prefix="/v1", mount_line=mount)]
    review, = report["handler_reviews"]
    assert review["routes"] == report["entries"]
    assert [row["name"] for row in review["path"]] == ["submit", "parse"]
    assert [call["line"] for call in review["calls"]] == [4]


def test_two_mounts_and_unrelated_router_use_one_capture(tmp_path, monkeypatch):
    for name in ("_capture", "parse_javascript", "trace_paths"):
        monkeypatch.setattr(api, name, Mock(wraps=getattr(api, name)))
    result = _scan(tmp_path, JS + """app.use("/v2/", router);
const unused = express.Router();
unused.get("/hidden", submit);
""")
    for name in ("_capture", "parse_javascript", "trace_paths"):
        getattr(api, name).assert_called_once()
    assert [row["route"] for row in result["entries"]] == ["/v1/items", "/v2/items"]
    review, = result["handler_reviews"]
    assert len(review["routes"]) == 2


@pytest.mark.parametrize("change", [
    "router = fake;", "router.post = fake;", "const alias = router; alias.post = fake;",
    "express.Router = fake;", "const alias = express; alias.Router = fake;",
    "require('express').Router = replacement;", "Object.assign(router, other);", "const router = other;",
])
def test_uncertain_router_keeps_independent_app_route(tmp_path, change):
    result = _scan(tmp_path, JS + change + "\napp.get('/ok', submit);")
    assert result["status"] == "partial" and result["reasons"]
    assert [row["route"] for row in result["entries"]] == ["/ok"]


@pytest.mark.parametrize("replacement", [
    "app.use(prefix, router);", "app.use('/x/' + key, router);", "app.use('/:id', router);",
    "if (enabled) app.use('/v1', router);", "other.use('/v1', router);",
    "app.use('/v1', other);", "app.use('/v1', middleware, router);", "",
])
def test_unverified_mount_does_not_select_handler(tmp_path, replacement):
    result = _scan(tmp_path, JS.replace('app.use("/v1", router);', replacement))
    assert result["status"] == "unknown" and result["reasons"]
    assert not result["entries"] and not result["handler_reviews"]


def test_collision_with_app_route_withholds_both(tmp_path):
    result = _scan(tmp_path, JS + "app.post('/v1/items', submit);")
    assert not result["entries"] and result["reasons"] == ["ambiguous_route"]


def test_expansion_bound_counts_each_mount(tmp_path):
    source = JS + "".join(f"app.use('/m{i}', router);\n" for i in range(23))
    source += "".join(f"router.post('/r{i}', submit);\n" for i in range(22))
    report = _scan(tmp_path, source)
    assert not report["entries"] and report["reasons"] == ["registration_limit"]


def test_direct_commonjs_router_and_name_bound(tmp_path):
    source = JS.replace("express.Router()", "require('express').Router()")
    assert _scan(tmp_path, source)["entries"][0]["route"] == "/v1/items"
    assert not _scan(tmp_path, source.replace("router", "r" * 129))["entries"]


def test_unified_cli_abstains_on_dynamic_prefix(tmp_path):
    (tmp_path / "api.js").write_text(JS.replace('"/v1"', "prefix"), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-B", "-m", "depreach", "routes", str(tmp_path), "--framework", "express",
         "--source", "api.js", "--app", "app", "--target", "parse", "--json"],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 3, (result.stderr, result.stdout)
    report = json.loads(result.stdout)
    assert "unsupported_mount" in report["reasons"]
    assert not report["entries"] and not report["handler_reviews"]


@pytest.mark.parametrize("filename", ["api.js", "api.ts"])
def test_shared_default_import_router_replacement(tmp_path, filename):
    source = JS.replace('const express = require("express");', 'import express, { default as other } from "express";')
    path = tmp_path / filename
    path.write_text(source, encoding="utf-8")
    control = api.discover(tmp_path, filename, "app", target="parse")
    assert control["entries"][0]["route"] == "/v1/items"
    assert control["handler_reviews"][0]["status"] == "path_found"

    replacement = "other.Router = () => Object.assign(function noop(){}, {post(){}});"
    path.write_text(source.replace("const router", replacement + "\nconst router"), encoding="utf-8")
    result = api.discover(tmp_path, filename, "app", target="parse")
    assert result["status"] == "unknown" and result["reasons"] == ["ambiguous_router_factory"]
    assert not result["entries"] and not result["handler_reviews"]


@pytest.mark.parametrize("filename", ["api.js", "api.ts"])
@pytest.mark.parametrize("imports,change", [
    ('import express from "express"; import * as other from "express";',
     "other.default.Router = () => Object.assign(function noop(){}, {post(){}});"),
    ('import express, * as other from "express";', "configure(other);"),
])
def test_unverified_express_namespace_preserves_direct_routes(tmp_path, filename, imports, change):
    source = JS.replace('const express = require("express");', 'import express from "express";')
    source += "function health() {}\napp.get('/health', health);"
    path = tmp_path / filename
    path.write_text(source, encoding="utf-8")
    control = api.discover(tmp_path, filename, "app", target="parse")
    assert control["status"] == "candidates"
    assert [row["route"] for row in control["entries"]] == ["/v1/items", "/health"]
    assert control["handler_reviews"][0]["status"] == "path_found"

    changed = source.replace('import express from "express";', imports)
    path.write_text(changed.replace("const router", change + "\nconst router"), encoding="utf-8")
    report = api.discover(tmp_path, filename, "app", target="parse")
    assert report["status"] == "partial" and report["reasons"] == ["ambiguous_router_factory"]
    assert [row["route"] for row in report["entries"]] == ["/health"]
    assert [row["handler"] for row in report["handler_reviews"]] == ["health"]
