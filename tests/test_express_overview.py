from unittest.mock import Mock

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from scripts import express_entries as entries
from scripts import express_paths as paths


SOURCE = """const express = require("express");
const app = express();
function submit() { validate(); }
function validate() { parse(); }
function parse() {}
function status() {}
app.post("/items", submit);
app.put("/items", submit);
app.get("/status", status);
"""


def _overview(root, text=SOURCE):
    (root / "api.js").write_text(text, encoding="utf-8")
    return entries.discover(root, "api.js", "app", target="parse")


def test_review_groups_routes_in_one_capture(tmp_path, monkeypatch):
    for name in ("_config", "parse_javascript", "JavaScriptBindings"):
        monkeypatch.setattr(entries, name, Mock(wraps=getattr(entries, name)))
    monkeypatch.setattr(paths, "_definitions", Mock(wraps=paths._definitions))
    report = _overview(tmp_path)
    for name in ("_config", "parse_javascript", "JavaScriptBindings"):
        getattr(entries, name).assert_called_once()
    paths._definitions.assert_called_once()
    assert "path_review" not in report and report["status"] == "candidates"
    submit, status = report["handler_reviews"]
    assert submit["routes"] == report["entries"][:2]
    assert [row["verb"] for row in submit["routes"]] == ["POST", "PUT"]
    assert [row["name"] for row in submit["path"]] == ["submit", "validate", "parse"]
    assert status["handler"] == "status" and status["status"] == "unknown"
    assert status["reasons"] == ["no_direct_path_observed"] and not status["path"]


def test_overview_retains_only_unambiguous_routes(tmp_path):
    report = _overview(tmp_path, SOURCE + "app.post('/items', status);")
    assert report["status"] == "partial" and report["reasons"] == ["ambiguous_route"]
    assert [row["verb"] for review in report["handler_reviews"] for row in review["routes"]] == ["PUT", "GET"]
    empty = _overview(tmp_path, SOURCE.split("app.post")[0])
    assert empty["status"] == "unknown" and not empty["handler_reviews"]


def test_shared_call_budget_does_not_restart_for_each_handler(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "MAX_CALLS", 3)
    monkeypatch.setattr(paths, "_callee", Mock(wraps=paths._callee))
    monkeypatch.setattr(paths, "_calls", Mock(wraps=paths._calls))
    report = _overview(tmp_path, SOURCE.replace("status() {}", "status() { validate(); }"))
    first, second = report["handler_reviews"]
    assert first["status"] == "path_found"
    assert second["status"] == "unknown" and second["reasons"] == ["overview_call_limit"]
    assert not second["calls"] and not second["path"]
    assert paths._callee.call_count == 3
    assert paths._calls.call_count == 3


def test_real_limit_keeps_earlier_witnesses(tmp_path):
    text = SOURCE.replace("validate() { parse();", "validate() {" + "other();" * 100 + "parse();")
    for index in range(50):
        text += f"function h{index}() {{ validate(); }}\napp.get('/{index}', h{index});\n"
    report = _overview(tmp_path, text)
    reviews = report["handler_reviews"]
    assert len(reviews) == 52 and reviews[0]["status"] == "path_found"
    assert reviews[-1]["reasons"] == ["overview_call_limit"] and not reviews[-1]["path"]
