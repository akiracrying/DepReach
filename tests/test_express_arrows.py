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
from scripts import express_paths


TS = """import express from "express";
const app = express();
const router = express.Router();
const submit = async (req: Request) => parse(req);
function parse(req: Request) {}
router.post("/items", submit);
app.use("/v1", router);
"""
JS = TS.replace(": Request", "").replace("async (req) => parse(req)", "req => { parse(req); }")


@pytest.mark.parametrize("filename,source", [("api.ts", TS), ("api.js", JS)])
@pytest.mark.parametrize("mounted", [True, False])
def test_arrow_cli_positions(tmp_path, filename, source, mounted):
    if not mounted:
        source = source.replace("router.post", "app.post").split("app.use")[0]
    (tmp_path / filename).write_text(source, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-B", "-m", "depreach", "routes", str(tmp_path), "--framework", "express",
         "--source", filename, "--app", "app", "--target", "parse", "--json"],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, (result.stderr, result.stdout)
    report = json.loads(result.stdout)
    review, = report["handler_reviews"]
    entry, = review["routes"]
    assert entry["route"] == ("/v1/items" if mounted else "/items")
    assert entry["registration_line"] == 6 and entry["definition_line"] == 4
    assert [(row["name"], row["line"]) for row in review["path"]] == [("submit", 4), ("parse", 5)]
    raw = (tmp_path / filename).read_bytes()
    assert review["path"][0]["start_byte"] == raw.index(b"async" if filename == "api.ts" else b"req =>")
    call, = review["calls"]
    assert call["line"] == 4 and call["start_byte"] == raw.index(b"parse(req)")
    assert not review["runtime_proven"]


def _scan(root, text, handler="submit"):
    (root / "api.js").write_text(text, encoding="utf-8")
    return api.discover(root, "api.js", "app", handler=handler, target="parse")


@pytest.mark.parametrize("body", [
    "parse => parse()", "() => { const parse = other; parse(); }",
    "() => schedule(() => parse())", "() => () => parse()", "({parse}) => parse()",
])
def test_shadowed_or_nested_call_is_unknown(tmp_path, body):
    review = _scan(tmp_path, JS.replace("req => { parse(req); }", body))["path_review"]
    assert review["routes"] and review["status"] == "unknown"
    assert not review["calls"] and not review["path"]


@pytest.mark.parametrize("source", [
    JS + "submit = other;", JS + "const submit = () => parse();",
    JS.replace("const submit", "let submit"), JS.replace(", submit);", ", () => parse());"),
    JS.replace('router.post("/items", submit);', "").replace("const submit", "router.post('/x', submit); const submit"),
])
def test_unverified_arrow_not_registered(tmp_path, source):
    report = _scan(tmp_path, source)
    assert not report["entries"] and report["path_review"]["status"] == "unknown"


def test_arrow_single_selection_and_mixed_budget(tmp_path, monkeypatch):
    text = JS.replace("const submit", "export const submit") + """function second() { parse(); }
app.get("/other", second);
"""
    assert _scan(tmp_path, text)["path_review"]["status"] == "path_found"
    monkeypatch.setattr(express_paths, "MAX_CALLS", 1)
    monkeypatch.setattr(api, "_capture", Mock(wraps=api._capture))
    first, second = _scan(tmp_path, text, None)["handler_reviews"]
    api._capture.assert_called_once()
    assert first["status"] == "path_found"
    assert second["status"] == "unknown" and second["reasons"] == ["overview_call_limit"]
