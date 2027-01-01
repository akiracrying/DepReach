import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

import depreach


JS = '''const express = require("express");
const app = express();
function submit() { validate(); }
function validate() { parse(); }
function parse() {}
app.post("/items", submit);
'''
TS = '''import express from "express";
const app = express();
export async function submit(req: Request) { validate(req); }
function validate(req: Request) { parse(req); }
function parse(req: Request) {}
app.post("/items", submit);
'''
REVIEW = ["--handler", "submit", "--target", "parse"]


@pytest.fixture
def parser():
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_javascript")
    pytest.importorskip("tree_sitter_typescript")
    from scripts import express_entries
    return express_entries


def _args(root, source, *flags):
    return ["routes", str(root), "--source", source, "--app", "app", *flags]


def _cli(root, monkeypatch, capsys, *flags, code=0, source="api.js"):
    monkeypatch.setattr(sys, "argv", ["depreach", *_args(root, source, *flags)])
    assert depreach.main() == code
    output = capsys.readouterr()
    assert not output.err and str(root) not in output.out
    return output.out


@pytest.mark.parametrize("filename,text", [("api.js", JS), ("api.ts", TS)])
@pytest.mark.parametrize("flags", [[], REVIEW])
def test_express_module_cli_preserves_json(tmp_path, parser, filename, text, flags):
    (tmp_path / filename).write_text(text + "throw Error('never execute');", encoding="utf-8")
    args = _args(tmp_path, filename, "--framework", "express", *flags, "--json")
    result = subprocess.run([sys.executable, "-B", "-m", "depreach", *args],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, (result.stderr, result.stdout)
    expected = parser.discover(tmp_path, filename, "app", **({"handler": "submit", "target": "parse"} if flags else {}))
    assert json.loads(result.stdout) == expected
    assert expected["entries"][0]["handler"] == "submit"
    if flags:
        assert [row["name"] for row in expected["path_review"]["path"]] == ["submit", "validate", "parse"]


def test_single_capture_and_terminal_safe_evidence(tmp_path, parser, monkeypatch, capsys):
    text = JS.replace("/items", "/[red]\u2603").replace("validate", "v\u00e9rifier")
    (tmp_path / "api.js").write_text(text, encoding="utf-8")
    capture = Mock(wraps=parser._capture)
    monkeypatch.setattr(parser, "_capture", capture)
    output = _cli(tmp_path, monkeypatch, capsys, "--framework", "express", *REVIEW)
    capture.assert_called_once()
    assert output.isascii() and r"POST /[red]\u2603 (line 6) | submit (definition line 3)" in output
    assert r"submit -> v\u00e9rifier (line 3," in output and r"v\u00e9rifier -> parse (line 4," in output
    assert "path_found" in output and "unverified" in output
    output = _cli(tmp_path, monkeypatch, capsys, "--framework", "express", "--handler", "bad\x1b\ninjected",
                  "--target", "parse", code=3)
    assert "handler_not_discovered" in output and "\x1b" not in output and "\ninjected" not in output


@pytest.mark.parametrize("text,reason,status", [
    (JS + "app.get(path, submit);", "unsupported_route", "path_found"),
    (JS.replace("submit()", "submit(validate)"), "shadowed_call", "unknown"),
])
def test_incomplete_review_retains_evidence(tmp_path, parser, monkeypatch, capsys, text, reason, status):
    (tmp_path / "api.js").write_text(text, encoding="utf-8")
    flags = ["--framework", "express", *REVIEW]
    output = _cli(tmp_path, monkeypatch, capsys, *flags, code=3)
    assert reason in output and status in output
    report = json.loads(_cli(tmp_path, monkeypatch, capsys, *flags, "--json", code=3))
    assert report == parser.discover(tmp_path, "api.js", "app", handler="submit", target="parse")


def test_fastapi_default_and_explicit_do_not_need_express_parser(tmp_path, monkeypatch, capsys):
    (tmp_path / "api.py").write_text('from fastapi import FastAPI\napp = FastAPI()\n@app.get("/")\ndef hello(): pass\n')
    monkeypatch.setitem(sys.modules, "scripts.express_entries", None)
    default = _cli(tmp_path, monkeypatch, capsys, "--json", source="api.py")
    explicit = _cli(tmp_path, monkeypatch, capsys, "--framework", "fastapi", "--json", source="api.py")
    assert default == explicit and json.loads(default)["entries"][0]["function"] == "api.hello"


def test_unavailable_parser_is_inconclusive(tmp_path, monkeypatch, capsys):
    from scripts import javascript_syntax

    (tmp_path / "api.js").write_text(JS)
    monkeypatch.setattr(javascript_syntax, "_parser", Mock(side_effect=RuntimeError("private path")))
    flags = ["--framework", "express"]
    output = _cli(tmp_path, monkeypatch, capsys, *flags, code=3)
    assert "parser_unavailable" in output and "depreach[node]" in output and "private path" not in output
    report = json.loads(_cli(tmp_path, monkeypatch, capsys, *flags, "--json", code=3))
    assert report["status"] == "unknown" and report["reasons"] == ["parser_unavailable"]


@pytest.mark.parametrize("flags", [
    ["--depends"], ["--provider", "check"], ["--handler", "submit"], ["--target", "parse", "--depends"],
    [*REVIEW, "--handler", "submit"], [*REVIEW, "--target", "parse"], [*REVIEW, "--depends"],
    ["--framework", "fastapi"], ["--framework", "express"],
])
def test_invalid_express_selectors_are_usage_errors(tmp_path, monkeypatch, flags):
    args = _args(tmp_path, "api.js", "--framework", "express", *flags)
    monkeypatch.setattr(sys, "argv", ["depreach", *args])
    with pytest.raises(SystemExit) as exc:
        depreach.main()
    assert exc.value.code == 2


@pytest.mark.parametrize("filename,source", [("api.js", JS), ("api.ts", TS)])
def test_express_overview_cli(tmp_path, parser, monkeypatch, capsys, filename, source):
    text = source + "app.put('/items', submit);\nfunction status() {}\napp.get('/status', status);\n"
    (tmp_path / filename).write_text(text, encoding="utf-8")
    flags = ["--framework", "express", "--target", "parse"]
    args = _args(tmp_path, filename, *flags, "--json")
    result = subprocess.run([sys.executable, "-B", "-m", "depreach", *args],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60)
    assert result.returncode == 3, result.stderr
    report = json.loads(result.stdout)
    assert report == parser.discover(tmp_path, filename, "app", target="parse")
    output = _cli(tmp_path, monkeypatch, capsys, *flags, source=filename, code=3)
    assert output.count("Static review | submit") == 1
    assert "PUT /items" in output and "POST /items" in output and "submit -> validate" in output
    assert "Static review | status" in output and "no_direct_path_observed" in output


def test_overview_exit_requires_complete_discovery_and_paths(tmp_path, parser, monkeypatch, capsys):
    from scripts import express_paths

    flags = ["--framework", "express", "--target", "parse"]
    source = tmp_path / "api.js"
    source.write_text(JS)
    assert "path_found" in _cli(tmp_path, monkeypatch, capsys, *flags)
    source.write_text(JS + "app.get(dynamic, submit);")
    assert "unsupported_route" in _cli(tmp_path, monkeypatch, capsys, *flags, code=3)
    source.write_text(JS)
    monkeypatch.setattr(express_paths, "MAX_CALLS", 1)
    assert "overview_call_limit" in _cli(tmp_path, monkeypatch, capsys, *flags, code=3)
