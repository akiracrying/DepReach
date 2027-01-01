import json
from unittest.mock import Mock

import pytest

from scripts import fastapi_entries as api


SOURCE = """from fastapi import Depends, FastAPI
from helper import parse
app = FastAPI()

def validate(): parse()
def unrelated(): parse()

@app.get("/items")
@app.post("/items")
def items(key=Depends(validate)): pass

@app.get("/profile", dependencies=[Depends(validate)])
def profile(): parse()
"""
FLAGS = ["--source", "api.py", "--app", "app", "--all-handlers", "--depends", "--target", "helper.parse"]


def _overview(root, capsys, source=SOURCE, code=3):
    (root / "api.py").write_text(source, encoding="utf-8")
    (root / "helper.py").write_text("raise AssertionError('never import')\ndef parse(): pass\n")
    assert api.main([str(root), *FLAGS]) == code
    output = capsys.readouterr()
    assert not output.err and str(root) not in output.out
    return json.loads(output.out)


def test_shared_provider_and_routes_use_one_snapshot(tmp_path, capsys, monkeypatch):
    for name in ("_capture", "build_python_graph", "select_entrypoints"):
        monkeypatch.setattr(api, name, Mock(wraps=getattr(api, name)))
    result = _overview(tmp_path, capsys, code=0)
    api._capture.assert_called_once()
    api.build_python_graph.assert_called_once()
    calls = api.select_entrypoints.call_args_list
    assert sorted(call.args[1] for call in calls) == [["api.items"], ["api.profile"], ["api.validate"]]
    assert all(call.args[0] is calls[0].args[0] for call in calls)
    items, profile = result["handler_reviews"]
    assert [(row["verb"], row["route"]) for row in items["routes"]] == [("GET", "/items"), ("POST", "/items")]
    assert items["status"] == "no_path_found" and not items["path"]
    assert profile["path"] == ["api.profile", "helper.parse"]
    first, second = result["injection_reviews"]
    assert [(row["handler"], row["providers"][0]["origin"]) for row in (first, second)] == [
        ("api.items", "parameter"), ("api.profile", "decorator"),
    ]
    assert [row["providers"][0]["depends_line"] for row in (first, second)] == [10, 12]
    assert result["provider_path_reviews"] == [
        dict(provider="api.validate", target="helper.parse", status="path_found", reasons=[],
             runtime_proven=False, path=["api.validate", "helper.parse"])
    ]
    assert "api.unrelated" not in json.dumps(result)
    assert result == api.discover(tmp_path, "api.py", "app", all_handlers=True, depends=True, target="helper.parse")
    plain = api.discover(tmp_path, "api.py", "app", all_handlers=True, target="helper.parse")
    assert plain == {k: v for k, v in result.items() if k not in ("injection_reviews", "provider_path_reviews")}


def test_dynamic_site_preserves_known_provider_and_direct_paths(tmp_path, capsys):
    source = SOURCE.replace("key=Depends(validate)", "key=Depends(validate), extra=Depends(factory())")
    result = _overview(tmp_path, capsys, source)
    first, second = result["injection_reviews"]
    assert first["status"] == "partial" and first["reasons"] == ["dynamic_provider"]
    assert second["status"] == "providers_found"
    assert result["provider_path_reviews"][0]["path"] == ["api.validate", "helper.parse"]
    assert result["handler_reviews"][1]["status"] == "path_found"


def test_speculative_provider_path_keeps_overview_incomplete(tmp_path, capsys):
    source = SOURCE.replace("validate(): parse()", "validate(): register(parse)")
    result = _overview(tmp_path, capsys, source)
    provider, = result["provider_path_reviews"]
    assert provider["status"] == "unknown" and not provider["path"]
    assert "speculative_path_only" in provider["reasons"]


def test_overview_never_retries_failed_capture(tmp_path, capsys, monkeypatch):
    capture = Mock(side_effect=OSError)
    monkeypatch.setattr(api, "_capture", capture)
    result = _overview(tmp_path, capsys)
    capture.assert_called_once()
    assert not result["provider_path_reviews"]
    for row in result["handler_reviews"] + result["injection_reviews"]:
        assert row["status"] == "unknown" and row["reasons"] == ["graph_input_unavailable"]


def test_provider_budget_keeps_unreviewed_sites_explicit(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(api, "_MAX_PROVIDER_PATHS", 1)
    source = SOURCE.replace("dependencies=[Depends(validate)]", "dependencies=[Depends(unrelated), Depends(validate)]")
    result = _overview(tmp_path, capsys, source)
    assert [row["provider"] for row in result["provider_path_reviews"]] == ["api.validate"]
    profile = result["injection_reviews"][1]
    assert profile["status"] == "partial" and profile["reasons"] == ["provider_path_limit"]
    assert [row["function"] for row in profile["providers"]] == ["api.unrelated", "api.validate"]


@pytest.mark.parametrize("extra", [["--handler", "api.items"], ["--provider", "api.validate"], ["--depends"]])
def test_overview_rejects_conflicting_selectors(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        api.main([str(tmp_path), *FLAGS, *extra])
    assert exc.value.code == 2
