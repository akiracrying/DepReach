"""Compare the CLI directly with the pinned Express import review."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from tests.test_express_imports import JS, LIB, TS, TYPED, _files, api
from tests.test_routes_express_cli import _args, _cli


def flags(selection):
    return ["--framework", "express", *(part for key, value in selection.items()
                                       if key not in {"source", "app"}
                                       for part in ("--" + key.replace("_", "-"), str(value)))]


@pytest.mark.parametrize("caller,library,ext,local,route", [
    (JS, LIB, "js", "read", "/items"),
    (TS, "// café\n" + TYPED, "ts", "parse", "/v1/items"),
])
def test_module_and_text(tmp_path, monkeypatch, capsys, caller, library, ext, local, route):
    selection = _files(tmp_path, caller, library, ext)
    source = selection["source"]
    args = _args(tmp_path, source, *flags(selection), "--json")
    result = subprocess.run([sys.executable, "-B", "-m", "depreach", *args],
                            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0 and not result.stderr
    report = json.loads(result.stdout)
    assert report == api.review(tmp_path, **selection)
    assert report["status"] == "path_found" and report["runtime_proven"] is False
    assert report["calls"][0]["local"] == local
    text = _cli(tmp_path, monkeypatch, capsys, *flags(selection), source=source)
    assert f"POST {route}" in text and f"parse via {local}" in text
    assert source in text and selection["target_source"] in text
    assert "path_found" in text and "unverified" in text


@pytest.mark.parametrize("change", ["source", "target_source", "offset", "shadow"])
def test_uncertainty_preserves_api_evidence(tmp_path, monkeypatch, capsys, change):
    caller = JS.replace("submit(req)", "submit(read)") if change == "shadow" else JS
    selection = _files(tmp_path, caller)
    if change == "offset":
        selection["target_start_byte"] += 1
    elif change != "shadow":
        path = tmp_path / selection[change]
        path.write_bytes(path.read_bytes() + b"\n")
    args = flags(selection)
    report = json.loads(_cli(tmp_path, monkeypatch, capsys, *args, "--json", code=3))
    assert report == api.review(tmp_path, **selection)
    assert report["status"] == "unknown" and report["runtime_proven"] is False
    assert not report["calls"] and not report["path"]
    text = _cli(tmp_path, monkeypatch, capsys, *args, code=3)
    assert "unknown" in text and report["reasons"][0] in text and "unverified" in text
