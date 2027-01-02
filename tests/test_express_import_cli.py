"""Compare the CLI directly with the pinned Express import review."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from tests.test_express_imports import JS, LIB, TS, TYPED, VIA_JS, VIA_TS, _bridge, _files, api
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


@pytest.mark.parametrize("caller,library,ext,alias", [
    (VIA_JS, LIB, "js", "read"), (VIA_TS, "// café\n" + TYPED, "ts", "parse"),
])
def test_via_ordered_calls(tmp_path, monkeypatch, capsys, caller, library, ext, alias):
    selection = _files(tmp_path, caller, library, ext)
    source = selection["source"]
    args = [*flags(selection), "--via", "prepare"]
    report = json.loads(_cli(tmp_path, monkeypatch, capsys, *args, "--json", source=source))
    assert report == api.review(tmp_path, **selection, helper="prepare")
    assert report["status"] == "path_found" and report["runtime_proven"] is False
    assert report["import_site"]["local"] == alias
    text = _cli(tmp_path, monkeypatch, capsys, *args, source=source)
    first, second = report["calls"]
    _, helper, export = report["path"]
    edge1 = f"{source}:{first['line']} | submit -> {source}:{helper['line']} prepare"
    edge2 = f"{source}:{second['line']} | prepare -> util.{ext}:{export['line']} parse via {alias}"
    assert text.index(edge1) < text.index(edge2) and "unverified" in text
    direct = _cli(tmp_path, monkeypatch, capsys, *flags(selection), "--json", source=source, code=3)
    assert json.loads(direct) == api.review(tmp_path, **selection)


@pytest.mark.parametrize("case", ["shadow", "source", "target_source", "callback", "skip", "limit"])
def test_via_unknown(tmp_path, monkeypatch, capsys, case):
    caller = {"shadow": VIA_JS.replace("submit(req)", "submit(prepare)"),
              "callback": VIA_JS.replace("read(req)", "later(() => read(req))"), "skip": JS}.get(case, VIA_JS)
    selection = _files(tmp_path, caller)
    if case in {"source", "target_source"}:
        path = tmp_path / selection[case]
        path.write_bytes(path.read_bytes() + b"\n")
    if case == "limit":
        monkeypatch.setattr(api.paths, "MAX_CALLS", 1)
    args = [*flags(selection), "--via", "prepare"]
    report = json.loads(_cli(tmp_path, monkeypatch, capsys, *args, "--json", code=3))
    assert report == api.review(tmp_path, **selection, helper="prepare")
    assert report["status"] == "unknown" and not report["calls"] and not report["path"]
    text = _cli(tmp_path, monkeypatch, capsys, *args, code=3)
    assert "unknown" in text and report["reasons"][0] in text and "Required helper | prepare" in text


@pytest.mark.parametrize("extra", [
    ["--via", "prepare"], ["--depends"], ["--provider", "prepare"], ["--json", "--json"],
    ["--handler", "submit"], ["--target-start-byte", "7"],
])
def test_via_incompatible_flags(tmp_path, extra):
    from scripts import routes

    pins = flags(_files(tmp_path, VIA_JS))
    with pytest.raises(SystemExit) as exc:
        routes.main(_args(tmp_path, "api.js", *pins, "--via", "prepare", *extra)[1:])
    assert exc.value.code == 2


@pytest.mark.parametrize("framework", ["express", "fastapi"])
def test_via_requires_sibling_pins(tmp_path, framework):
    from scripts import routes

    with pytest.raises(SystemExit) as exc:
        routes.main(_args(tmp_path, "api.js", "--framework", framework, "--target", "parse", "--via", "prepare")[1:])
    assert exc.value.code == 2


def test_review_pinned_reexport(tmp_path, monkeypatch, capsys):
    selection = _bridge(tmp_path)
    args = flags(selection)
    report = json.loads(_cli(tmp_path, monkeypatch, capsys, *args, "--json"))
    assert report == api.review(tmp_path, **selection)
    assert "Re-export | bridge.js:1 parse as decode" in _cli(tmp_path, monkeypatch, capsys, *args)
    (tmp_path / "bridge.js").unlink()
    missing = json.loads(_cli(tmp_path, monkeypatch, capsys, *args, "--json", code=3))
    assert missing["status"] == "unknown" and not missing["calls"]


@pytest.mark.parametrize("extra", [
    ["--reexport-source", "bridge.js"], ["--reexport-sha256", "0" * 64],
    ["--reexport-source", "api.js", "--reexport-sha256", "0" * 64],
    ["--reexport-source", "bridge.js", "--reexport-sha256", "A" * 64],
    ["--reexport-source", "bridge.js", "--reexport-sha256", "0" * 64, "--reexport-source", "other.js"],
])
def test_reexport_refuses_partial_or_ambiguous_selection(tmp_path, extra):
    from scripts import routes

    with pytest.raises(SystemExit) as exc:
        routes.main(_args(tmp_path, "api.js", *flags(_files(tmp_path)), *extra)[1:])
    assert exc.value.code == 2
