"""Trace selected Elixir modules without running a VM or loading Mix projects."""
from pathlib import Path

import pytest

from scripts import ci, ci_data, watch
from tests.test_ci import read, write
from tests.test_ci_erlang_calls import _beam, _digest
from tests.test_ci_hex import _CODEC
from tests.test_ci_mix_build import _prepare as _mix
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_APP = "Elixir.Demo.App"
_BRIDGE = "Elixir.Sample.Bridge"
_LEAF = "Elixir.Sample.Codec"


def _prepare(tmp_path, case="direct"):
    args = _mix(tmp_path)
    directory = tmp_path / "modules"
    directory.mkdir()
    entries = []

    def add(module, app, function, **kwargs):
        path = directory / (module + ".beam")
        path.write_bytes(_beam(module, function, **kwargs))
        entries.append({"app": app, "module": module, "sha256": _digest(path)})

    add(_APP, None, "start", dynamic=case == "dynamic",
        remote=None if case in ("dynamic", "unused") else (_BRIDGE, "forward"))
    add(_BRIDGE, "private_gateway", "forward",
        remote=("Elixir.Other.Codec" if case == "missing" else _LEAF, "encode"))
    add(_LEAF, "local_codec", "encode", exported=case != "private")
    review = write(tmp_path / "review.json", {
        "format": "depreach.elixir.review", "schema_version": 1, "otp": 27,
        "lock_sha256": _digest(tmp_path / "source/mix.lock"), "mix_build_sha256": _digest(tmp_path / "build.json"),
        "modules": entries,
        "entry": {"module": _APP, "function": "start", "arity": 2 if case == "dynamic" else 0},
        "targets": [{"app": "local_codec", "purl": _CODEC, "advisory": "TEST-Other" if case == "other" else "TEST-Hex",
                     "module": _LEAF, "function": "encode", "arity": 0}],
    })
    return [*args[:-2], "--elixir-beams", str(directory), "--elixir-reviewed-targets", str(review), *args[-2:]]


@pytest.mark.parametrize("case,status", [
    ("direct", "reachable"), ("unused", "no_path_found"), ("dynamic", "unknown"), ("other", "unsupported"),
    ("missing", "unknown"), ("private", "unknown"),
])
def test_reviewed_mix_application_path(tmp_path, case, status):
    argv = _prepare(tmp_path, case)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    row, = read(out / "findings.json")
    project, = read(out / "summary.json")["projects"]
    assert project["elixir_calls"]["scope"] == "elixir_beam_static_v1"
    assert project["elixir_calls"]["mix_build_sha256"] == project["mix_build"]["build_sha256"]
    assert row["reachability"]["status"] == "unsupported" and "erlang_call_evidence" not in row
    proof = row["elixir_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    route, = row["dependency_paths"]
    assert route["status"] == "resolved" and len(route["steps"]) == 2
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["elixir_call_evidence"] == proof
    assert "Elixir static call review" in (out / "summary.md").read_text(encoding="utf-8")
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Elixir static call review" in page and "Mix production" in page
    for report in out.rglob("*"):
        if report.is_file():
            assert not any(token in report.read_bytes() for token in (b"private_gateway", b"local_codec"))
    if status == "reachable":
        witness, = proof["witnesses"]
        assert witness["component_ref"] == route["component_ref"]
        assert [(s["module"], s["function"], s["arity"], s["offset"]) for s in witness["steps"]] == [
            (_APP, "start", 0, 8), (_BRIDGE, "forward", 0, 8), (_LEAF, "encode", 0, None)]
        assert "Elixir.Sample.Codec.encode/0" in page and "call_ext_only" in page
    else:
        assert proof["witnesses"] == []
    if status == "unknown":
        assert {"private": "unexported_call", "missing": "unresolved_call",
                "dynamic": "dynamic_apply"}[case] in proof["reasons"]


@pytest.mark.parametrize("damage", ["entry", "target", "app", "module", "duplicate", "missing", "slot", "otp",
                                    "digest", "lock", "format", "selection", "trailing", "module_info", "protocol"])
def test_review_requires_exact_elixir_modules_and_mix_selection(tmp_path, damage, monkeypatch):
    argv = _prepare(tmp_path)
    review = tmp_path / "review.json"
    data = read(review)
    target, = data["targets"]
    if damage == "entry":
        data["entry"] = {k: target[k] for k in ("module", "function", "arity")}
    elif damage == "target":
        target["arity"] = 1
    elif damage == "app":
        target["app"] = "private_gateway"
    elif damage == "module":
        target["module"] = "codec"
    elif damage == "duplicate":
        data["modules"].append(data["modules"][0])
    elif damage == "missing":
        data["modules"].pop()
    elif damage == "slot":
        data["modules"][1]["app"] = "private_org"
    elif damage == "otp":
        data["otp"] = 26
    elif damage == "digest":
        data["mix_build_sha256"] = "e" * 64
    elif damage == "lock":
        data["lock_sha256"] = "f" * 64
    elif damage == "format":
        data["format"] = "depreach.erlang.review"
    elif damage == "selection":
        data["rebar_build_sha256"] = data.pop("mix_build_sha256")
    elif damage == "trailing":
        path = tmp_path / "modules" / (_LEAF + ".beam")
        path.write_bytes(path.read_bytes() + b"x")
        data["modules"][-1]["sha256"] = _digest(path)
    else:
        function = "module_info" if damage == "module_info" else "__protocol__"
        path = tmp_path / "modules" / (_LEAF + ".beam")
        path.write_bytes(_beam(_LEAF, function))
        data["modules"][-1]["sha256"] = _digest(path)
        target["function"] = function
    write(review, data)
    monkeypatch.setattr(ci_data.Advisories, "prefetch", lambda *_: pytest.fail("unexpected prefetch"))
    assert ci.main(argv) == 4
    assert not (Path(argv[-1]) / "findings.json").exists()


def test_mix_recheck_retains_inventory_without_reusing_call_paths(tmp_path):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    refreshed = tmp_path / "watch"
    assert watch.main([str(out), *argv[1:4], "-o", str(refreshed)]) == 0
    before, = read(out / "findings.json")
    after, = read(refreshed / "findings.json")
    assert after["dependency_paths"] == before["dependency_paths"] and "elixir_call_evidence" not in after
    assert "elixir_calls" not in read(refreshed / "summary.json")["projects"][0]
