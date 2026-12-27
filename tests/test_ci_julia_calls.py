"""Bind portable Julia token exports to reviewed package methods and exact owners."""
from pathlib import Path

import pytest

from scripts import ci, ci_data
from tests.test_ci import read, write
from tests.test_ci_julia_build import _CODEC, _DEP, _PRIVATE, _ROOT, _prepare as _inventory, _sha
from tests.test_fleet import offline
from tests.test_julia_syntax import _tokens


pytestmark = pytest.mark.usefixtures("offline")
_APP = "module Demo\nimport Gateway\nstart(x) = Gateway.forward(x)\nend\n"
_BRIDGE = "module Gateway\nimport Codec_jll\nexport forward\nforward(x) = helper(x)\nhelper(x) = Codec_jll.encode(x)\nend\n"
_LEAF = "module Codec_jll\nexport encode\nencode(x) = x\nencode(x, y) = y\nend\n"


def _prepare(root, *, case="direct", app=_APP, bridge=_BRIDGE, leaf=_LEAF, mode="approved"):
    argv = _inventory(root, mode=mode)
    sources = root / "units"
    sources.mkdir()
    if case == "typed":
        leaf = leaf.replace("encode(x) = x", "encode(x) = x\nencode(x::Int) = x")
    units = []
    for name, purl, text in (("Demo", None, app), ("Gateway", _ROOT, bridge), ("Codec_jll", _DEP, leaf)):
        path = sources / f"{name}.jl"
        raw = text.encode("utf-8")
        path.write_bytes(raw)
        units.append(dict(file=path.name, purl=purl, sha256=_sha(path), tokens=_tokens(raw)))
    calls = write(root / "calls.json", dict(format="depreach.julia.calls", schema_version=1,
                                             julia_version="1.13.5", units=units))
    review = write(root / "review.json", {
        "format": "depreach.julia.review", "schema_version": 1,
        "julia_build_sha256": _sha(root / "approval.json"), "calls_sha256": _sha(calls),
        "entry": {"symbol": "start", "arity": 1, "sha256": units[0]["sha256"]},
        "targets": [{"purl": _DEP, "advisory": "TEST-Other" if case == "other" else "TEST-Julia",
                     "symbol": "encode", "arity": 2 if case == "alternate" else 1, "sha256": units[2]["sha256"]}],
    })
    return [*argv[:-2], "--julia-sources", str(sources), "--julia-calls", str(calls),
            "--julia-reviewed-targets", str(review), *argv[-2:]]


def _scan(argv):
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    row, = read(saved / "findings.json")
    assert summary["exit_code"] == 1 and row["purl"] == _DEP
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    proof = row["julia_call_evidence"]
    stats = project["julia_calls"]
    assert stats["counts"] == {proof["status"]: 1} and proof["runtime_proven"] is stats["runtime_proven"] is False
    result, = read(saved / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["julia_call_evidence"] == proof
    assert "Julia static call review" in (saved / "index.html").read_text(encoding="utf-8")
    return proof, stats


@pytest.mark.parametrize("case,status", [
    ("direct", "reachable"), ("alternate", "no_path_found"), ("typed", "unknown"), ("other", "unsupported"),
], ids=["direct", "alternate", "typed", "other"])
def test_reviewed_julia_path(tmp_path, case, status):
    proof, stats = _scan(_prepare(tmp_path, case=case))
    assert proof["status"] == status
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert proof["calls_evaluated"] is (case != "other")
    assert proof["reasons"] == {"typed": ["uncertain_dispatch"], "other": ["no_reviewed_julia_target"]}.get(case, [])
    assert stats["unmatched_reviews"] == int(case == "other")
    if case != "direct":
        assert not proof["witnesses"]
        return
    witness, = proof["witnesses"]
    assert [(s["module"], s["symbol"], s["arity"], s["line"], s["call_line"]) for s in witness["steps"]] == [
        ("Demo", "start", 1, 3, 3), ("Gateway", "forward", 1, 4, 4),
        ("Gateway", "helper", 1, 5, 5), ("Codec_jll", "encode", 1, 3, None)]
    assert stats["visited"] == 4


@pytest.mark.parametrize("app,gap", [
    (_APP.replace("import Gateway\n", ""), "unverified_dependency"),
    (_APP.replace("Gateway", "Codec_jll").replace("forward", "encode"), "unverified_dependency"),
    (_APP.replace("start(x)", "start(Gateway)").replace("forward(x)", "forward(0)"), "shadowed_binding"),
    (_APP.replace("forward(x)", "forward(x, x)"), "argument_mismatch"),
    (_APP.replace("start(x) =", "loop(x) = loop(x)\nfunction start(x)\nloop(x)\nreturn") + "end\n",
     "unverified_return"),
])
def test_unresolved_call_blocks_negative_proof(tmp_path, app, gap):
    proof, stats = _scan(_prepare(tmp_path, app=app))
    assert proof["status"] == "unknown" and proof["is_reachable"] is None and not proof["witnesses"]
    assert gap in proof["reasons"] == stats["reasons"]


@pytest.mark.parametrize("change", ["private", "uuid", "extra", "name", "build", "calls", "tokens", "version",
                                     "source", "duplicate", "arity", "entry", "typed_entry", "identity",
                                     "repeat", "file", "missing", "targets", "raw", "syntax"])
def test_invalid_selections_stop_before_lookup(tmp_path, change, monkeypatch):
    argv = _prepare(tmp_path, mode="private" if change == "private" else "approved",
                    app=_APP.replace("start(x)", "start(x::Int)") if change == "typed_entry" else _APP,
                    leaf=_LEAF.replace("encode(x) = x", "encode(x) = x\nencode(x) = 1") if change == "repeat" else _LEAF,
                    bridge=_BRIDGE.replace("import", "using") if change == "syntax" else _BRIDGE)
    calls, catalog = tmp_path / "calls.json", tmp_path / "review.json"
    capture, review = read(calls), read(catalog)
    units, target = capture["units"], review["targets"][0]
    if change == "uuid":
        units[2]["purl"] = _DEP.replace(_CODEC, _PRIVATE)
    elif change == "extra":
        capture["source"] = "private"
    elif change == "name":
        units[1]["purl"], units[2]["purl"] = _DEP, _ROOT
    elif change == "build":
        review["julia_build_sha256"] = "a" * 64
    elif change == "tokens":
        units[0]["tokens"][0][1] = True
    elif change == "version":
        capture["julia_version"] = "1.13.4"
    elif change == "source":
        (tmp_path / "units" / "Gateway.jl").write_bytes(b"# changed")
    elif change == "duplicate":
        units.append(units[0])
    elif change == "arity":
        target["arity"] = True
    elif change == "entry":
        review["entry"]["symbol"] = "missing"
    elif change == "identity":
        target["sha256"] = units[1]["sha256"]
    elif change == "file":
        units[1]["file"] = "../Gateway.jl"
    elif change == "targets":
        review["targets"].append(target)
    elif change in {"missing", "raw"}:
        index = argv.index("--julia-build" if change == "raw" else "--julia-calls")
        del argv[index:index + 2]
    write(calls, capture)
    review["calls_sha256"] = "a" * 64 if change == "calls" else _sha(calls)
    write(catalog, review)
    monkeypatch.setattr(ci_data.Advisories, "prefetch", lambda *_: pytest.fail("unexpected prefetch"))
    if change in {"missing", "raw"}:
        with pytest.raises(SystemExit) as exc:
            ci.main(argv)
        assert exc.value.code == 2
    else:
        assert ci.main(argv) == 4
    assert not (Path(argv[-1]) / "findings.json").exists()
