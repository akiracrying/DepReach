"""Compare trusted Julia parser output with a reviewed General selection, without loading code."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

from scripts import ci, ci_data
from tests.test_ci import read, write
from tests.test_ci_julia_build import _CODEC, _DEP, _PRIVATE, _ROOT, _prepare as _inventory, _sha
from tests.test_julia_native import _JULIA


pytestmark = pytest.mark.skipif(not _JULIA.is_absolute(), reason="requires explicitly provisioned Julia")
_TOOL = Path(__file__).resolve().parents[1] / "tools/julia_capture/capture.py"
_OWNERS = {"Demo.jl": None, "Gateway.jl": _ROOT, "Codec_jll.jl": _DEP}

# Each source is data for the parser. The unresolved macro must never be expanded.
_APP = """module Demo
import Gateway
# privateMarker \u03b1\U0001fa90
start(x) = Gateway.forward(x)
alternate(x) = Gateway.forward(x, x)
transmit!(x) = Gateway.transmit!(x)
annotated(x) = Gateway.typed(x)
choose(x) = Gateway.overload(x)
shadow(Gateway) = Gateway.forward(1)
indirect(f) = f(1)
traced(x) = @trace Gateway.forward(x)
function rebound(x)
    Gateway = x
    return Gateway.forward(1)
end
missing(x) = Gateway.absent(x)
concealed(x) = Gateway.helper(x)
end
"""
_GATEWAY = """module Gateway
import Codec_jll
export forward, transmit!, typed, overload
forward(x) = helper(x)
function helper(x)
    return Codec_jll.encode(x)
end
forward(x, y) = Codec_jll.encode(x, y)
transmit!(x) = Codec_jll.encode(x)
typed(x::Int) = Codec_jll.encode(x)
overload(x::Int) = Codec_jll.encode(x)
overload(x::String) = x
end
"""
_LEAF = """module Codec_jll
export encode
encode(x) = x
encode(x, y) = y
end
"""


def _sources(root, app=_APP):
    src = root / "units"
    src.mkdir()
    (src / "Demo.jl").write_bytes(app.replace("\n", "\r\n").encode())
    (src / "Gateway.jl").write_bytes(_GATEWAY.encode())
    (src / "Codec_jll.jl").write_bytes(_LEAF.encode())
    return src


def _capture(root, app=_APP, *, success=True):
    src = _sources(root, app)
    selection = write(root / "selection.json", {
        "schema": 1, "units": [{"file": name, "purl": purl} for name, purl in _OWNERS.items()]})
    # A Julia process inheriting this profile would fail before parsing the inputs.
    depot = root / "depot"
    (depot / "config").mkdir(parents=True)
    (depot / "config/startup.jl").write_bytes(b'error("privateStartupMarker")\n')
    env = dict(os.environ, JULIA_DEPOT_PATH=str(depot), JULIA_LOAD_PATH=str(root / "not-a-load-path"),
               JULIA_PROJECT=str(root / "not-a-project"), JULIA_PKG_OFFLINE="true", JULIA_PKG_SERVER="")
    output = root / "calls.json"
    result = subprocess.run([sys.executable, "-I", _TOOL, "--julia", _JULIA, "--sources", src,
                             "--selection", selection, "--output", output],
                            cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
    assert not result.stdout and b"private" not in result.stderr and str(root).encode() not in result.stderr
    if success:
        assert result.returncode == 0 and not result.stderr
        return output.read_bytes()
    assert result.returncode != 0 and b"Julia capture failed" in result.stderr and not output.exists()


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    return _capture(tmp_path_factory.mktemp("trusted-julia"))


def test_native_capture_is_repeatable_and_preserves_utf8_byte_ranges(tmp_path, capture):
    assert _capture(tmp_path) == capture
    assert b"privateMarker" not in capture and b"transmit!" not in capture and str(tmp_path).encode() not in capture
    doc = read(tmp_path / "calls.json")
    assert doc["julia_version"] == "1.13.5"
    assert {unit["file"]: unit["purl"] for unit in doc["units"]} == _OWNERS
    for unit in doc["units"]:
        assert unit["sha256"] == _sha(tmp_path / "units" / unit["file"])
    app, = [unit for unit in doc["units"] if unit["purl"] is None]
    source = (tmp_path / "units/Demo.jl").read_bytes()
    offset = source.index(b"start(x)")
    assert app["tokens"][:5] == [["module", 1, 6], ["Identifier", 8, 11], ["import", 14, 19],
                                ["Identifier", 21, 27], ["Identifier", offset + 1, offset + 5]]
    bang = source.index(b"transmit!")
    assert ["Identifier", bang + 1, bang + 9] in app["tokens"]


@pytest.mark.parametrize("app", [
    "module Demo\nprivateMarker(x) = x\n",
    "module Demo\nprivateMarker(x) = (x,)\nend\nend\n",
    'module Demo\nstart(x) = "privateMarker"\nend\n',
], ids=["incomplete", "invalid", "unsupported"])
def test_native_parser_refuses_invalid_or_unsupported_inputs(tmp_path, app):
    _capture(tmp_path, app, success=False)


def _prepare(root, capture, entry="start", arity=1, *, reviewed=True):
    argv = _inventory(root)
    src = _sources(root)
    calls = root / "calls.json"
    calls.write_bytes(capture)
    review = write(root / "review.json", {
        "format": "depreach.julia.review", "schema_version": 1,
        "julia_build_sha256": _sha(root / "approval.json"), "calls_sha256": _sha(calls),
        "entry": {"symbol": entry, "arity": 1, "sha256": _sha(src / "Demo.jl")},
        "targets": [{"purl": _DEP, "advisory": "TEST-Julia" if reviewed else "TEST-Other",
                     "symbol": "encode", "arity": arity, "sha256": _sha(src / "Codec_jll.jl")}],
    })
    return [*argv[:-2], "--julia-sources", str(src), "--julia-calls", str(calls),
            "--julia-reviewed-targets", str(review), *argv[-2:]]


@pytest.fixture
def offline_scan(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A saved parser export needs no interpreter, package loader or external service")

    for name in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request"):
        monkeypatch.setattr(name, forbidden)


@pytest.mark.parametrize("entry,arity,status,gap", [
    ("start", 1, "reachable", None),
    ("start", 2, "no_path_found", None),
    ("alternate", 1, "no_path_found", None),
    ("alternate", 2, "reachable", None),
    ("transmit!", 1, "reachable", None),
    ("annotated", 1, "unknown", "uncertain_dispatch"),
    ("choose", 1, "unknown", "uncertain_dispatch"),
    ("shadow", 1, "unknown", "shadowed_binding"),
    ("indirect", 1, "unknown", "dynamic_call"),
    ("traced", 1, "unknown", "macro_expansion"),
    ("rebound", 1, "unknown", "shadowed_binding"),
    ("missing", 1, "unknown", "unresolved_call"),
    ("concealed", 1, "unknown", "unexported_call"),
    ("start", 1, "unsupported", "no_reviewed_julia_target"),
])
def test_native_export_binds_the_exact_method(tmp_path, capture, offline_scan, entry, arity, status, gap):
    argv = _prepare(tmp_path, capture, entry, arity, reviewed=status != "unsupported")
    out = Path(argv[-1])
    assert ci.main(argv) == 1
    summary = read(out / "summary.json")
    project, = summary["projects"]
    stats = project["julia_calls"]
    assert summary["exit_code"] == 1 and stats["scope"] == "julia_module_static_v1"
    assert stats["counts"] == {status: 1} and stats["runtime_proven"] is False
    assert stats["entry"]["symbol"] == entry and stats["calls_sha256"] == _sha(tmp_path / "calls.json")
    assert stats["visited"] == sum(len(unit["visited_bindings"]) for unit in stats["units"])
    row, = read(out / "findings.json")
    assert row["purl"] == _DEP and row["reachability"]["is_reachable"] is None
    route, = row["dependency_paths"]
    assert [step["purl"] for step in route["steps"]] == [_ROOT, _DEP]
    proof = row["julia_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert proof["reasons"] == ([gap] if gap else [])
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["julia_call_evidence"] == proof
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Julia static call review" in html
    assert (f"Codec_jll.encode/{arity}" in html) == (status == "reachable")
    assert not any(b"privateMarker" in f.read_bytes() for f in out.rglob("*") if f.is_file())
    if status != "reachable":
        assert not proof["witnesses"]
        return
    witness, = proof["witnesses"]
    parent, leaf = (step["to"] for step in route["steps"])
    assert witness["component_ref"] == leaf == route["component_ref"]
    steps = witness["steps"]
    for step in steps:
        assert step["sha256"] == _sha(tmp_path / "units" / (step["module"] + ".jl"))
    expected = [("Demo", entry, 1, None, {"start": 4, "alternate": 5, "transmit!": 6}[entry], "Gateway")]
    if entry == "start":
        expected += [("Gateway", "forward", 1, parent, 4, None), ("Gateway", "helper", 1, parent, 6, "Codec_jll")]
        assert steps[2]["line"] == 5
    elif entry == "alternate":
        expected.append(("Gateway", "forward", 2, parent, 8, "Codec_jll"))
    else:
        expected.append(("Gateway", "transmit!", 1, parent, 9, "Codec_jll"))
    expected.append(("Codec_jll", "encode", arity, leaf, None, None))
    assert steps[-1]["line"] == arity + 2
    assert [(s["module"], s["symbol"], s["arity"], s["component_ref"], s["call_line"], s["namespace"])
            for s in steps] == expected


@pytest.mark.parametrize("change", ["uuid", "source", "newlines", "kind", "position", "missing", "extra"])
def test_native_export_cannot_be_reassigned_or_retokenized(tmp_path, capture, offline_scan, change, monkeypatch):
    argv = _prepare(tmp_path, capture)
    calls = tmp_path / "calls.json"
    doc = read(calls)
    app, = [unit for unit in doc["units"] if unit["purl"] is None]
    leaf, = [unit for unit in doc["units"] if unit["purl"] == _DEP]
    source = tmp_path / "units/Demo.jl"
    if change == "uuid":
        leaf["purl"] = _DEP.replace(_CODEC, _PRIVATE)
    elif change == "source":
        source.write_bytes(source.read_bytes().replace(b"start(x)", b"other(x)"))
    elif change == "newlines":
        source.write_bytes(source.read_bytes().replace(b"\r\n", b"\n"))
    elif change == "kind":
        app["tokens"][4][0] = "Integer"
    elif change == "position":
        app["tokens"][4][1] -= 1
    elif change == "missing":
        app["tokens"].pop(4)
    else:
        app["tokens"].insert(4, app["tokens"][4])
    write(calls, doc)
    review = tmp_path / "review.json"
    write(review, dict(read(review), calls_sha256=_sha(calls)))
    monkeypatch.setattr(ci_data.Advisories, "prefetch", lambda *_: pytest.fail("unexpected prefetch"))
    assert ci.main(argv) == 4
    assert not (Path(argv[-1]) / "findings.json").exists()
