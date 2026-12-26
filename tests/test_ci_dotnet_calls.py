"""Verify IL result scoping, failure policy and the saved evidence boundary."""
from copy import deepcopy
import json

import pytest

from scripts import ci, nuget_assets, watch
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _advisories
from tests.test_dotnet_capture import _fixture, _seal
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _prepare(tmp_path, assets, il, review, advisories=None):
    root = tmp_path / "inventory"
    root.mkdir()
    _seal(assets, il, review)
    (root / "project.assets.json").write_bytes(json.dumps(assets).encode())
    capture = tmp_path / "private-capture.json"
    capture.write_bytes(json.dumps(il).encode())
    catalog = write(tmp_path / "review.json", review)
    db = write(tmp_path / "db.json", _advisories() if advisories is None else advisories)
    return [str(root), "--offline", "--advisories", str(db), "--dotnet-il", str(capture),
            "--dotnet-reviewed-targets", str(catalog), "-o", str(tmp_path / "out")]


@pytest.mark.parametrize("target", ["net8.0", "net8.0/linux-x64", "net9.0"])
def test_witness_only_names_the_selected_target_with_the_same_version_across_frameworks(tmp_path, target):
    assets, il, review = _fixture()
    frameworks = assets["project"]["frameworks"]
    frameworks["net9.0"] = deepcopy(frameworks["net8.0"])
    for other in ("net8.0/linux-x64", "net9.0"):
        assets["targets"][other] = deepcopy(assets["targets"]["net8.0"])
    il["target"] = review["target"] = target
    args = _prepare(tmp_path, assets, il, review)
    assert ci.main([*args, "--fail-on", "any", "--require-complete"]) == 1
    out = tmp_path / "out"
    project, = read(out / "summary.json")["projects"]
    assert project["dotnet_calls"]["target"] == target
    assert project["dotnet_calls"]["counts"] == {"reachable": 1}
    assert project["completeness"] == "complete"
    row, = read(out / "findings.json")
    assert len(set(row["component_refs"])) == 3 and row["reachability"]["is_reachable"] is None
    data = row["dotnet_call_evidence"]
    witness, = data["witnesses"]
    assert data["target"] == witness["target"] == target
    assert witness["component_ref"] == nuget_assets.component_ref(target, "sample.codec", "1.2.3")
    assert [s["offset"] for s in witness["steps"]] == [0, 1, None]
    assert [s["mvid"] for s in witness["steps"]] == [a["mvid"] for a in il["assemblies"]]
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["dotnet_call_evidence"] == data and "codeFlows" not in result
    page = (out / "index.html").read_text(encoding="utf-8")
    assert ".NET static call review" in page and "static Void(Int32)" in page
    assert "IL_0000" in page and "IL_0001" in page and target in page
    assert "0x06000001" in page and "Lib.Codec.Encode" in page
    assert ".NET static call review" in (out / "summary.md").read_text(encoding="utf-8")
    for path in out.rglob("*"):
        if path.is_file():
            assert b"private-capture" not in path.read_bytes()
            assert b"lib/net8.0/" not in path.read_bytes()
    fresh = tmp_path / "fresh"
    assert watch.main([str(out), "--offline", "--advisories", str(tmp_path / "db.json"), "-o", str(fresh)]) == 0
    assert "dotnet_calls" not in read(fresh / "summary.json")["projects"][0]
    assert "dotnet_call_evidence" not in read(fresh / "findings.json")[0]


@pytest.mark.parametrize("case,status", [
    ("unreviewed", "unsupported"), ("disconnected", "no_path_found"), ("indirect", "unknown"),
    ("loop", "reachable"), ("alias", "reachable"), ("mixed", "reachable"),
])
def test_review_does_not_override_open_risk_or_reachability(tmp_path, case, status):
    assets, il, review = _fixture()
    advisories = _advisories()
    app, bridge, _ = il["assemblies"]
    main = app["methods"][0]
    if case in ("unreviewed", "alias"):
        review["targets"][0]["advisory"] = "CVE-2025-12345"
        if case == "alias":
            advisories[-1]["aliases"] = ["CVE-2025-12345"]
    if case in ("disconnected", "indirect"):
        main["calls"].clear()
        bridge["methods"][0]["gaps"].append("reflection")
    if case in ("indirect", "mixed"):
        main["gaps"].append("indirect_call")
    if case == "loop":
        main["calls"].append({"assembly": app["id"], "owner": main["owner"], "name": main["name"],
                              "signature": main["signature"], "opcode": "call", "offset": 6})
    argv = _prepare(tmp_path, assets, il, review, advisories)
    expected = 3 if case in {"indirect", "mixed", "unreviewed"} else 1
    assert ci.main([*argv, "--fail-on", "any", "--require-complete"]) == expected
    out = tmp_path / "out"
    row, = read(out / "findings.json")
    risk, = read(out / "project-0001/open-risks.json")
    assert risk["status"] == "open" and row["reachability"]["status"] == "unsupported"
    proof = row["dotnet_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert bool(proof["witnesses"]) == (status == "reachable")
    if case == "disconnected":
        assert proof["reasons"] == []


@pytest.mark.parametrize("case", ["changed", "duplicate", "inside", "missing", "extra_input"])
def test_refuse_mutated_or_misplaced_il_inputs(tmp_path, monkeypatch, case):
    argv = _prepare(tmp_path, *_fixture())
    capture = tmp_path / "private-capture.json"
    if case == "changed":
        original = ci._matches

        def changed(*a, **kw):
            capture.write_bytes(capture.read_bytes() + b" ")
            return original(*a, **kw)

        monkeypatch.setattr(ci, "_matches", changed)
    elif case == "duplicate":
        catalog = tmp_path / "review.json"
        catalog.write_bytes(b'{"target":"net8.0",' + catalog.read_bytes()[1:])
    elif case == "inside":
        other = tmp_path / "inventory" / capture.name
        other.write_bytes(capture.read_bytes())
        argv[argv.index(str(capture))] = str(other)
    elif case == "missing":
        argv[argv.index(str(capture))] = str(tmp_path / "absent.json")
    elif case == "extra_input":
        (tmp_path / "inventory" / "go.mod").write_bytes(b"module example.org/app\n")
    assert ci.main(argv) == 4
    out = tmp_path / "out"
    summary = read(out / "summary.json")
    assert summary["errors"] and summary["findings"] == 0
    assert all(b"Lib.Codec" not in path.read_bytes() for path in out.rglob("*") if path.is_file())


@pytest.mark.parametrize("flags", [
    ["--dotnet-il", "il"], ["--dotnet-reviewed-targets", "approval"],
    ["--dotnet-reviewed-targets", "approval", "--dotnet-il", "il", "--go-calls", "capture"],
    ["--dotnet-reviewed-targets", "approval", "--dotnet-il", "il", "--jvm-jars", "jars"],
    ["--dotnet-reviewed-targets", "approval", "--dotnet-il", "il", "--dotnet-il", "second"],
    ["--dotnet-reviewed-targets", "approval", "--dotnet-il", "il", "--apply"],
])
def test_require_dedicated_single_revision_flags(flags):
    with pytest.raises(SystemExit) as exc:
        ci.main(flags)
    assert exc.value.code == 2
