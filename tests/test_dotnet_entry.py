"""Bind nonstandard managed entry spellings to the PE's selected method."""
from copy import deepcopy
import json

import pytest

from scripts import ci, shadow_candidates, watch
from tests.test_ci import read, write
from tests.test_ci_dotnet_calls import _prepare
from tests.test_dotnet_capture import _fixture, _validate
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _named(name="main", signature="static Int32(String[])"):
    assets, il, review = _fixture()
    il["schema_version"] = review["schema_version"] = 2
    app = il["assemblies"][0]
    other = app["methods"][0]
    selected = deepcopy(other)
    app["entry"] += 1
    selected.update(name=name, token=app["entry"], signature=signature)
    app["methods"].append(selected)
    review["entry"] = {key: selected[key] for key in ("token", "owner", "name", "signature")}
    return assets, il, review


@pytest.mark.parametrize("name", ["main", "mAiN", "start", "Démarrer", "起動", "_run2", "\u037ax", "run\u0661"])
@pytest.mark.parametrize("signature", ["static Int32(String[])", "static Int32()", "static Void()", "static Void(String[])"])
def test_token_selects_exact_approved_method_without_folding_case(name, signature):
    assets, il, review = _named(name, signature)
    graph = _validate(assets, il, review)
    assert graph["entry"][1:] == ("Demo.Program", name, signature)
    assert graph["methods"][graph["entry"]]["token"] == 0x06000002


@pytest.mark.parametrize("owner", ["Demo+Inner.Namespace", "A+" * 32 + "T", "A++T", "A.2T", "A.e\u0301"])
def test_entry_owner_matches_metadata_nesting(owner):
    assets, il, review = _named()
    il["assemblies"][0]["methods"][1]["owner"] = review["entry"]["owner"] = owner
    with pytest.raises(ValueError, match="invalid_dotnet_capture"):
        _validate(assets, il, review)


@pytest.mark.parametrize("name", ["Main", ".ctor", ".cctor", "app.fn", "Main ", "<Main>$", "X" * 257, None,
                                  "e\u0301", "\U00010400", "\u0661x", "x\u00b2"])
@pytest.mark.parametrize("version", [1, 2])
def test_invalid_or_downgraded_entry_rejected(name, version):
    assets, il, review = _named(name if version == 2 or name != "Main" else "main")
    if version == 1:
        il["schema_version"] = review["schema_version"] = 1
        del review["entry"]
    with pytest.raises(ValueError, match="invalid_dotnet_capture"):
        _validate(assets, il, review)


@pytest.mark.parametrize("field,value", [
    ("token", True), ("token", float(0x06000002)), ("token", 0x06000001), ("token", 0x06000003),
    ("name", "Main"), ("name", "MAIN"), ("owner", "Demo.PROGRAM"), ("signature", "static Void()"),
    ("path", "private"), ("assembly", "other"),
])
def test_explicit_approval_cannot_name_another_entry(field, value):
    assets, il, review = _named()
    review["entry"][field] = value
    with pytest.raises(ValueError, match="invalid_dotnet_capture"):
        _validate(assets, il, review)


@pytest.mark.parametrize("damage", ["missing", "extra", "float", "missing_body", "il_v1", "review_v1",
                                     "v3", "redirect", "implicit", "duplicate", "library", "private"])
def test_conflicting_capture_never_scans(tmp_path, damage):
    assets, il, review = _named()
    app = il["assemblies"][0]
    if damage == "missing":
        del review["entry"]
    elif damage == "extra":
        il["entry"] = review["entry"]
    elif damage == "float":
        review["schema_version"] = 2.0
    elif damage == "missing_body":
        app["methods"][1].update(calls=[], gaps=["missing_body"])
    elif damage == "il_v1":
        il["schema_version"] = 1
    elif damage == "review_v1":
        review["schema_version"] = 1
        del review["entry"]
    elif damage == "v3":
        il["schema_version"] = review["schema_version"] = 3
    elif damage == "redirect":
        app["entry"] -= 1
    elif damage == "implicit":
        app["methods"][1]["signature"] = review["entry"]["signature"] = "instance Int32(String[])"
    elif damage == "duplicate":
        app["methods"][0]["token"] = app["entry"]
    elif damage == "library":
        il["assemblies"][1]["entry"] = app["entry"]
    else:
        review["entry"] = "untrusted-entry"
    assert ci.main(_prepare(tmp_path, assets, il, review)) == 4
    out = tmp_path / "out"
    assert not read(out / "summary.json")["projects"] and not (out / "findings.json").exists()
    assert b"untrusted-entry" not in (out / "index.html").read_bytes()


@pytest.mark.parametrize("case,status", [
    ("forward", "reachable"), ("other_main", "no_path_found"), ("indirect", "unknown"), ("unsupported", "unsupported")
])
def test_managed_entry_survives_reports_and_never_promotes_inventory(tmp_path, case, status):
    assets, il, review = _named()
    method = il["assemblies"][0]["methods"][1]
    if case in {"other_main", "indirect"}:
        method["calls"].clear()
    if case == "indirect":
        method["gaps"].append("indirect_call")
    if case == "unsupported":
        review["targets"][0]["advisory"] = "OTHER-CLR"
    args = _prepare(tmp_path, assets, il, review)
    assert ci.main([*args, "--fail-on", "any"]) == 1
    out = tmp_path / "out"
    stats = read(out / "summary.json")["projects"][0]["dotnet_calls"]
    assert stats["scope"] == "dotnet_entry_static_v2" and not stats["runtime_proven"]
    assert all(stats["entry"][k] == v for k, v in review["entry"].items())
    assert stats["counts"] == {status: 1}
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    data = row["dotnet_call_evidence"]
    assert data["status"] == status and data["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert data == read(out / "results.sarif")["runs"][0]["results"][0]["properties"]["dotnet_call_evidence"]
    assert "Demo.Program.main static Int32(String[])" in (out / "index.html").read_text(encoding="utf-8")
    assert read(out / "project-0001/open-risks.json")[0]["status"] == "open"
    if case == "forward":
        witness, = data["witnesses"]
        assert [s["name"] for s in witness["steps"]] == ["main", "Forward", "Encode"]
        assert witness["steps"][0]["token"] == 0x06000002
    else:
        assert data["witnesses"] == []
    original = (out / "findings.json").read_bytes()
    code, records, _ = shadow_candidates.collect(out, 1)
    assert code == 1 and len(records) == int(case == "forward")
    if records:
        features = records[0]["features"]
        assert features["language"] == "dotnet" and "Demo.Program" not in json.dumps(features)
    fresh = tmp_path / "new"
    assert watch.main([str(out), "--offline", "--advisories", str(tmp_path / "db.json"), "-o", str(fresh)]) == 0
    assert "dotnet_call_evidence" not in read(fresh / "findings.json")[0]
    assert (out / "findings.json").read_bytes() == original


@pytest.mark.parametrize("field,value", [
    ("name", "Main"), ("name", "other"), ("owner", "Lookalike"), ("signature", "static Void()"),
    ("token", 0x06000001), ("scope", "dotnet_entry_static_v1"), ("scope", "dotnet_entry_static_v3"),
])
def test_modified_summary_cannot_enter_the_ranking_queue(tmp_path, field, value):
    assert ci.main(_prepare(tmp_path, *_named())) == 0
    out = tmp_path / "out"
    summary = read(out / "summary.json")
    stats = summary["projects"][0]["dotnet_calls"]
    (stats if field == "scope" else stats["entry"])[field] = value
    write(out / "summary.json", summary)
    with pytest.raises(ValueError):
        shadow_candidates.collect(out, 1)
