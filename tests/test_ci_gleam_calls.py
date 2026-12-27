"""Keep compiler paths separate from public Hex matches and watch comparisons."""
from pathlib import Path

import pytest

from scripts import ci, ci_data, watch
from tests.gleam_calls_example import prepare
from tests.gleam_fixtures import digest
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case,status", [
    ("reachable", "reachable"), ("unused", "no_path_found"), ("unresolved", "unknown"),
    ("private", "unknown"), ("shortcut", "unknown"), ("other", "unsupported"),
])
def test_reviewed_gleam_application_path(tmp_path, case, status):
    argv = prepare(tmp_path, case)
    assert ci.main(argv) == 1
    out = Path(argv[-1])
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "gleam" and summary["coverage"] == "partial"
    calls = project["gleam_calls"]
    assert calls["scope"] == "gleam_beam_static_v1" and calls["runtime_proven"] is False
    assert (calls["otp"], calls["backend"], calls["gleam_version"]) == (27, "erlang", "1.19.2")
    assert calls["lock_sha256"] == project["input_sha256"] == project["gleam_build"]["manifest_sha256"]
    assert calls["gleam_build_sha256"] == project["gleam_build"]["build_sha256"]
    row, = read(out / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    assert {k for k in row if k.endswith("_evidence")} == {"gleam_call_evidence"}
    proof = row["gleam_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    route, = row["dependency_paths"]
    assert route["status"] == "resolved" and len(route["steps"]) == 2 and route["gleam"]["scope"] == "both"
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["gleam_call_evidence"] == proof
    assert "Gleam static call review" in (out / "summary.md").read_text(encoding="utf-8")
    page = (out / "index.html").read_text(encoding="utf-8")
    assert "Gleam static call review" in page and "Gleam 1.19.2 on OTP 27" in page
    assert "private_service" not in page
    if status == "reachable":
        witness, = proof["witnesses"]
        assert witness["component_ref"] == route["component_ref"]
        assert [(s["module"], s["function"], s["arity"], s["offset"]) for s in witness["steps"]] == [
            ("app", "main", 0, 8), ("gateway", "pass", 0, 8), ("codec@decoder", "read", 0, None)]
        assert "codec@decoder.read/0" in page and "call_ext_only" in page
    else:
        assert proof["witnesses"] == []
    if status == "unknown":
        assert {"private": "unexported_call", "unresolved": "unresolved_call",
                "shortcut": "unapproved_dependency_call"}[case] in proof["reasons"]


@pytest.mark.parametrize("case", ["reachable", "unused", "unresolved", "other"])
def test_watch_reuses_the_hex_graph_and_drops_compiled_call_claims(tmp_path, case):
    argv = prepare(tmp_path, case)
    assert ci.main(argv) == 1
    saved, refreshed = Path(argv[-1]), tmp_path / "watch"
    assert watch.main([str(saved), *argv[1:4], "--previous-advisories", argv[3], "-o", str(refreshed)]) == 0
    before, = read(saved / "findings.json")
    after, = read(refreshed / "findings.json")
    before.pop("gleam_call_evidence")
    assert before == after
    assert not read(refreshed / "watch.json")["events"]
    previous, = read(saved / "summary.json")["projects"]
    current, = read(refreshed / "summary.json")["projects"]
    assert "gleam_calls" not in current
    for key in ("gleam_graph_sha256", "gleam_build", "gleam_counts"):
        assert previous[key] == current[key]
    assert watch._load(refreshed)[0]["findings"]


@pytest.mark.parametrize("flag", ["--gleam-build", "--gleam-beams", "--gleam-reviewed-targets"])
@pytest.mark.parametrize("case", ["missing", "repeated"])
def test_require_one_complete_gleam_profile(tmp_path, flag, case):
    argv = prepare(tmp_path)
    index = argv.index(flag)
    if case == "missing":
        del argv[index:index + 2]
    else:
        argv[0:0] = argv[index:index + 2]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv)
    assert exc.value.code == 2 and not Path(argv[-1]).exists()


@pytest.mark.parametrize("case", ["javascript", "compiler", "dev_only", "incomplete", "stale_bytecode", "wrong_profile"])
def test_reject_incompatible_approved_inputs_before_lookup(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path)
    review = tmp_path / "review.json"
    receipt = tmp_path / "approval.json"
    spec = Path(argv[0]) / "gleam.toml"
    selected, doc = read(receipt), read(review)
    if case in ("javascript", "compiler"):
        settings = b'target = "javascript"\n' if case == "javascript" else b'gleam = ">= 2.0.0"\n'
        spec.write_bytes(settings + spec.read_bytes())
        selected["project_sha256"] = digest(spec.read_bytes())
    elif case == "dev_only":
        doc["modules"][1]["app"] = "testkit"
    elif case == "incomplete":
        selected["packages"] = [p for p in selected["packages"] if p["name"] != "testkit"]
    elif case == "wrong_profile":
        doc["format"] = "depreach.erlang.review"
    else:
        path = tmp_path / "modules" / "gateway.beam"
        path.write_bytes(path.read_bytes() + b"x")
    write(receipt, selected)
    doc["gleam_build_sha256"] = digest(receipt.read_bytes())
    write(review, doc)
    monkeypatch.setattr(ci_data.Advisories, "prefetch", lambda *_: pytest.fail("unexpected prefetch"))
    assert ci.main(argv) == 4
    assert not (Path(argv[-1]) / "findings.json").exists()


@pytest.mark.parametrize("requirement,accepted", [
    ("1.19.2", True), ("~> 1.19.0", True), (">= 1.18.0 and < 2.0.0", True),
    ("~> 1.18.0", False), ("< 1.19.2", False), ("> 1.19.2", False),
])
def test_check_compiler_constraint_only_for_compiled_calls(tmp_path, requirement, accepted):
    argv = prepare(tmp_path)
    spec = Path(argv[0]) / "gleam.toml"
    spec.write_bytes(f'gleam = "{requirement}"\n'.encode() + spec.read_bytes())
    receipt, review = tmp_path / "approval.json", tmp_path / "review.json"
    write(receipt, dict(read(receipt), project_sha256=digest(spec.read_bytes())))
    write(review, dict(read(review), gleam_build_sha256=digest(receipt.read_bytes())))
    assert ci.main([*argv[:argv.index("--gleam-beams")], "-o", str(tmp_path / "inventory-only")]) == 1
    assert ci.main(argv) == (1 if accepted else 4)
    assert (Path(argv[-1]) / "findings.json").exists() is accepted
