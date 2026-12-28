"""Follow an approved Lua runtime path through the offline PURL workflow."""
import pytest

from scripts import ci, shadow, watch
from tests.lua_calls_example import build, digest, read, seal, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case,status", [
    ("reachable", "reachable"), ("duplicate", "reachable"), ("unused", "no_path_found"), ("dynamic", "unknown"),
    ("override", "unknown"), ("shortcut", "unknown"), ("other", "unsupported"),
])
def test_reviewed_lua_path(tmp_path, case, status):
    example = build(tmp_path, mode=case)
    saved, dest = tmp_path / "out", tmp_path / "again"
    assert ci.main([*example.args, "--fail-on", "any", "-o", str(saved)]) == 1
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    calls = project["lua_calls"]
    assert calls["scope"] == "lua_static_v1" and calls["runtime_proven"] is False
    assert calls["counts"] == {status: 1} and calls["lua_version"] == "5.4.9"
    assert calls["lock_sha256"] == digest(example.lock)
    assert calls["luarocks_build_sha256"] == digest(example.approval)
    assert calls["sources_sha256"] == digest(example.sources) and calls["review_sha256"] == digest(example.review)
    row, = read(saved / "findings.json")
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    proof = row["lua_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert proof["calls_evaluated"] is (status != "unsupported")
    reason = {"duplicate": "unreviewed_instances", "dynamic": "dynamic_import", "override": "search_path_override",
              "shortcut": "unverified_dependency", "other": "no_reviewed_lua_target"}.get(case)
    assert proof["reasons"] == ([reason] if reason else [])
    result, = read(saved / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["lua_call_evidence"] == proof
    page = (saved / "index.html").read_text(encoding="utf-8")
    assert "Lua static call review" in (saved / "summary.md").read_text(encoding="utf-8")
    assert "Lua static call review" in page and "Lua 5.4.9" in page
    assert not any(b"function M.send" in f.read_bytes() for f in saved.rglob("*") if f.is_file())
    if status == "reachable":
        witness, = proof["witnesses"]
        chain = witness["steps"]
        assert [s["name"] for s in chain] == ["@init", "send", "decode"]
        assert [s["call_line"] for s in chain] == [2, 3, None]
        assert [s["module"] for s in chain] == [None, "gateway", "team.codec"]
        route, = [p for p in row["dependency_paths"] if p["component_ref"] == witness["component_ref"]]
        assert route["luarocks"]["scope"] == "dependencies"
        assert [s["to"] for s in route["steps"]] == [s["component_ref"] for s in chain[1:]]
        assert all(s["source_sha256"] in page for s in chain)
    else:
        assert not proof["witnesses"]
    # The catalog has no record for the gateway. Refresh cannot close that gap or replay calls.
    assert watch.main([str(saved), *example.args[1:4], "-o", str(dest)]) == 3
    assert not read(dest / "watch.json")["events"]
    row.pop("lua_call_evidence")
    assert read(dest / "findings.json") == [row]
    assert "lua_calls" not in read(dest / "summary.json")["projects"][0]
    assert watch._load(dest)[0]["findings"]


@pytest.mark.parametrize("body", ["break", "goto nowhere", "return 1 2", "require(name)"])
def test_unparsed_export_can_prevent_loading_the_whole_module(tmp_path, body):
    example = build(tmp_path)
    doc = read(example.sources)
    parent = doc["packages"][0]
    parent["source"] = parent["source"].replace("return M", f"function M.unused() {body} end\nreturn M")
    write(example.sources, doc)
    seal(example)
    saved = tmp_path / "out"
    assert ci.main([*example.args, "--fail-on", "any", "-o", str(saved)]) == 1
    row, = read(saved / "findings.json")
    proof = row["lua_call_evidence"]
    assert proof["status"] == "unknown" and proof["is_reachable"] is None and not proof["witnesses"]


@pytest.mark.parametrize("case,options", [("reachable", []), ("dynamic", ["--unresolved"])])
def test_no_ranking_without_replay_support(tmp_path, case, options):
    example = build(tmp_path, mode=case)
    saved, queue = tmp_path / "out", tmp_path / "rank.json"
    assert ci.main([*example.args, "--fail-on", "any", "-o", str(saved)]) == 1
    assert shadow.main([str(saved), *options, "-o", str(queue)]) == 4 and not queue.exists()


@pytest.mark.parametrize("flag", ["--lua-sources", "--lua-reviewed-targets", "--purl-advisories", "--luarocks-build"])
@pytest.mark.parametrize("repeat", [False, True])
def test_lua_requires_dedicated_inputs(tmp_path, flag, repeat):
    sample = build(tmp_path)
    args = sample.args
    index = args.index(flag)
    if repeat:
        args += args[index:index + 2]
    else:
        del args[index:index + 2]
    with pytest.raises(SystemExit) as exc:
        ci.main([*args, "-o", str(tmp_path / "out")])
    assert exc.value.code == 2


@pytest.mark.parametrize("field,value", [("scope", "test_dependencies"), ("scope", "build_dependencies"),
                                         ("line", True), ("module", "gateway"), ("source_sha256", "0" * 64)])
def test_mismatched_target_stops_before_matching(tmp_path, field, value):
    example = build(tmp_path)
    doc = read(example.review)
    doc["targets"][0][field] = value
    write(example.review, doc)
    seal(example)
    saved = tmp_path / "out"
    assert ci.main([*example.args, "-o", str(saved)]) == 4
    assert not read(saved / "summary.json")["findings"]
