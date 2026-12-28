"""Bind Lua call witnesses to one explicit runtime scope and one protected source graph."""
from hashlib import sha256

import pytest

from scripts import lua_review, luarocks_build
from tests.lua_calls_example import build, digest, PURL, read, seal, write


def _review(case):
    out = case.lock.parent.parent / "out"
    rocks = luarocks_build.Selection(case.lock, case.approval, out)
    return lua_review.Review(case.lock, case.sources, case.review, out, rocks=rocks)


def _inputs(review):
    _, inventory, paths, _ = review.rocks.scan()
    refs = sorted(ref for ref, item in paths.components.items() if item["purl"] == PURL)
    row = {"purl": PURL, "component_refs": refs, "cve": "LOCAL-1"}
    return inventory, [row], paths


def _result(case):
    review = _review(case)
    inventory, rows, paths = _inputs(review)
    stats = review.attach(inventory, rows, paths)
    return stats, rows[0]["lua_call_evidence"]


@pytest.mark.parametrize("mode,status,reason", [
    ("reachable", "reachable", None), ("unused", "no_path_found", None),
    ("dynamic", "unknown", "dynamic_import"), ("override", "unknown", "search_path_override"),
    ("shortcut", "unknown", "unverified_dependency"), ("other", "unsupported", "no_reviewed_lua_target"),
    ("duplicate", "reachable", "unreviewed_instances"),
])
def test_static_path_is_specific_to_runtime_selection(tmp_path, mode, status, reason):
    case = build(tmp_path, mode=mode)
    stats, evidence = _result(case)
    assert evidence["status"] == status and evidence["reasons"] == ([reason] if reason else [])
    assert evidence["is_reachable"] is {"reachable": True, "no_path_found": False}.get(status)
    assert evidence["calls_evaluated"] is (status != "unsupported")
    assert stats["scope"] == "lua_static_v1" and stats["lua_version"] == "5.4.9"
    assert stats["runtime_proven"] is evidence["runtime_proven"] is False
    assert stats["counts"] == {status: 1} and stats["unmatched_reviews"] == int(mode == "other")
    assert stats["visited"] == (3 if mode in ("reachable", "other", "duplicate") else 1)
    for path, key in [(case.approval, "luarocks_build"), (case.lock, "lock"), (case.sources, "sources"),
                      (case.review, "review")]:
        assert stats[key + "_sha256"] == digest(path)
    if status != "reachable":
        assert not evidence["witnesses"]
        return
    witness, = evidence["witnesses"]
    steps = witness["steps"]
    assert witness["advisory"] == "LOCAL-1" and witness["component_ref"] == steps[-1]["component_ref"]
    assert steps[0]["component_ref"] is None
    assert [s["name"] for s in steps] == ["@init", "send", "decode"]
    assert [s["module"] for s in steps] == [None, "gateway", "team.codec"]
    assert [s["line"] for s in steps] == [1, 3, 2]
    assert [s["call_line"] for s in steps] == [2, 3, None]
    sources = read(case.sources)
    for step, item in zip(steps, [sources["entry"], *sources["packages"]], strict=True):
        assert step["file"] == item["file"] and step["source_sha256"] == sha256(item["source"].encode()).hexdigest()


@pytest.mark.parametrize("field,bad", [
    ("schema", True), ("schema", 2), ("path", "?.lua"), ("path", "./?.lua;?/init.lua"),
    ("lua_version", "5.4.8"), ("packages", []), ("packages", {}), ("unknown", "secret"),
    ("entry", None), ("entry", {"file": "main.lua", "source": 1}),
])
def test_resealed_source_envelope_must_match_profile(tmp_path, field, bad):
    case = build(tmp_path)
    write(case.sources, {**read(case.sources), field: bad})
    seal(case)
    with pytest.raises(ValueError):
        _review(case)


@pytest.mark.parametrize("file", [
    "../main.lua", "CON.lua", "sub/LPT1.lua", "sub/nul.any.lua", "/main.lua", "foo/.lua", "a..//main.lua",
    "dir\\main.lua", "foo./main.lua", "main.luac", "main.lua\n", "a/" * 32 + "b.lua", "gateway.LUA",
    "gateway.lua", "Gateway.lua", "team/codec.lua", "team/codec/init.lua", "x" * 128 + ".lua",
])
def test_entry_cannot_hide_or_precede_a_module(tmp_path, file):
    case = build(tmp_path)
    sources = read(case.sources)
    sources["entry"]["file"] = file
    write(case.sources, sources)
    seal(case)
    with pytest.raises(ValueError):
        _review(case)


@pytest.mark.parametrize("group,field,bad", [
    ("module", "module", "another"), ("module", "file", "other.lua"),
    ("module", "file", "Gateway.lua"), ("module", "scope", "test_dependencies"),
    ("module", "scope", "build_dependencies"), ("module", "purl", PURL),
    ("module", "purl", "pkg:luarocks/gateway@1.0-2"), ("module", "extra", None),
    ("module", "source", " " * ((256 << 10) + 1)), ("module", "source", False),
    ("target", "module", "gateway"), ("target", "module", "team/codec"),
    ("target", "file", "team/codec.lua"), ("target", "scope", "test_dependencies"),
    ("target", "name", "missing"), ("target", "line", True), ("target", "line", 1),
    ("target", "source_sha256", "0" * 64), ("target", "extra", "ignored"),
    ("target", "purl", "pkg:luarocks/team/codec@1.2.3-1"), ("target", "advisory", "missing"),
    ("review", "schema", True), ("review", "targets", []), ("review", "extra", "ignored"),
])
def test_reject_misbound_reviews_even_after_resealing(tmp_path, group, field, bad):
    case = build(tmp_path, mode="duplicate")
    sources, review = read(case.sources), read(case.review)
    owner = {"module": sources["packages"][0], "target": review["targets"][0], "review": review}[group]
    owner[field] = bad
    write(case.sources, sources)
    write(case.review, review)
    seal(case)
    with pytest.raises(ValueError):
        _review(case)


@pytest.mark.parametrize("subject", ["module", "target", "test_only", "unrooted", "shadow"])
def test_reject_missing_runtime_identity(tmp_path, subject):
    case = build(tmp_path, mode="duplicate")
    sources, review, approval = read(case.sources), read(case.review), read(case.approval)
    if subject == "module":
        sources["packages"].append(sources["packages"][1])
    elif subject == "target":
        review["targets"].append(review["targets"][0])
    elif subject == "test_only":
        del approval["packages"][1]
    elif subject == "unrooted":
        approval["packages"][0]["root"] = False
    else:
        sources["packages"][0].update(module="team.codec", file="team/codec.lua")
    for path, doc in ((case.sources, sources), (case.review, review), (case.approval, approval)):
        write(path, doc)
    seal(case)
    with pytest.raises(ValueError):
        _review(case)


@pytest.mark.parametrize("version", ["5.4", "5.4.9", "5.4-1", "5.4.9-1", "5.3-1", "5.4.8", "5.4.10-1"])
def test_runtime_interpreter_pin_agrees_with_snapshot(tmp_path, version):
    case = build(tmp_path)
    case.lock.write_bytes(case.lock.read_bytes().replace(b"gateway =", f'lua = "{version}", gateway ='.encode()))
    seal(case)
    if version in ("5.4", "5.4-1", "5.4.9", "5.4.9-1"):
        assert _result(case)[1]["status"] == "reachable"
    else:
        with pytest.raises(ValueError):
            _review(case)


@pytest.mark.parametrize("name", ["lock", "approval", "review", "sources"])
def test_evidence_change_invalidates_prepared_review(tmp_path, name):
    case = build(tmp_path)
    prepared = _review(case)
    path = getattr(case, name)
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        prepared.confirm()


@pytest.mark.parametrize("damage", ["parent", "refs", "scope", "digest", "duplicate_row"])
def test_graph_and_findings_cannot_be_substituted_after_preparation(tmp_path, damage):
    case = build(tmp_path, mode="duplicate")
    prepared = _review(case)
    inventory, rows, paths = _inputs(prepared)
    if damage == "parent":
        paths.parents.clear()
    elif damage == "refs":
        rows[0]["component_refs"].pop()
    elif damage == "scope":
        paths.provider = "carton"
    elif damage == "digest":
        inventory["input_sha256"] = "0" * 64
    else:
        rows.append(rows[0].copy())
    with pytest.raises(ValueError):
        prepared.attach(inventory, rows, paths)


@pytest.mark.parametrize("change,gap", [
    ("missing_export", "missing_export"), ("missing_module", "unverified_dependency"),
    ("indirect_only", "unverified_dependency"), ("wrong_parent", "unverified_dependency"),
])
def test_unresolved_load_or_call_cannot_leave_a_witness(tmp_path, change, gap):
    case = build(tmp_path)
    sources = read(case.sources)
    gateway = sources["packages"][0]
    if change == "missing_export":
        gateway["source"] = gateway["source"].replace("c.decode()", "c.missing()")
    elif change == "missing_module":
        sources["packages"].pop(0)
    elif change == "indirect_only":
        sources["entry"]["source"] = 'local c = require("team.codec")\n' + sources["entry"]["source"]
    else:
        approval = read(case.approval)
        approval["packages"][1]["root"] = True
        approval["packages"][0]["dependencies"] = []
        write(case.approval, approval)
    write(case.sources, sources)
    seal(case)
    stats, evidence = _result(case)
    assert stats["status"] == "incomplete" and evidence["status"] == "unknown"
    assert evidence["witnesses"] == [] and evidence["reasons"] == [gap]
