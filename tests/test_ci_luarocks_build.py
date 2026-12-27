"""Trace only reviewed LuaRocks links. A lock records versions independently of those links."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, fleet, purl_catalog, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.luarocks_fixtures import (BUILD, OLDER, PARENT, RUNTIME, TARGET, TEST, prepare, read, record, write)
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case", ["transitive", "direct", "unknown", "undeclared", "missing", "excluded",
                                  "interpreter", "scopes", "separate", "raw"])
def test_approved_rock_paths(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, case)
    inventory, saved = Path(argv[0]), Path(argv[-1])
    lock = inventory / "luarocks.lock"
    (inventory / "gateway-1.0-1.rockspec").write_text('error("must never run")', encoding="ascii")
    assert "luarocks" in detect_project_type(str(inventory))
    assert discover(inventory) == ([lock], [])
    calls = []
    original = purl_catalog.Index.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(purl_catalog.Index, "lookup", trace)
    raw, direct = case == "raw", case == "direct"
    matched = case not in {"raw", "missing", "excluded"}
    scoped = case in {"scopes", "separate"}
    assert ci.main(argv) == (1 if matched else 3)
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "luarocks" and project["manifest"] == "luarocks.lock"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if direct or raw else [PARENT]
    if matched:
        expected.append(TARGET)
    if scoped:
        expected.append(OLDER)
    assert project["packages"] == calls == sorted(expected)
    assert project["versions_checked"] == int(matched)
    runtime = 2 - int(case in {"missing", "direct", "separate"}) + int(case == "interpreter")
    assert project["luarocks_counts"] == {
        "locked": runtime + 2 * scoped, "runtime": runtime, "build": int(scoped), "test": int(scoped),
        "interpreter": int(case == "interpreter"), "approved": len(expected) + int(case == "scopes"),
        "roots": int(case not in {"raw", "unknown"}) + 2 * scoped, "undeclared": int(case == "undeclared"),
        "edges": int(case in {"transitive", "unknown", "scopes", "interpreter"}),
        "missing": int(case in {"missing", "excluded", "separate", "interpreter"})}
    reasons = project["inventory_reasons"]
    assert "luarocks_installation_unverified" in reasons
    assert ("luarocks_build" in project) != raw
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "LuaRocks" in html and "entries approved" in (saved / "summary.md").read_text(encoding="utf-8")
    rows = read(saved / "findings.json")
    if raw:
        assert "--luarocks-build" in html and "luarocks_registry_unapproved" in reasons
    else:
        build = project["luarocks_build"]
        assert build["lock_sha256"] == hashlib.sha256(lock.read_bytes()).hexdigest()
        assert build["build_sha256"] == hashlib.sha256(Path(argv[5]).read_bytes()).hexdigest()
        assert project["lookup_issues"] == ([] if direct else ["purl_no_record"])
    if matched:
        row, = rows
        assert row["purl"] == TARGET and row["package"] == "team/codec" and row["source"] == "purl"
        assert row["installed_version"] == "1.2.3-2" and "installation_paths" not in row
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        paths = row["dependency_paths"]
        assert len(paths) == len(set(row["component_refs"])) == 1 + (case == "scopes")
        by_scope = {p["luarocks"]["scope"]: p for p in paths}
        assert set(by_scope) == ({BUILD} if case == "separate" else {RUNTIME, BUILD} if scoped else {RUNTIME})
        if scoped:
            path = by_scope[BUILD]
            assert path["luarocks"]["root"] and [s["purl"] for s in path["steps"]] == [TARGET]
            assert "LuaRocks · Build · Approved root" in html and TEST not in by_scope
        if case != "separate":
            path = by_scope[RUNTIME]
            assert path["luarocks"] == {"scope": RUNTIME, "root": direct, "dependencies_known": True}
            assert "LuaRocks · Runtime" in html
            if case in {"unknown", "undeclared"}:
                assert path["status"] == "unknown" and not path["steps"]
                if case == "unknown":
                    assert [item["purl"] for item in path["locked_parents"]] == [PARENT]
                    assert "Parents from the LuaRocks approval" in html
                else:
                    assert "locked_parents" not in path and "luarocks_dependencies_undeclared" in reasons
            else:
                assert path["status"] == "resolved"
                assert [s["purl"] for s in path["steps"]] == ([TARGET] if direct else [PARENT, TARGET])
        result, = read(saved / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == paths
        assert dependency_explain.packets(saved, 1)[1]
        occurrence, = fleet._load(tmp_path, ["out"], [])[1]
        assert occurrence["purl"] == TARGET
    else:
        assert not rows
        for f in saved.rglob("*"):
            if f.is_file():
                assert b"team/codec" not in f.read_bytes()
                if raw:
                    assert b"gateway" not in f.read_bytes()
    assert bool(watch._load(saved)[0]["findings"]) == matched
    dest = tmp_path / "again"
    assert watch.main([str(saved), *argv[1:4], "--previous-advisories", argv[3],
                       "-o", str(dest)]) == (0 if direct else 3)
    assert read(dest / "findings.json") == rows and read(dest / "watch.json")["events"] == []
    refreshed, = read(dest / "summary.json")["projects"]
    for key in ("luarocks_build", "luarocks_counts", "luarocks_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(dest)[0]["findings"]) == matched


@pytest.mark.parametrize("case", ["namespace", "revision", "scope", "registry", "stale", "mixed", "constraint",
                                  "ignored", "cycle", "computed", "ambiguous", "duplicate", "comment"])
def test_contradictions_precede_lookup(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, "excluded" if case == "ignored" else "transitive")
    inventory, path = Path(argv[0]), Path(argv[5])
    lock = inventory / "luarocks.lock"
    build = read(path)
    rows = build["packages"]
    if case == "stale":
        build["lock_sha256"] = "0" * 64
    elif case == "mixed":
        (inventory / "requirements.txt").write_text("example==1.0", encoding="ascii")
    elif case == "registry":
        build["registry"] = "https://private.invalid"
    elif case == "namespace":
        rows[1]["purl"] = TARGET.replace("team/", "")
    elif case == "revision":
        rows[1]["purl"] = OLDER
    elif case == "scope":
        rows[1]["scope"] = BUILD
    elif case == "duplicate":
        rows.append(rows[1])
    elif case in {"constraint", "ignored"}:
        rows[0]["dependencies"][0]["requirement"] = "== 1.2.3-1"
    elif case == "cycle":
        rows[1]["dependencies"] = [{"name": "gateway", "requirement": ""}]
    else:
        replacement = {"computed": 'gateway = fetch("version"),',
                       "ambiguous": 'gateway = "1.0-1", codec = "1.2.3-2",',
                       "comment": 'gateway = "1.0-1", -- comment'}[case]
        lock.write_bytes(lock.read_bytes().replace(b'gateway = "1.0-1",', replacement.encode("ascii")))
        build["lock_sha256"] = hashlib.sha256(lock.read_bytes()).hexdigest()
    write(path, build)
    monkeypatch.setattr(purl_catalog.Index, "lookup", lambda *args: pytest.fail("unexpected lookup"))
    assert ci.main(argv) == 4
    assert not read(tmp_path / "out/summary.json")["projects"]


def test_replay_changes_revision_without_crossing_scopes(tmp_path):
    argv = prepare(tmp_path, "scopes")
    assert ci.main(argv) == 1
    others = [record(OLDER), record(TARGET.replace("team/", ""))]
    changed = write(tmp_path / "other.json", dict(read(Path(argv[3])), records=others))
    dest = tmp_path / "again"
    assert watch.main([argv[-1], "--offline", "--purl-advisories", str(changed),
                       "--previous-advisories", argv[3], "-o", str(dest)]) == 3
    assert any(e["kind"] == "advisory_unconfirmed" and e["purl"] == TARGET
               for e in read(dest / "watch.json")["events"])
    finding, = read(dest / "findings.json")
    path, = finding["dependency_paths"]
    assert path["luarocks"]["scope"] == TEST and [s["purl"] for s in path["steps"]] == [OLDER]
    assert not read(dest / "diff.json")["resolved"]


@pytest.mark.parametrize("extra", [["--exclude-dev"], ["--purl-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--luarocks-build", "other"], ["--source", "vdb"], ["--advisories", "other"],
                                   ["--source", "osv"], ["--deno-build", "other"], ["--target-os", "linux"]])
def test_one_source_and_one_selection(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("filename", ["luarocks.lock", "approval.json", "catalog.json"])
def test_verify_selected_bytes_after_lookup(tmp_path, filename, monkeypatch):
    argv = prepare(tmp_path)
    target = Path(argv[0]) / filename if filename == "luarocks.lock" else tmp_path / filename
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("source", ["osv", "vdb"])
def test_ordinary_sources_cannot_query_rocks(tmp_path, monkeypatch, source):
    from scripts import composition_analysis as vdb

    argv = prepare(tmp_path)
    monkeypatch.setattr(vdb, "search_by_any", lambda *a, **k: pytest.fail("unexpected VDB query"))
    monkeypatch.setattr(vdb, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr("scripts.update_db.snapshot_time", lambda: None)
    flags = ["--source", source] + (["--offline"] if source == "vdb" else [])
    assert ci.main([argv[0], *flags, *argv[4:]]) == 3
    saved = Path(argv[-1])
    project, = read(saved / "summary.json")["projects"]
    assert project["lookup_issues"] == [source + "_unsupported_package"] and project["versions_checked"] == 0
    assert not watch._load(saved)[0]["findings"]
    # Watch preserves the missing advisory for the parent even when the child matches.
    assert watch.main([str(saved), *argv[1:4], "-o", str(tmp_path / "next")]) == 3
    assert read(tmp_path / "next/findings.json")[0]["purl"] == TARGET


@pytest.mark.parametrize("case", ["digest", "scope", "known", "root", "ref", "steps", "revision", "origin"])
def test_edited_scope_or_path_rejected_even_with_recomputed_findings_hash(tmp_path, case):
    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    row, = read(saved / "findings.json")
    path, = row["dependency_paths"]
    if case == "digest":
        project["luarocks_build"]["build_sha256"] = "0" * 64
    elif case == "scope":
        path["luarocks"]["scope"] = BUILD
    elif case == "known":
        path["luarocks"]["dependencies_known"] = False
    elif case == "root":
        path["luarocks"]["root"] = True
    elif case == "ref":
        row["component_refs"] = [path["steps"][0]["to"]]
    elif case == "steps":
        path["steps"].pop(0)
    elif case == "revision":
        row["purl"] = OLDER
    else:
        row["purl_evidence"]["registry"] = "https://private.invalid"
    findings = write(saved / "findings.json", [row])
    write(saved / project["artifacts"] / "findings.json", [row])
    summary["findings_sha256"] = hashlib.sha256(findings.read_bytes()).hexdigest()
    write(saved / "summary.json", summary)
    with pytest.raises(ValueError):
        watch._load(saved)
    with pytest.raises(ValueError):
        dependency_explain.packets(saved, 1)
    assert not fleet._load(tmp_path, ["out"], [])[1]
