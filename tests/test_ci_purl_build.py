"""Exercise exact registry observations from selection through policy and saved reports."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, purl_catalog, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.purl_fixtures import CODEC, KIT, LUA, approval, component, prepare, read, record, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("observed", ["a", "b", "c"])
def test_github_commit_selection_is_independent_of_zig(tmp_path, observed):
    argv = prepare(tmp_path)
    inventory = Path(argv[0]) / "purl-inventory.json"
    bom = read(inventory)
    prefix = "pkg:github/acme/demo@"
    bom["components"] = packages = [component("kit", prefix + "a" * 40), component("codec", prefix + "b" * 40)]
    write(inventory, bom)
    write(Path(argv[5]), approval(inventory, packages))
    catalog = read(Path(argv[3]))
    target = prefix + observed * 40
    catalog["records"] = [record(target)]
    write(Path(argv[3]), catalog)
    assert ci.main(argv) == (3 if observed == "c" else 1)
    saved = tmp_path / "out"
    rows = read(saved / "findings.json")
    assert [row["purl"] for row in rows] == ([] if observed == "c" else [target])
    for row in rows:
        path, = row["dependency_paths"]
        assert path["purl_selection"]["root"] is (observed == "a")
        assert "zig_selection" not in path and row["reachability"]["status"] == "unsupported"
    replay = watch._load(saved)[0]["findings"]
    assert [r["purl"] for r in replay] == [r["purl"] for r in rows]
    assert [r["fingerprint"] for r in replay] == [r["fingerprint"] for r in rows]


@pytest.mark.parametrize("case", ["transitive", "direct", "unknown", "missing", "excluded", "raw"])
def test_approved_packages_and_catalog(tmp_path, case, monkeypatch):
    raw = case == "raw"
    argv = prepare(tmp_path, "transitive" if raw else case)
    if raw:
        argv[2:6] = ["--advisories", str(write(tmp_path / "empty.json", []))]
    inventory, saved = Path(argv[0]), Path(argv[-1])
    assert "purl" in detect_project_type(str(inventory))
    assert discover(inventory) == ([inventory / "purl-inventory.json"], [])
    calls = []
    original = purl_catalog.Index.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(purl_catalog.Index, "lookup", trace)
    matched = case in {"transitive", "direct", "unknown"}
    assert ci.main(argv) == (1 if matched else 3)
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "purl" and project["manifest"] == "purl-inventory.json"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if raw else [KIT] if case == "excluded" else [CODEC] if case == "direct" else [KIT, CODEC]
    assert calls == project["packages"] == expected
    assert project["versions_checked"] == int(matched)
    counts = project["purl_counts"]
    assert counts["approved"] == len(expected) and counts["components"] == (1 if case == "direct" else 2)
    assert counts["roots"] == int(case not in {"raw", "unknown"})
    assert counts["missing"] == int(case == "excluded") and counts["undeclared"] == 0
    assert "purl_installation_unverified" in project["inventory_reasons"]
    assert ("purl_build" in project) != raw
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "components approved" in html and "components approved" in (saved / "summary.md").read_text(encoding="utf-8")
    rows = read(saved / "findings.json")
    if raw:
        assert "--purl-build" in html and "purl_registry_unapproved" in project["inventory_reasons"]
    else:
        assert "Local PURL catalog" in html
        assert project["lookup_issues"] == ([] if case == "direct" else ["purl_no_record"])
        assert summary["advisories"]["sha256"] == hashlib.sha256(Path(argv[3]).read_bytes()).hexdigest()
    if matched:
        row, = rows
        assert row["purl"] == CODEC and row["cve"] == "LOCAL-1" and row["source"] == "purl"
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert "installation_paths" not in row and row["purl_evidence"]["record_sha256"] in html
        path, = row["dependency_paths"]
        data = path["purl_selection"]
        assert data["root"] is (case == "direct")
        assert data["ref_sha256"] == hashlib.sha256(b"codec").hexdigest() and data["ref_sha256"] in html
        if case == "unknown":
            assert path["status"] == "unknown" and not path["steps"]
            assert [item["purl"] for item in path["locked_parents"]] == [KIT]
            assert "Recorded parents in purl-inventory.json" in html
        else:
            assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]] == expected
        result, = read(saved / "results.sarif")["runs"][0]["results"]
        for key in ("purl_evidence", "dependency_paths", "source"):
            assert result["properties"][key] == row[key]
        assert dependency_explain.packets(saved, 1)[1]
    else:
        assert not rows
        if raw or case == "excluded":
            assert all(b"Example-Codec" not in p.read_bytes() for p in saved.rglob("*") if p.is_file())
    assert bool(watch._load(saved)[0]["findings"]) == matched


@pytest.mark.parametrize("extra", [["--exclude-dev"], ["--purl-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--purl-advisories", "other"], ["--source", "vdb"], ["--advisories", "other"],
                                   ["--source", "osv"], ["--deno-build", "other"], ["--target-os", "linux"]])
def test_one_source_and_one_selection(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("remove", [slice(1, 2), slice(4, 6)])
def test_require_explicit_offline_and_approval(tmp_path, remove):
    argv = prepare(tmp_path)
    del argv[remove]
    with pytest.raises(SystemExit) as exc:
        ci.main(argv)
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("case", ["stale", "mixed", "registry", "catalog_inside", "build_inside", "version"])
def test_bad_provenance_precedes_lookup(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path)
    inventory, path = Path(argv[0]), Path(argv[5])
    build = read(path)
    if case == "stale":
        build["inventory_sha256"] = "0" * 64
    elif case == "mixed":
        (inventory / "requirements.txt").write_text("example==1.0", encoding="ascii")
    elif case == "registry":
        build["packages"][1]["registry"] = "https://private.invalid"
    elif case == "catalog_inside":
        argv[3] = str(write(inventory / "catalog.json", read(Path(argv[3]))))
    elif case == "build_inside":
        argv[5] = str(write(inventory / "approval.json", build))
    else:
        build["packages"][1]["purl"] = CODEC.replace("1.02", "1.2")
    write(path, build)
    monkeypatch.setattr(purl_catalog.Index, "lookup", lambda *args: pytest.fail("unexpected lookup"))
    assert ci.main(argv) == 4
    assert not read(tmp_path / "out/summary.json")["projects"]


@pytest.mark.parametrize("filename", ["purl-inventory.json", "approval.json", "catalog.json"])
def test_verify_selected_bytes_after_lookup(tmp_path, filename, monkeypatch):
    argv = prepare(tmp_path)
    target = Path(argv[0]) / filename if filename == "purl-inventory.json" else tmp_path / filename
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("source", ["osv", "vdb"])
def test_ordinary_sources_cannot_query_local_identities(tmp_path, monkeypatch, source):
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
    assert read(tmp_path / "next/findings.json")[0]["purl"] == CODEC



@pytest.mark.parametrize("old_kit,new_kit", [(True, True), (False, True), (True, False), (False, False)])
def test_exact_severity_change_survives_unrelated_gap(tmp_path, old_kit, new_kit):
    argv = prepare(tmp_path)
    old, new, dest = Path(argv[3]), tmp_path / "next.json", tmp_path / "again"
    catalog = read(old)
    for path, kit, severity in [(old, old_kit, "HIGH"), (new, new_kit, "CRITICAL")]:
        records = [dict(record(), severity=severity)] + ([record(KIT)] if kit else [])
        write(path, dict(catalog, records=records))
    assert ci.main(argv) == 1
    assert watch.main([argv[-1], "--offline", "--purl-advisories", str(new), "--previous-advisories", str(old),
                       "--fail-on-event", "severity_changed", "-o", str(dest)]) == (1 if new_kit else 3)
    state = read(dest / "watch.json")
    assert state["event_policy"]["matched"] == {"severity_changed": 1}
    change, = [e for e in state["events"] if e["kind"] == "severity_changed"]
    assert change["purl"] == CODEC and change["previous_severity"] == "HIGH" and change["severity"] == "CRITICAL"
    watch._load(dest)


def test_limit_covers_multiple_advisories_for_one_instance(tmp_path, monkeypatch):
    argv = prepare(tmp_path, "direct")
    catalog = Path(argv[3])
    write(catalog, dict(read(catalog), records=[dict(record(), id=f"LOCAL-{i}") for i in range(10)]))
    monkeypatch.setattr(purl_catalog, "_PATH_BYTES", 2000)
    assert ci.main(argv) == 4
    assert read(tmp_path / "out/summary.json")["projects"] == [
        {"manifest": "purl-inventory.json", "status": "failed"}]
    assert not read(tmp_path / "out/findings.json")


@pytest.mark.parametrize("exact,other", [(KIT, KIT.split("#")[0]), (KIT, KIT.replace("Core", "Other")),
                                         (CODEC, CODEC.replace("DEMO", "OTHER")), (CODEC, CODEC.replace("1.02", "1.2")),
                                         (LUA, LUA[:-1] + "2"), (LUA, LUA.replace("/example", "/team/example"))])
def test_keep_other_releases_and_separate_instances(tmp_path, exact, other):
    argv = prepare(tmp_path)
    path, saved = Path(argv[0]) / "purl-inventory.json", Path(argv[-1])
    refs = ["private-first", "private-second", "private-other"]
    components = [component(ref, purl) for ref, purl in zip(refs, [exact, exact, other])]
    edges = [{"ref": "app", "dependsOn": refs}] + [{"ref": ref, "dependsOn": []} for ref in refs]
    write(path, dict(read(path), components=components, dependencies=edges))
    write(Path(argv[5]), approval(path, components))
    catalog = Path(argv[3])
    write(catalog, dict(read(catalog), records=[record(exact)]))
    assert ci.main(argv) == 1
    project, = read(saved / "summary.json")["projects"]
    assert project["instances"] == 3 and project["versions_checked"] == 1
    assert project["packages"] == sorted([exact, other]) and project["lookup_issues"] == ["purl_no_record"]
    row, = read(saved / "findings.json")
    assert row["purl"] == exact and len(set(row["component_refs"])) == len(row["dependency_paths"]) == 2
    assert {p["purl_selection"]["ref_sha256"] for p in row["dependency_paths"]} == {
        hashlib.sha256(r.encode()).hexdigest() for r in refs[:2]}
    assert dependency_explain.packets(saved, 1)[1] and watch._load(saved)[0]["findings"]
    assert all(b"private-" not in f.read_bytes() for f in saved.rglob("*") if f.is_file())
