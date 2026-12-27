"""Exercise CocoaPods selections through the CLI, path exports and saved catalog replay."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, purl_catalog, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.cocoapods_fixtures import KIT, PARENT, SIBLING, approval, prepare, read, record, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case", ["transitive", "direct", "sibling", "unknown", "local", "private", "missing", "raw"])
def test_public_subspec_paths(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, case)
    inventory, saved = Path(argv[0]), Path(argv[-1])
    lock = inventory / "Podfile.lock"
    (inventory / "Podfile").write_text("raise 'Podfile must not run'", encoding="ascii")
    (inventory / "ExampleKit.podspec").write_text("raise 'podspec must not run'", encoding="ascii")
    assert "cocoapods" in detect_project_type(str(inventory))
    assert discover(inventory) == ([lock], [])
    calls = []
    original = purl_catalog.Index.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(purl_catalog.Index, "lookup", trace)
    raw = case == "raw"
    direct = case == "direct"
    external = case in {"local", "private"}
    matched = case in {"transitive", "direct", "sibling", "unknown"}
    assert ci.main(argv) == (1 if matched else 3)
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "cocoapods" and project["manifest"] == "Podfile.lock"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if direct or raw else [PARENT]
    if matched:
        expected.append(KIT)
    if case == "sibling":
        expected.append(SIBLING)
    assert project["packages"] == calls == sorted(expected)
    assert project["versions_checked"] == int(matched)
    assert project["cocoapods_counts"] == {
        "specs": 2 - int(case in ("direct", "missing")) + int(case == "sibling"),
        "approved": len(expected), "subspecs": int(case != "missing") + int(case == "sibling"),
        "external": int(external), "roots": int(case not in {"raw", "unknown"}) + int(case == "sibling"),
        "edges": int(matched and not direct), "missing": int(external or case == "missing") + int(case == "local"),
        "unverified": 0}
    assert "cocoapods_installation_unverified" in project["inventory_reasons"]
    assert ("cocoapods_build" in project) != raw
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "CocoaPods" in html and "specs approved" in (saved / "summary.md").read_text(encoding="utf-8")
    rows = read(saved / "findings.json")
    if raw:
        assert "--cocoapods-build" in html and "cocoapods_registry_unapproved" in project["inventory_reasons"]
    else:
        build = project["cocoapods_build"]
        assert build["lock_sha256"] == hashlib.sha256(lock.read_bytes()).hexdigest()
        assert build["build_sha256"] == hashlib.sha256(Path(argv[5]).read_bytes()).hexdigest()
        assert project["lookup_issues"] == ([] if direct else ["purl_no_record"])
    if matched:
        row, = rows
        assert row["purl"] == KIT and row["package"] == "ExampleKit/Core" and row["source"] == "purl"
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert "installation_paths" not in row and row["purl_evidence"]["record_sha256"] in html
        path, = row["dependency_paths"]
        assert path["cocoapods"] == {"spec_sha1": "a" * 40, "root": direct}
        assert "Spec checksum (SHA-1)" in html and "a" * 40 in html
        if case == "unknown":
            assert path["status"] == "unknown" and not path["steps"]
            assert [item["purl"] for item in path["locked_parents"]] == [PARENT]
            assert "Recorded parents in Podfile.lock" in html
        else:
            assert path["status"] == "resolved"
            assert [s["purl"] for s in path["steps"]] == ([KIT] if direct else [PARENT, KIT])
        result, = read(saved / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == [path]
        assert dependency_explain.packets(saved, 1)[1]
    else:
        assert not rows
        for f in saved.rglob("*"):
            if f.is_file():
                assert all(value not in f.read_bytes() for value in (b"ExampleKit", b"private-source", b"private.invalid"))
    assert bool(watch._load(saved)[0]["findings"]) == matched
    dest = tmp_path / "again"
    assert watch.main([str(saved), *argv[1:4], "--previous-advisories", argv[3],
                       "-o", str(dest)]) == (0 if direct else 3)
    assert read(dest / "findings.json") == rows and read(dest / "watch.json")["events"] == []
    refreshed, = read(dest / "summary.json")["projects"]
    for key in ("cocoapods_build", "cocoapods_counts", "cocoapods_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(dest)[0]["findings"]) == matched


@pytest.mark.parametrize("case", ["local", "private", "stale", "mixed", "registry", "checksum", "root",
                                  "version", "subspec", "parent", "catalog_inside", "build_inside", "no_checksum"])
def test_contradictions_precede_lookup(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, case if case in {"local", "private"} else "transitive")
    inventory, path = Path(argv[0]), Path(argv[5])
    lock = inventory / "Podfile.lock"
    build = approval(lock, [PARENT, KIT])
    if case == "stale":
        build["lock_sha256"] = "0" * 64
    elif case == "mixed":
        (inventory / "requirements.txt").write_text("example==1.0", encoding="ascii")
    elif case == "registry":
        build["registry"] = "https://private.invalid"
    elif case == "checksum":
        build["packages"][1]["spec_sha1"] = "b" * 40
    elif case == "root":
        build["packages"][1]["purl"] = KIT.split("#")[0]
    elif case == "subspec":
        build["packages"][1]["purl"] = SIBLING
    elif case == "version":
        build["packages"][1]["purl"] = KIT.replace("1.2.3", "1.2.4")
    elif case == "catalog_inside":
        argv[3] = str(write(inventory / "catalog.json", read(Path(argv[3]))))
    elif case == "build_inside":
        argv[5] = str(write(inventory / "approval.json", build))
    elif case in ("parent", "no_checksum"):
        data = lock.read_text(encoding="ascii")
        data = data.replace("~> 1.2", "~> 2.0") if case == "parent" else data.replace("  ExampleKit: " + "a" * 40, "")
        lock.write_bytes(data.encode())
        build = approval(lock, [PARENT, KIT])
    write(path, build)
    monkeypatch.setattr(purl_catalog.Index, "lookup", lambda *args: pytest.fail("unexpected lookup"))
    assert ci.main(argv) == 4
    assert not read(tmp_path / "out/summary.json")["projects"]


@pytest.mark.parametrize("extra", [["--exclude-dev"], ["--purl-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--cocoapods-build", "other"], ["--source", "vdb"], ["--advisories", "other"],
                                   ["--source", "osv"], ["--deno-build", "other"], ["--target-os", "linux"]])
def test_one_source_and_one_selection(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("filename", ["Podfile.lock", "approval.json", "catalog.json"])
def test_verify_selected_bytes_after_lookup(tmp_path, filename, monkeypatch):
    argv = prepare(tmp_path)
    target = Path(argv[0]) / filename if filename == "Podfile.lock" else tmp_path / filename
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


def test_catalog_root_record_does_not_cover_subspecs(tmp_path):
    argv = prepare(tmp_path, "sibling")
    catalog = Path(argv[3])
    write(catalog, dict(read(catalog), records=[record(KIT.split("#")[0])]))
    assert ci.main(argv) == 3
    saved = Path(argv[-1])
    assert not watch._load(saved)[0]["findings"]
    changed = write(tmp_path / "changed.json", dict(read(catalog), records=[record(SIBLING)]))
    dest = tmp_path / "again"
    assert watch.main([str(saved), "--offline", "--purl-advisories", str(changed),
                       "--previous-advisories", argv[3], "-o", str(dest)]) == 3
    event, = read(dest / "watch.json")["events"]
    assert event["kind"] == "new_advisory" and event["purl"] == SIBLING
    row, = read(dest / "findings.json")
    assert row["purl"] == SIBLING and row["dependency_paths"][0]["cocoapods"]["root"]


@pytest.mark.parametrize("source", ["osv", "vdb"])
def test_ordinary_sources_cannot_query_public_specs(tmp_path, monkeypatch, source):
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
    assert read(tmp_path / "next/findings.json")[0]["purl"] == KIT


@pytest.mark.parametrize("case", ["digest", "scope", "sha1", "root", "ref", "steps", "subspec", "origin"])
def test_changed_selection_rejected_by_watch_and_explain(tmp_path, case):
    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    row, = read(saved / "findings.json")
    path, = row["dependency_paths"]
    if case == "digest":
        project["cocoapods_build"]["build_sha256"] = "0" * 64
    elif case == "scope":
        project["cocoapods_counts"]["roots"] = 2
    elif case == "sha1":
        path["cocoapods"]["spec_sha1"] = "b" * 40
    elif case == "root":
        path["cocoapods"]["root"] = True
    elif case == "ref":
        row["component_refs"] = [path["steps"][0]["to"]]
    elif case == "steps":
        path["steps"].pop(0)
    elif case == "subspec":
        row["purl"] = SIBLING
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


def test_declared_but_unapproved_parent_cannot_bridge(tmp_path):
    argv = prepare(tmp_path)
    saved, lock = Path(argv[-1]), Path(argv[0]) / "Podfile.lock"
    write(Path(argv[5]), approval(lock, [KIT]))
    assert ci.main(argv) == 1
    row, = read(saved / "findings.json")
    path, = row["dependency_paths"]
    assert path["status"] == "unknown" and not path["steps"] and "locked_parents" not in path
    project, = read(saved / "summary.json")["projects"]
    assert project["cocoapods_counts"]["missing"] == 1 and project["versions_checked"] == 1
    assert "cocoapods_roots_unknown" in project["inventory_reasons"]
    assert watch._load(saved)[0]["findings"]
    for f in saved.rglob("*"):
        if f.is_file():
            assert b"ExampleGateway" not in f.read_bytes()
