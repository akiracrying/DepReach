"""Exercise distribution-level exact matching and the separate module requirement graph."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, purl_catalog, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.carton_fixtures import (CODEC, CODEC_PATH, ENTRY, GATEWAY, PARENT, ROOT, TARGET, approval, distribution,
                                   prepare, read, record, write)
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case", ["transitive", "direct", "aliases", "unknown", "core", "private", "excluded",
                                  "missing", "raw"])
def test_approved_distribution_paths(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, case)
    inventory, saved = Path(argv[0]), Path(argv[-1])
    lock = inventory / "cpanfile.snapshot"
    (inventory / "cpanfile").write_text("die 'cpanfile must not run';", encoding="ascii")
    assert "carton" in detect_project_type(str(inventory))
    assert discover(inventory) == ([lock], [])
    calls = []
    original = purl_catalog.Index.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(purl_catalog.Index, "lookup", trace)
    raw, direct = case == "raw", case == "direct"
    selected = case not in {"raw", "missing", "private", "excluded"}
    aliases = 10 if case == "aliases" else 0
    assert ci.main(argv) == (1 if selected else 3)
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "carton" and project["manifest"] == "cpanfile.snapshot"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if direct or raw else [PARENT]
    if selected:
        expected.append(CODEC)
    assert project["packages"] == calls == sorted(expected)
    assert project["versions_checked"] == int(selected)
    n = 1 if direct or case == "missing" else 2
    assert project["carton_counts"] == {
        "distributions": n, "approved": len(expected), "provided": n + aliases,
        "requirements": int(not direct) + aliases + int(case == "core"),
        "roots": int(case not in {"raw", "unknown"}), "edges": int(selected and not direct),
        "missing": int(case in {"missing", "private", "excluded", "core"})}
    assert "carton_installation_unverified" in project["inventory_reasons"]
    assert ("carton_build" in project) != raw
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "Perl" in html and "distributions approved" in (saved / "summary.md").read_text(encoding="utf-8")
    rows = read(saved / "findings.json")
    if raw:
        assert "--carton-build" in html and "carton_registry_unapproved" in project["inventory_reasons"]
    else:
        build = project["carton_build"]
        assert build["snapshot_sha256"] == hashlib.sha256(lock.read_bytes()).hexdigest()
        assert build["build_sha256"] == hashlib.sha256(Path(argv[5]).read_bytes()).hexdigest()
        assert project["lookup_issues"] == ([] if direct else ["purl_no_record"])
    if selected:
        row, = rows
        assert row["purl"] == CODEC and row["package"] == "Example-Codec" and row["source"] == "purl"
        assert row["installed_version"] == "1.02" and "installation_paths" not in row
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        path, = row["dependency_paths"]
        digest = hashlib.sha256(CODEC_PATH.encode()).hexdigest()
        assert path["carton"] == {"pathname_sha256": digest, "root": direct, "provided": 1 + aliases,
                                  "root_modules": [ENTRY["module"]] if direct else [], "omitted_root_modules": 0}
        assert digest in html and row["purl_evidence"]["record_sha256"] in html
        if case == "unknown":
            assert path["status"] == "unknown" and not path["steps"]
            assert [item["purl"] for item in path["locked_parents"]] == [PARENT]
            assert "Recorded parents in cpanfile.snapshot" in html
        else:
            assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]] == expected
            if not direct:
                assert path["steps"][0]["carton_modules"] == ["Example::Gateway"]
            last = path["steps"][-1]
            assert last["carton_modules"][0] == "Example::Codec" and "Example::Codec" in html
            assert len(last["carton_modules"]) == min(8, 1 + aliases)
            assert last["omitted_modules"] == (3 if aliases else 0)
        result, = read(saved / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == [path]
        assert dependency_explain.packets(saved, 1)[1]
    else:
        assert not rows
    for f in saved.rglob("*"):
        if f.is_file():
            assert b"D/DE/DEMO/" not in f.read_bytes()
            if not selected:
                assert all(x not in f.read_bytes() for x in (b"Example-Codec", b"Example::Codec", b"private/"))
    assert bool(watch._load(saved)[0]["findings"]) == selected
    dest = tmp_path / "again"
    assert watch.main([str(saved), *argv[1:4], "--previous-advisories", argv[3],
                       "-o", str(dest)]) == (0 if direct else 3)
    assert read(dest / "findings.json") == rows and read(dest / "watch.json")["events"] == []
    refreshed, = read(dest / "summary.json")["projects"]
    for key in ("carton_build", "carton_counts", "carton_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(dest)[0]["findings"]) == selected


@pytest.mark.parametrize("case", ["author", "filename", "version", "private", "stale", "mixed", "registry",
                                  "module", "ambiguous", "root", "constraint", "unknown_root", "excluded_root"])
def test_contradictions_precede_lookup(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, "private" if case == "private" else "transitive")
    inventory, path = Path(argv[0]), Path(argv[5])
    lock = inventory / "cpanfile.snapshot"
    build = approval(lock, [dict(TARGET), GATEWAY], [ROOT])
    if case == "stale":
        build["snapshot_sha256"] = "0" * 64
    elif case == "mixed":
        (inventory / "requirements.txt").write_text("example==1.0", encoding="ascii")
    elif case == "registry":
        build["registry"] = "https://private.invalid"
    elif case == "filename":
        build["packages"][0]["pathname"] = CODEC_PATH.replace("D/DE/DEMO", "O/OT/OTHER")
    elif case == "author":
        build["packages"][0]["purl"] = CODEC.replace("DEMO", "OTHER")
    elif case == "version":
        build["packages"][0]["purl"] = CODEC.replace("1.02", "2.003")
    elif case == "module":
        build["packages"][0]["purl"] = CODEC.replace("Example-Codec", "Example::Codec")
    elif case == "root":
        build["roots"] = [dict(ROOT, requirement=">= 2")]
    elif case == "unknown_root":
        build["roots"] = [dict(ROOT, module="Missing")]
    elif case == "excluded_root":
        build["packages"] = [TARGET]
    elif case in {"constraint", "ambiguous"}:
        data = lock.read_text(encoding="ascii")
        if case == "constraint":
            data = data.replace(">= 2.001", ">= 3.001")
        else:
            data += distribution("O/OT/OTHER/Another-1.0.tar.gz", {"Example::Codec": "2.003"}, {})
        lock.write_bytes(data.encode())
        build = approval(lock, [TARGET, GATEWAY], [ROOT])
    write(path, build)
    monkeypatch.setattr(purl_catalog.Index, "lookup", lambda *args: pytest.fail("unexpected lookup"))
    assert ci.main(argv) == 4
    assert not read(tmp_path / "out/summary.json")["projects"]


def test_replay_never_matches_another_author_or_module_version(tmp_path):
    argv = prepare(tmp_path, "direct")
    assert ci.main(argv) == 1
    old = Path(argv[3])
    others = [record(CODEC.replace("DEMO", "OTHER")), record(CODEC.replace("1.02", "2.003"))]
    changed = write(tmp_path / "other.json", dict(read(old), records=others))
    dest = tmp_path / "again"
    assert watch.main([argv[-1], "--offline", "--purl-advisories", str(changed),
                       "--previous-advisories", argv[3], "-o", str(dest)]) == 3
    event, = read(dest / "watch.json")["events"]
    assert event["kind"] == "advisory_unconfirmed" and event["purl"] == CODEC
    assert not read(dest / "findings.json") and not read(dest / "diff.json")["resolved"]


@pytest.mark.parametrize("extra", [["--exclude-dev"], ["--purl-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--carton-build", "other"], ["--source", "vdb"], ["--advisories", "other"],
                                   ["--source", "osv"], ["--deno-build", "other"], ["--target-os", "linux"]])
def test_one_source_and_one_selection(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("filename", ["cpanfile.snapshot", "approval.json", "catalog.json"])
def test_verify_selected_bytes_after_lookup(tmp_path, filename, monkeypatch):
    argv = prepare(tmp_path)
    target = Path(argv[0]) / filename if filename == "cpanfile.snapshot" else tmp_path / filename
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


@pytest.mark.parametrize("source", ["osv", "vdb"])
def test_ordinary_sources_cannot_query_distributions(tmp_path, monkeypatch, source):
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


@pytest.mark.parametrize("case", ["digest", "scope", "path", "root", "ref", "steps", "modules", "author", "origin"])
def test_changed_selection_rejected_by_watch_and_explain(tmp_path, case):
    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    row, = read(saved / "findings.json")
    path, = row["dependency_paths"]
    if case == "digest":
        project["carton_build"]["build_sha256"] = "0" * 64
    elif case == "scope":
        project["carton_counts"]["roots"] = 2
    elif case == "path":
        path["carton"]["pathname_sha256"] = "b" * 64
    elif case == "root":
        path["carton"]["root"] = True
    elif case == "ref":
        row["component_refs"] = [path["steps"][0]["to"]]
    elif case == "steps":
        path["steps"].pop(0)
    elif case == "modules":
        path["steps"][-1]["carton_modules"] = ["Other::Codec"]
    elif case == "author":
        row["purl"] = CODEC.replace("DEMO", "OTHER")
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
