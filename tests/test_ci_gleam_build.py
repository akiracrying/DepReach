"""Verify the exact Gleam input pair, public Hex approval and saved dependency evidence."""
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.gleam_fixtures import PURL, digest, prepare
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_PARENT = "pkg:hex/gateway@1.2.3"
_DEV = "pkg:hex/testkit@1.2.3"


@pytest.mark.parametrize("case", ["shared", "main", "dev", "direct", "private", "unknown", "excluded", "raw"])
def test_approved_hex_paths(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, case)
    inventory, saved = Path(argv[0]), Path(argv[-1])
    types = detect_project_type(str(inventory))
    assert "gleam" in types and "julia" not in types
    assert discover(inventory) == ([inventory / "manifest.toml"], [])
    calls = []
    original = ci.Advisories.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", trace)
    raw = case == "raw"
    matched = case not in ("raw", "excluded")
    assert ci.main(argv) == (1 if matched else 3 if raw else 0)
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "gleam" and project["manifest"] == "manifest.toml"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if raw else [_PARENT, _DEV]
    if matched:
        expected.append(PURL)
    if case == "unknown":
        expected.append("pkg:hex/adapter@1.2.3")
    assert calls == project["packages"] == sorted(expected)
    assert project["versions_checked"] == len(expected)
    counts = project["gleam_counts"]
    assert counts["entries"] == 3 + int(case == "private") + 2 * int(case == "unknown")
    assert counts["approved"] == len(expected)
    assert counts["main_roots"] == int(not raw) + int(case == "direct")
    assert counts["dev_roots"] == int(not raw)
    assert counts["missing_edges"] == {"excluded": 2, "unknown": 1, "private": 1}.get(case, 0)
    assert counts["unrooted"] == (2 if case == "unknown" else 0)
    assert ("gleam_build" in project) != raw
    assert "gleam_installation_unverified" in project["inventory_reasons"]
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "Gleam · Hex" in html and "Gleam · Hex" in (saved / "summary.md").read_text(encoding="utf-8")
    assert "Mix production" not in html
    rows = read(saved / "findings.json")
    if matched:
        row, = rows
        assert row["purl"] == PURL and row["package"] == "codec" and row["osv_fix_versions"] == ["1.2.4"]
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert "installation_paths" not in row
        path, = row["dependency_paths"]
        scope = case if case in {"main", "dev", "unknown"} else "both"
        assert path["gleam"] == {"outer_sha256": digest(b"codec"), "scope": scope}
        assert digest(b"codec") in html
        if case == "unknown":
            assert path["status"] == "unknown" and not path["steps"]
            assert [item["purl"] for item in path["locked_parents"]] == ["pkg:hex/adapter@1.2.3"]
            assert "Recorded parents in manifest.toml" in html
        else:
            assert path["status"] == "resolved"
            parents = [] if case == "direct" else [_DEV if case == "dev" else _PARENT]
            assert [s["purl"] for s in path["steps"]] == [*parents, PURL]
            others = path["steps"][-1]["alternate_parents"]
            assert len(others) == {"direct": 2, "shared": 1, "private": 1}.get(case, 0)
        result, = read(saved / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == [path]
        assert dependency_explain.packets(saved, 1)[1]
    else:
        assert not rows
    for file in saved.rglob("*"):
        if file.is_file():
            payload = file.read_bytes()
            assert all(value not in payload for value in (b"private_service", b"private_code", b"private_parent", b"local_lib"))
            if not matched:
                assert b"codec" not in payload
            if raw:
                assert b"gateway" not in payload
    assert bool(watch._load(saved)[0]["findings"]) == matched
    output = tmp_path / "watch"
    flags = [str(saved), *argv[1:4], "--previous-advisories", argv[3], "-o", str(output)]
    assert watch.main(flags) == (3 if raw else 0)
    assert not read(output / "watch.json")["events"]
    assert read(output / "findings.json") == rows
    refreshed, = read(output / "summary.json")["projects"]
    for key in ("gleam_build", "gleam_counts", "gleam_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(output)[0]["findings"]) == matched


@pytest.mark.parametrize("case", ["main", "shared", "private", "excluded"])
def test_strict_gate_preserves_missing_installation_and_constraints(tmp_path, case):
    argv = prepare(tmp_path, case)
    del argv[-4:-2]
    assert ci.main([*argv, "--require-complete"]) == 3
    project, = read(tmp_path / "out/summary.json")["projects"]
    assert "gleam_requirements_unverified" in project["inventory_reasons"]


@pytest.mark.parametrize("case", ["julia", "gleam", "manifest", "both", "suffix"])
def test_discovery_separates_lookalike_files(tmp_path, case):
    names = {"julia": ["Manifest.toml"], "gleam": ["manifest.toml"], "manifest": ["gleam.toml"],
             "both": ["Project.toml", "manifest.toml"], "suffix": ["fake_manifest.toml", "CustomManifest.toml"]}
    for name in names[case]:
        (tmp_path / name).write_bytes(b"")
    types = detect_project_type(str(tmp_path))
    assert ("julia" in types) == (case == "julia")
    assert ("gleam" in types) == (case in {"gleam", "both"})
    paths, gaps = discover(tmp_path)
    assert [p.name for p in paths] == [n for n in names[case] if n in {"Manifest.toml", "manifest.toml"}]
    expected = {"manifest": "gleam.toml", "both": "Project.toml"}.get(case)
    assert gaps == ([{"path": expected, "reason": "unsupported_or_missing_lock"}] if expected else [])


@pytest.mark.parametrize("case", ["stale", "mixed", "foreign", "root", "duplicate", "version", "checksum",
                                  "local", "nested", "julia", "key", "scope"])
def test_contradiction_precedes_advisory_access(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, "private" if case == "local" else "shared")
    path = Path(argv[5])
    receipt = read(path)
    directory = Path(argv[0])
    if case == "stale":
        receipt["manifest_sha256"] = "0" * 64
    elif case == "mixed":
        (directory / "mix.lock").write_text("%{}", encoding="utf-8")
    elif case == "foreign":
        receipt["registry"] = "https://private.invalid"
    elif case == "root":
        receipt["project_sha256"] = "0" * 64
    elif case == "duplicate":
        receipt["packages"].append(receipt["packages"][0])
    elif case == "version":
        receipt["packages"][0]["version"] = "1.2.4"
    elif case == "checksum":
        receipt["packages"][0]["outer_sha256"] = "0" * 64
    elif case == "local":
        receipt["packages"].append({"name": "local_lib", "version": "1.2.3", "outer_sha256": "0" * 64})
    elif case == "nested":
        path = directory / "approval.json"
        argv[5] = str(path)
    elif case == "julia":
        argv[4] = "--julia-build"
    elif case == "key":
        receipt["private"] = True
    else:
        project = directory / "gleam.toml"
        project.write_bytes(project.read_bytes() + b'[dev-dependencies]\n')
        receipt["project_sha256"] = digest(project.read_bytes())
    write(path, receipt)
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("unapproved lookup"))
    assert ci.main(argv) == 4
    assert read(Path(argv[-1]) / "summary.json")["errors"]
    assert not (Path(argv[-1]) / "findings.json").exists()


@pytest.mark.parametrize("extra", [["--exclude-dev"], ["--gleam-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--julia-build", "other"], ["--omit-dev"], ["--npm-entry-file", "app.ts"], ["--target-os", "linux"]])
def test_selection_is_read_only(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("filename", ["manifest.toml", "gleam.toml", "approval.json"])
def test_verify_selected_bytes_after_lookup(tmp_path, filename, monkeypatch):
    argv = prepare(tmp_path)
    target = Path(argv[0]) / filename if filename != "approval.json" else tmp_path / filename
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(p) for p in Path(argv[-1]).rglob("findings.json"))


def _replace(saved, mutate):
    findings = saved / "findings.json"
    row, = read(findings)
    mutate(row)
    write(saved / "project-0001/findings.json", [row])
    write(findings, [row])
    summary = saved / "summary.json"
    write(summary, dict(read(summary), findings_sha256=digest(findings.read_bytes())))


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(package="alias"),
    lambda r: r.update(installed_version="1.2.4"),
    lambda r: r.update(osv_fix_versions=["1.2.5"]),
    lambda r: r.update(installation_paths=[]),
    lambda r: r.update(gleam_call_evidence={}),
    lambda r: r["source_records"][0].update(matched=False),
    lambda r: r["source_records"][0].update(ranges=[], versions=["2.0.0"]),
    lambda r: r["dependency_paths"][0]["gleam"].update(scope="dev"),
    lambda r: r["dependency_paths"][0]["gleam"].update(outer_sha256="c" * 64),
    lambda r: r["dependency_paths"][0]["steps"][-1].update(aliases=["untrusted"]),
    lambda r: r["dependency_paths"][0]["steps"][-1].update(omitted_aliases=True),
    lambda r: r["dependency_paths"][0].update(steps=[]),
])
def test_watch_rechecks_identity_and_scope_before_lookup(tmp_path, mutate, monkeypatch):
    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    _replace(saved, mutate)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("unexpected lookup"))
    output = tmp_path / "rejected"
    assert watch.main([str(saved), *argv[1:4], "-o", str(output)]) == 4
    assert read(output / "watch.json")["error"]["stage"] == "previous_report"
    assert not (output / "findings.json").exists()


@pytest.mark.parametrize("versions,issues", [
    (["1.2.3"], []), (["2.0.0"], ["osv_server_disagreement"]), ([], ["osv_affected_versions_missing"]),
])
def test_server_matched_hex_and_local_gaps(tmp_path, monkeypatch, versions, issues):
    argv = prepare(tmp_path, "private")
    calls = []

    def query(url, payload=None):
        stub = {"id": "CVE-2000-0001", "modified": "2026-01-03T19:00:00Z"}
        if payload is not None:
            assert url.endswith("/querybatch")
            calls.extend(payload["queries"])
            return {"results": [{"vulns": [stub]}, {}, {}]}
        assert url.endswith("/CVE-2000-0001")
        return {**stub, "affected": [{"package": {"ecosystem": "Hex", "name": "codec"}, "versions": versions}]}

    monkeypatch.setattr("scripts.ci_data._fetch_json", query)
    assert ci.main([argv[0], "--source", "osv", *argv[4:]]) == 1
    assert calls == [{"package": {"ecosystem": "Hex", "name": name}, "version": "1.2.3"}
                     for name in ("codec", "gateway", "testkit")]
    saved = Path(argv[-1])
    path = saved / "summary.json"
    summary = read(path)
    assert summary["projects"][0]["lookup_issues"] == issues
    assert watch._load(saved)[0]["findings"]
    if issues:
        summary["projects"][0]["lookup_issues"] = []
        write(path, summary)
        with pytest.raises(ValueError):
            watch._load(saved)


def test_switch_advisory_sources_preserves_gleam_identity(tmp_path, monkeypatch):
    from scripts import composition_analysis as vdb

    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    calls = []

    def lookup(purl, *, with_data):
        assert with_data
        calls.append(purl)
        if purl != PURL:
            return []
        cna = {"metrics": [{"cvssV3_1": {"baseSeverity": "HIGH", "baseScore": "8.0"}}]}
        return [{"cve_id": "CVE-2000-0001", "source_data": {"containers": {"cna": cna}}}]

    monkeypatch.setattr(vdb, "search_by_any", lookup)
    monkeypatch.setattr(vdb, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr("scripts.update_db.snapshot_time", lambda: None)
    out = tmp_path / "vdb"
    assert watch.main([str(saved), "--offline", "--source", "vdb", "-o", str(out)]) == 0
    assert calls == [PURL, _PARENT, _DEV]
    assert watch._load(out)[0]["findings"]
    assert read(out / "findings.json")[0]["dependency_paths"] == read(saved / "findings.json")[0]["dependency_paths"]
    replay = tmp_path / "again"
    assert watch.main([str(out), *argv[1:4], "-o", str(replay)]) == 0
    assert read(replay / "findings.json") == read(saved / "findings.json")
    _replace(out, lambda r: r.update(package="alias"))
    with pytest.raises(ValueError):
        watch._load(out)
