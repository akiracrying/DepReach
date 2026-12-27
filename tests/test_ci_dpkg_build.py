"""Trace installed Debian binaries to approved source advisories and replay each path."""
from hashlib import sha256
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.deb_fixtures import BINARY, PURL, VERSION, prepare
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case", ["transitive", "raw", "missing", "alternative", "conflict", "excluded",
                                  "multiarch", "cycle", "held", "other_release", "unrooted"])
def test_approved_debian_sources(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, case)
    inventory, saved = Path(argv[0]), Path(argv[-1])
    assert "dpkg" in detect_project_type(str(inventory))
    assert discover(inventory) == ([inventory / "dpkg-status"], [])
    calls = []
    original = ci.Advisories.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", trace)
    raw = case == "raw"
    matched = case not in ("raw", "other_release")
    assert ci.main(argv) == (1 if matched else 3 if raw else 0)
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "dpkg" and project["manifest"] == "dpkg-status"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    sources = [] if raw else [PURL, "pkg:deb/debian/viewer@1.0-1?arch=source&distro=13"]
    if not raw and case != "excluded":
        sources.append("pkg:deb/debian/renderer@1.0-1?arch=source&distro=13")
    assert calls == project["packages"] == sorted(sources)
    assert project["versions_checked"] == len(sources)
    counts = project["dpkg_counts"]
    assert counts["records"] == counts["installed"] + 1 == (6 if case == "multiarch" else 4)
    assert counts["approved"] == project["instances"] == len(sources) + 2 * int(case == "multiarch")
    assert counts["missing"] == int(case in ("missing", "excluded", "conflict"))
    assert counts["ambiguous"] == int(case == "alternative")
    assert counts["roots"] == int(case not in ("raw", "unrooted")) + int(case == "multiarch")
    assert ("dpkg_build" in project) != raw
    assert "dpkg_binary_inclusion_unverified" in project["inventory_reasons"]
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "Debian" in html and "Debian" in (saved / "summary.md").read_text(encoding="utf-8")
    rows = read(saved / "findings.json")
    if matched:
        row, = rows
        assert row["purl"] == PURL and row["package"] == "codec" and row["installed_version"] == VERSION
        assert row["osv_fix_versions"] == ["1:1.2.3-1"] and "installation_paths" not in row
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        by_arch = {path["dpkg"]["architecture"]: path for path in row["dependency_paths"]}
        assert len(row["component_refs"]) == len(by_arch) == (3 if case == "multiarch" else 1)
        if case == "multiarch":
            assert by_arch["i386"]["status"] == "unknown" and not by_arch["i386"]["steps"]
            assert by_arch["all"]["dpkg"]["root"] and len(by_arch["all"]["steps"]) == 1
            assert "libcodec1:i386@" in html and "codec-data:all@" in html
        path = by_arch["amd64"]
        assert path["dpkg"] == {"binary": "libcodec1", "architecture": "amd64", "version": BINARY, "root": False}
        assert f"libcodec1:amd64@{BINARY}" in html
        if case in ("transitive", "cycle", "held", "multiarch"):
            assert path["status"] == "resolved"
            assert [step["dpkg"]["binary"] for step in path["steps"]] == ["viewer", "renderer", "libcodec1"]
            assert path["steps"][-1]["purl"] == PURL
            assert counts["edges"] == 2 + int(case == "cycle")
        else:
            assert path["status"] == "unknown" and not path["steps"]
            if case == "unrooted":
                parent, = path["locked_parents"]
                assert parent["dpkg"]["binary"] == "renderer" and "Recorded parents in dpkg-status" in html
            else:
                assert "locked_parents" not in path
        result, = read(saved / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == row["dependency_paths"]
        assert dependency_explain.packets(saved, 1)[1]
    else:
        assert not rows
    for file in saved.rglob("*"):
        if file.is_file():
            payload = file.read_bytes()
            for secret in (b"private-", b"Private Tester", b"Private description", b"tester@example"):
                assert secret not in payload
            if raw:
                assert b"libcodec1" not in payload and b"renderer" not in payload
    assert bool(watch._load(saved)[0]["findings"]) == matched
    output = tmp_path / "watch"
    assert watch.main([str(saved), *argv[1:4], "--previous-advisories", argv[3], "-o", str(output)]) == (3 if raw else 0)
    assert not read(output / "watch.json")["events"]
    assert read(output / "findings.json") == rows
    refreshed, = read(output / "summary.json")["projects"]
    for key in ("dpkg_build", "dpkg_counts", "dpkg_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(output)[0]["findings"]) == matched


def test_new_source_advisory_reuses_three_distinct_installed_binaries(tmp_path):
    argv = prepare(tmp_path, "multiarch")
    previous = write(tmp_path / "previous.json", [])
    assert ci.main([*argv[:3], str(previous), *argv[4:]]) == 0
    output = tmp_path / "watch"
    assert watch.main([argv[-1], *argv[1:4], "--previous-advisories", str(previous), "-o", str(output)]) == 0
    assert read(output / "watch.json")["events"]
    row, = read(output / "findings.json")
    assert row["purl"] == PURL and len(row["dependency_paths"]) == 3
    assert watch._load(output)[0]["findings"]


@pytest.mark.parametrize("case", ["transitive", "raw", "other_release", "alternative", "missing"])
def test_no_complete_coverage_claim(tmp_path, case):
    argv = prepare(tmp_path, case)
    del argv[-4:-2]
    assert ci.main([*argv, "--require-complete"]) == 3


@pytest.mark.parametrize("extra", [["--dpkg-build", "other"], ["--apply"], ["--base-root", "."],
                                   ["--julia-build", "other"], ["--omit-dev"], ["--target-os", "linux"]])
def test_selection_is_read_only(tmp_path, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *extra])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("filename", ["dpkg-status", "approval.json"])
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


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(package="libcodec1"),
    lambda r: r.update(installed_version=BINARY),
    lambda r: r.update(osv_fix_versions=["1:2.0-1"]),
    lambda r: r.update(installation_paths=[]),
    lambda r: r.update(gleam_call_evidence={}),
    lambda r: r["source_records"][0].update(matched=False),
    lambda r: r["source_records"][0].update(ranges=[], versions=["1:2.0-1"]),
    lambda r: r["dependency_paths"][0]["dpkg"].update(architecture="i386"),
    lambda r: r["dependency_paths"][0]["dpkg"].update(version=VERSION),
    lambda r: r["dependency_paths"][0]["steps"][-1]["dpkg"].update(root=True),
    lambda r: r["dependency_paths"][0]["steps"][-1].update(purl=PURL.replace("13", "12")),
    lambda r: r["dependency_paths"][0].update(steps=[]),
])
def test_watch_rechecks_identity_and_scope_before_lookup(tmp_path, mutate, monkeypatch):
    argv = prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    findings = saved / "findings.json"
    row, = read(findings)
    mutate(row)
    write(saved / "project-0001/findings.json", [row])
    write(findings, [row])
    summary = saved / "summary.json"
    write(summary, dict(read(summary), findings_sha256=sha256(findings.read_bytes()).hexdigest()))
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("unexpected lookup"))
    output = tmp_path / "rejected"
    assert watch.main([str(saved), *argv[1:4], "-o", str(output)]) == 4
    assert read(output / "watch.json")["error"]["stage"] == "previous_report"
    assert not (output / "findings.json").exists()


@pytest.mark.parametrize("filename", ["bom.json", "spdx.json"])
def test_imported_sbom_does_not_authorize_debian_sources(tmp_path, filename, monkeypatch):
    from tests.test_polyglot import cdx
    from tests.test_spdx import _doc, _pkg, CHILD
    argv = prepare(tmp_path, "raw")
    (Path(argv[0]) / "dpkg-status").rename(tmp_path / "archived-status")
    data = cdx({"name": "codec", "purl": PURL}) if filename == "bom.json" else _doc(_pkg(CHILD, "codec", PURL))
    write(Path(argv[0]) / filename, data)
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("unapproved lookup"))
    assert ci.main(argv) == 3
    project, = read(Path(argv[-1]) / "summary.json")["projects"]
    assert not project["packages"] and project["versions_checked"] == 0


def test_source_path_budget_accounts_for_all_advisories(tmp_path, monkeypatch):
    argv = prepare(tmp_path)
    original = ci.Advisories.lookup

    def repeat(self, purl):
        rows, gaps = original(self, purl)
        return rows * 30_000, gaps

    monkeypatch.setattr(ci.Advisories, "lookup", repeat)
    assert ci.main(argv) == 4
    assert read(Path(argv[-1]) / "findings.json") == []
    assert read(Path(argv[-1]) / "summary.json")["errors"] == [
        {"stage": "scan", "manifest": "dpkg-status", "kind": "ValueError"}]
