"""Trace installed Debian binaries to approved source advisories and replay each path."""
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.deb_fixtures import BINARY, PURL, VERSION, prepare
from tests.test_ci import read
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
