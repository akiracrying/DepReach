"""Trace selected Alpine subpackages and reject mistaken public origin evidence."""
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.apk_fixtures import FIX, PURL, VERSION, prepare
from tests.test_ci import read, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case", ["transitive", "raw", "missing", "collision", "conflict", "excluded", "negative",
                                  "virtual", "fuzzy", "siblings", "cycle", "other_release", "unrooted"])
def test_approved_alpine_origins(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, case)
    folder, saved = Path(argv[0]), Path(argv[-1])
    assert "apk" in detect_project_type(str(folder))
    assert discover(folder) == ([folder / "apk-installed"], [])
    seen = []
    original = ci.Advisories.lookup

    def trace(self, purl):
        seen.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", trace)
    raw = case == "raw"
    matched = case not in ("raw", "other_release")
    assert ci.main(argv) == (3 if raw else int(matched))
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "apk" and project["manifest"] == "apk-installed"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if raw else [PURL, "pkg:apk/alpine/viewer@1.0-r0?arch=source&distro=alpine-3.24"]
    if not raw and case != "excluded":
        expected.append("pkg:apk/alpine/renderer@1.0-r0?arch=source&distro=alpine-3.24")
    assert project["packages"] == seen == sorted(expected)
    assert project["versions_checked"] == len(expected)
    counts = project["apk_counts"]
    assert counts["records"] == 4 + 2 * int(case == "siblings") + int(case == "collision")
    assert counts["approved"] == project["instances"] == len(expected) + 2 * int(case == "siblings")
    assert counts["missing"] == int(case in ("missing", "excluded", "conflict"))
    assert counts["ambiguous"] == int(case in ("collision", "virtual", "fuzzy"))
    assert counts["roots"] == int(case not in ("raw", "unrooted")) + int(case == "siblings")
    assert counts["requirements"] == (0 if raw else 2 - int(case in ("negative", "excluded")) + int(case == "cycle"))
    assert ("apk_build" in project) != raw
    assert "apk_binary_inclusion_unverified" in project["inventory_reasons"]
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "Alpine" in html and "Alpine" in (saved / "summary.md").read_text(encoding="utf-8")
    rows = read(saved / "findings.json")
    if matched:
        row, = rows
        assert row["purl"] == PURL and row["package"] == "codec" and row["installed_version"] == VERSION
        assert row["osv_fix_versions"] == [FIX] and "installation_paths" not in row
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        paths = {path["apk"]["binary"]: path for path in row["dependency_paths"]}
        assert len(row["component_refs"]) == len(paths) == (3 if case == "siblings" else 1)
        if case == "siblings":
            assert paths["codec-doc"]["status"] == "unknown" and not paths["codec-doc"]["steps"]
            assert paths["codec-data"]["apk"]["root"] and len(paths["codec-data"]["steps"]) == 1
            assert "codec-doc:noarch@" in html and "codec-data:noarch@" in html
        path = paths["codec-libs"]
        assert path["apk"] == {"binary": "codec-libs", "architecture": "x86_64", "version": VERSION, "root": False}
        assert f"codec-libs:x86_64@{VERSION}" in html
        if case in ("transitive", "cycle", "siblings"):
            assert path["status"] == "resolved"
            assert [step["apk"]["binary"] for step in path["steps"]] == ["viewer", "renderer", "codec-libs"]
            assert path["steps"][-1]["purl"] == PURL and counts["edges"] == 2 + int(case == "cycle")
        else:
            assert path["status"] == "unknown" and not path["steps"]
            if case == "unrooted":
                parent, = path["locked_parents"]
                assert parent["apk"]["binary"] == "renderer" and "Recorded parents in apk-installed" in html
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
            for secret in (b"private-", b"Private Tester", b"Private description", b"tester@example", b"libcodec.so"):
                assert secret not in payload
            if raw:
                assert b"codec-libs" not in payload and b"renderer" not in payload
    output = tmp_path / "watch"
    assert watch.main([str(saved), *argv[1:4], "--previous-advisories", argv[3], "-o", str(output)]) == (3 if raw else 0)
    assert not read(output / "watch.json")["events"]
    assert read(output / "findings.json") == rows
    refreshed, = read(output / "summary.json")["projects"]
    for key in ("apk_build", "apk_counts", "apk_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(output)[0]["findings"]) == matched


@pytest.mark.parametrize("change", ["origin", "release", "architecture", "root", "digest", "approver", "extra"])
def test_contradiction_precedes_advisory_access(tmp_path, change, monkeypatch):
    argv = prepare(tmp_path)
    approval = tmp_path / "approval.json"
    data = read(approval)
    if change == "release":
        data["release"] = "v3.24"
    elif change == "digest":
        data["installed_sha256"] = "0" * 64
    elif change == "approver":
        argv[5] = str(write(Path(argv[0]) / "inside.json", data))
    elif change == "extra":
        (Path(argv[0]) / "Cargo.lock").write_text("version = 3\n")
    else:
        data["packages"][-1][change] = {"origin": "codec-libs", "architecture": "noarch", "root": 0}[change]
    write(approval, data)
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *a: pytest.fail("unexpected lookup"))
    assert ci.main(argv) == 4
    assert read(Path(argv[-1]) / "summary.json")["errors"]
    assert not (Path(argv[-1]) / "findings.json").exists()
