"""Triplet-aware reports should survive a recheck without reading the build again."""
import hashlib
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.test_ci import read, write
from tests.test_ci_vcpkg_build import _prepare
from tests.test_fleet import offline
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")


def test_manifest_alone_is_a_gap(tmp_path):
    source = Path(_prepare(tmp_path)[0])
    assert "cpp" in detect_project_type(str(source))
    assert discover(source) == ([], [{"path": "vcpkg.json", "reason": "vcpkg_approved_status_required"}])
    assert discover(source, vcpkg=True) == ([source / "vcpkg.json"], [])


@pytest.mark.parametrize("extra", [
    ["--omit-dev"], ["--apply"], ["--base-root", "."], ["--conan-build", "other"],
    ["--vcpkg-status", "another"], ["--vcpkg-build", "another"], ["--rebar-build", "other"],
])
def test_one_dedicated_installation(tmp_path, extra):
    with pytest.raises(SystemExit) as error:
        ci.main([*_prepare(tmp_path), *extra])
    assert error.value.code == 2


@pytest.mark.parametrize("direct", [True, False])
def test_watch_reproduces_approved_features_and_respects_missing_roots(tmp_path, direct):
    argv = _prepare(tmp_path)
    receipt = Path(argv[7])
    doc = read(receipt)
    doc["public_ports"][0]["direct"] = direct
    write(receipt, doc)
    assert ci.main(argv) == 1
    original = Path(argv[-1])
    row, = read(original / "findings.json")
    path, = row["dependency_paths"]
    assert path["status"] == ("resolved" if direct else "unknown")
    assert path["vcpkg"]["features"] == ["fast"]
    assert read(original / "results.sarif")["runs"][0]["results"][0]["properties"]["dependency_paths"] == [path]
    assert "vcpkg" in (original / "summary.md").read_text(encoding="utf-8")
    page = (original / "index.html").read_text(encoding="utf-8")
    assert "Port version 2" in page and "fast" in page and "b" * 64 in page
    assert dependency_explain.packets(original, 1)[1]
    build = read(original / "summary.json")["projects"][0]["vcpkg_build"]
    receipt.write_bytes(b"gone")
    for step in ("again", "twice"):
        new = tmp_path / step
        assert watch.main([str(original), *argv[1:4], "-o", str(new)]) == 0
        fresh, = read(new / "findings.json")
        assert fresh["dependency_paths"] == [path] and fresh["reachability"]["is_reachable"] is None
        assert read(new / "summary.json")["projects"][0]["vcpkg_build"] == build
        original = new


@pytest.mark.parametrize("case", ["triplet", "manifest", "scope", "build", "instances", "revision", "edges",
                                  "provider", "reachability", "counts", "digest", "features", "package",
                                  "installed_version", "source", "authority", "boolean", "unmatched"])
def test_watch_rejects_mixed_installations_before_lookup(tmp_path, case, monkeypatch):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    previous = Path(argv[-1])
    summary_path = previous / "summary.json"
    summary = read(summary_path)
    project, = summary["projects"]
    if case in {"triplet", "revision", "edges"}:
        def change(bom):
            node = bom["components"][1]
            if case == "triplet":
                node["purl"] = node["purl"].replace("x64-linux", "arm64-linux")
            elif case == "revision":
                node["properties"][1]["value"] = "0"
            else:
                bom["dependencies"].clear()
        rewrite_bom(previous, change)
    else:
        if case == "manifest":
            project["manifest"] = "conan.lock"
        elif case == "scope":
            summary["include_dev"] = False
        elif case == "build":
            del project["vcpkg_build"]
        elif case == "instances":
            project["instances"] += 1
        elif case == "provider":
            project["provider"] = "cyclonedx"
        elif case == "counts":
            summary["versions_checked"] = project["versions_checked"] = 2
        elif case == "digest":
            del summary["findings_sha256"]
        elif case == "authority":
            summary["advisories"]["source"] = "vdb"
        elif case == "boolean":
            project["findings"] = True
        else:
            findings = previous / "findings.json"
            row, = read(findings)
            if case == "features":
                row["dependency_paths"][0]["vcpkg"]["features"] = ["other"]
            elif case in {"package", "installed_version", "source"}:
                row[case] = "vdb"
            elif case == "unmatched":
                row["source_records"][0]["matched"] = False
            else:
                row["reachability"].update(status="reachable", is_reachable=True)
            write(findings, [row])
            summary["findings_sha256"] = hashlib.sha256(findings.read_bytes()).hexdigest()
        write(summary_path, summary)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("No untrusted lookup"))
    assert watch.main([str(previous), *argv[1:4], "-o", str(tmp_path / "again")]) == 4


@pytest.mark.parametrize("kind", ["status", "receipt", "manifest"])
def test_late_changes_withhold_findings(tmp_path, kind, monkeypatch):
    argv = _prepare(tmp_path)
    changed = {"status": Path(argv[5]), "receipt": Path(argv[7]), "manifest": Path(argv[0]) / "vcpkg.json"}[kind]
    original = ci.write_json

    def change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            changed.write_bytes(changed.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", change)
    assert ci.main(argv) == 4
    assert all(not read(file) for file in Path(argv[-1]).rglob("findings.json"))
