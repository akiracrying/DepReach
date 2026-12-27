"""Verify installed WordPress extension identity through CI, exports and advisory refresh."""
from pathlib import Path

import pytest

from scripts import ci, dependency_explain, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.test_ci import read, write
from tests.test_fleet import offline
from tests.wordpress_fixtures import coordinate, prepare


pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("case", ["transitive", "raw", "theme", "both", "core", "unscoped", "fixed",
                                  "wrong_kind", "hidden", "missing", "diamond", "unrooted", "cycle"])
def test_approved_wordpress_installations(tmp_path, case, monkeypatch):
    argv = prepare(tmp_path, case)
    folder, saved = Path(argv[0]), Path(argv[-1])
    assert "wordpress" in detect_project_type(str(folder))
    assert discover(folder) == ([folder / "wordpress-inventory.json"], [])
    seen = []
    original = ci.Advisories.lookup

    def trace(self, purl):
        seen.append(purl)
        return original(self, purl)

    monkeypatch.setattr(ci.Advisories, "lookup", trace)
    raw = case == "raw"
    expected = {"plugin", "theme"} if case == "both" else {"theme"} if case == "theme" else {"plugin"}
    if case in ("raw", "core", "unscoped", "fixed"):
        expected.clear()
    assert ci.main(argv) == (3 if raw else int(bool(expected)))
    summary = read(saved / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == "wordpress" and project["manifest"] == "wordpress-inventory.json"
    assert project["update"] == "not_requested" and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    packages = [coordinate("plugin", slug) for slug in ("viewer", "gallery", "reader")]
    packages.extend([coordinate("theme", "layout"), coordinate("theme")])
    if case == "diamond":
        packages.append(coordinate("plugin", "other"))
    if raw:
        packages.clear()
    assert project["packages"] == seen == sorted(packages)
    assert project["versions_checked"] == len(packages) - 2 * int(case == "unscoped")
    assert ("osv_wordpress_scope_unresolved" in project["lookup_issues"]) == (case == "unscoped")
    assert ("wordpress_build" in project) != raw
    counts = project["wordpress_counts"]
    assert counts["records"] == 7 + int(case == "diamond")
    assert counts["approved"] == project["instances"] == len(packages)
    assert counts["other"] == (7 if raw else 2)
    assert counts["missing"] == int(case in ("hidden", "wrong_kind", "missing"))
    assert counts["inactive"] == int(not raw)
    assert counts["themes"] == (0 if raw else 2)
    assert counts["plugins"] == len(packages) - counts["themes"]
    assert ("wordpress_dependency_cycle" in project["inventory_reasons"]) == (case == "cycle")
    html = (saved / "index.html").read_text(encoding="utf-8")
    assert "WordPress" in html and "WordPress" in (saved / "summary.md").read_text(encoding="utf-8")
    if case == "transitive":
        assert "viewer@1.0 (active-network) → gallery@1.0 (active) → reader@1.0 (inactive)" in html
        assert "Plugins 3 · Themes 2 · Inactive 1" in html
    rows = read(saved / "findings.json")
    assert len(rows) == len(expected)
    assert {row["purl"] for row in rows} == {coordinate(kind) for kind in expected}
    results = read(saved / "results.sarif")["runs"][0]["results"]
    assert len(results) == len(rows)
    for row in rows:
        kind = "plugin" if row["purl"] == coordinate("plugin") else "theme"
        status = "inactive" if kind == "plugin" else "parent"
        assert row["installed_version"] == "1.0" and row["package"] == "reader"
        assert row["osv_fix_versions"] == (["1.0.0"] if kind == "plugin" else ["1.1"])
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        path, = row["dependency_paths"]
        assert path["wordpress"] == {"kind": kind, "root": False, "status": status}
        assert f"WordPress · {kind} · {status}" in html
        assert any(r["properties"]["dependency_paths"] == [path] for r in results)
        if case in ("wrong_kind", "hidden", "missing", "unrooted"):
            assert path["status"] == "unknown" and not path["steps"]
            if case == "unrooted":
                parent, = path["locked_parents"]
                assert parent["purl"] == coordinate("plugin", "gallery")
                assert parent["wordpress"] == {"kind": "plugin", "root": False, "status": "active"}
                assert "Recorded parents in wordpress-inventory.json" in html
        else:
            assert path["status"] == "resolved"
            states = [step["wordpress"]["status"] for step in path["steps"]]
            assert all(step["wordpress"]["kind"] == kind for step in path["steps"])
            if kind == "plugin":
                assert states[0] in ("active-network", "active") and states[1:] == ["active", "inactive"]
                assert bool(path["steps"][1]["alternate_parents"]) == (case in ("diamond", "cycle"))
            else:
                assert states == ["active", "parent"]
    if rows:
        assert dependency_explain.packets(saved, 2)[1]
    output = tmp_path / "watch"
    assert watch.main([str(saved), *argv[1:4], "--previous-advisories", argv[3], "-o", str(output)]) == (
        3 if case in ("raw", "unscoped") else 0)
    assert not read(output / "watch.json")["events"]
    assert read(output / "findings.json") == rows
    refreshed, = read(output / "summary.json")["projects"]
    for key in ("wordpress_build", "wordpress_counts", "wordpress_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(output)[0]["findings"]) == bool(rows)
    for report in (saved, output):
        for file in report.rglob("*"):
            if file.is_file():
                payload = file.read_bytes()
                for secret in (b"private-", b"internal-build", b"preview-only"):
                    assert secret not in payload
                if raw:
                    assert b"pkg:generic/wordpress/" not in payload and b"gallery" not in payload


@pytest.mark.parametrize("damage", ["kind", "origin", "version", "root", "approval", "inventory", "mixed", "slug"])
def test_reject_contradictory_approvals_before_lookup(tmp_path, monkeypatch, damage):
    argv = prepare(tmp_path)
    receipt = Path(argv[5])
    approval = read(receipt)
    if damage == "approval":
        argv[5] = str(write(Path(argv[0]) / "inside.json", approval))
    elif damage == "inventory":
        inventory = Path(argv[0]) / "wordpress-inventory.json"
        inventory.write_bytes(inventory.read_bytes() + b"\n")
    elif damage == "mixed":
        write(Path(argv[0]) / "package-lock.json", {})
    else:
        approval["packages"][0][damage] = {"kind": "theme", "origin": "https://wordpress.org/themes/viewer/",
                                            "version": "1.0.0", "root": 1, "slug": "private-bridge"}[damage]
    write(receipt, approval)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *_: pytest.fail("unexpected advisory lookup"))
    assert ci.main(argv) == 4
    saved = Path(argv[-1])
    assert read(saved / "summary.json")["errors"] and not (saved / "findings.json").exists()


@pytest.mark.parametrize("flags", [["--apply"], ["--base-root", "."], ["--omit-dev"], ["--github-actions"],
                                   ["--shards-build", "other"], ["--wordpress-build", "other"]])
def test_wordpress_requires_dedicated_approval(tmp_path, flags):
    with pytest.raises(SystemExit) as exc:
        ci.main([*prepare(tmp_path), *flags])
    assert exc.value.code == 2 and not (tmp_path / "out").exists()


@pytest.mark.parametrize("removed", ["theme", "plugin"])
def test_same_slug_version_and_advisory_remain_distinct_on_refresh(tmp_path, removed):
    argv = prepare(tmp_path, "both")
    previous, saved = Path(argv[3]), Path(argv[-1])
    plugin, theme = read(previous)
    theme.update(id=plugin["id"], aliases=plugin["aliases"])
    write(previous, [plugin, theme])
    assert ci.main(argv) == 1
    before = read(saved / "findings.json")
    assert len({row["fingerprint"] for row in before}) == 2
    remaining = "plugin" if removed == "theme" else "theme"
    latest = write(tmp_path / "new.json", [plugin if remaining == "plugin" else theme])
    dest = tmp_path / "after"
    assert watch.main([str(saved), "--offline", "--previous-advisories", str(previous),
                       "--advisories", str(latest), "-o", str(dest)]) == 0
    event, = read(dest / "watch.json")["events"]
    assert event["kind"] == "advisory_unconfirmed" and event["purl"] == coordinate(removed)
    assert event["previous_fix_hints"] == (["1.1"] if removed == "theme" else ["1.0.0"])
    kept, = read(dest / "findings.json")
    assert kept["purl"] == coordinate(remaining) and kept in before


@pytest.mark.parametrize("kind", ["plugin", "theme"])
def test_imported_bom_cannot_assert_wordpress_origin(tmp_path, monkeypatch, kind):
    argv = prepare(tmp_path, "both")
    directory = tmp_path / "untrusted"
    write(directory / "bom.json", {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                                   "components": [{"type": "library", "name": "reader", "version": "1.0",
                                                   "purl": coordinate(kind), "bom-ref": "self-selected"}]})
    monkeypatch.setattr(ci.Advisories, "lookup", lambda *_: pytest.fail("unapproved lookup"))
    assert ci.main([str(directory), *argv[1:4], *argv[6:]]) == 3
    project, = read(Path(argv[-1]) / "summary.json")["projects"]
    assert not project["packages"] and project["versions_checked"] == 0
