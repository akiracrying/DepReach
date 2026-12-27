"""Verify Shards production evidence from dedicated CLI scans through saved-report consumers."""
from hashlib import sha256
import os

import pytest

from scripts import ci, dependency_explain, fleet, purl_catalog, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.shards_fixtures import PURL, REGISTRY, build, read, record, write
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _run(example, out, *, extra=(), code=1):
    assert ci.main([*example.args, "--fail-on", "any", *extra, "-o", str(out)]) == code
    return read(out / "summary.json")


@pytest.mark.parametrize("case", ["diamond", "direct", "tag", "branch", "commit", "missing", "local", "dev", "raw"])
def test_approved_shard_paths(tmp_path, case, monkeypatch):
    example = build(tmp_path, mode="diamond" if case == "raw" else case)
    app, out = example.app, tmp_path / "out"
    assert "crystal" in detect_project_type(str(app))
    assert discover(app) == ([example.lock], [])
    lookups = []
    original = purl_catalog.Index.lookup

    def trace(self, purl):
        lookups.append(purl)
        return original(self, purl)

    monkeypatch.setattr(purl_catalog.Index, "lookup", trace)
    matched = case not in {"dev", "raw"}
    raw = case == "raw"
    if raw:
        example.args = [str(app), "--offline", "--advisories", str(write(tmp_path / "empty.json", []))]
    summary = _run(example, out, code=1 if matched else 3)
    project, = summary["projects"]
    assert project["provider"] == "shards" and project["manifest"] == "shard.lock"
    assert project["update"] == "not_requested" and not summary["applied"] and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if raw else sorted(item["purl"] for item in example.rows.values())
    assert project["packages"] == lookups == expected
    assert project["versions_checked"] == int(matched)
    counts = project["shards_counts"]
    assert counts["approved"] == len(expected)
    assert counts["development"] == int(case == "dev") and counts["local"] == int(case == "local")
    assert counts["roots"] == (0 if raw else 2 if case == "diamond" else 1)
    assert counts["edges"] == (2 if case == "diamond" else 0)
    assert counts["missing"] == int(case in ("missing", "local"))
    assert counts["locked"] == counts["unapproved"] + counts["approved"]
    assert counts["unapproved"] == (3 if raw else counts["missing"])
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Crystal" in html and "production roots" in (out / "summary.md").read_text(encoding="utf-8")
    if raw:
        assert "shards_build" not in project and "--shards-build" in html
        assert "shards_registry_unapproved" in project["inventory_reasons"]
    else:
        selection = project["shards_build"]
        assert selection["production"] is True and selection["overrides"] is False
        for key in ("manifest", "lock", "build"):
            file = example.approval if key == "build" else getattr(example, key)
            assert selection[key + "_sha256"] == sha256(file.read_bytes()).hexdigest()
        assert project["lookup_issues"] == ([] if expected == [PURL] else ["purl_no_record"])
    rows = read(out / "findings.json")
    if matched:
        row, = rows
        assert row["purl"] == PURL and row["installed_version"] == "a" * 40 and row["package"] == "acme/demo"
        assert row["source"] == "purl" and row["purl_evidence"]["registry"] == REGISTRY
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        path, = row["dependency_paths"]
        assert "installation_paths" not in row and path["status"] == "resolved"
        assert len(row["component_refs"]) == 1 and path["steps"][-1]["purl"] == PURL
        assert len(path["steps"]) == (2 if case == "diamond" else 1)
        if case == "diamond":
            assert path["steps"][0]["purl"] in {example.rows[key]["purl"] for key in ("left", "right")}
            assert len(path["steps"][-1]["alternate_parents"]) == 1
        leaf = example.rows["demo"]
        details = path["shards"]
        assert details["name"] == "demo" and details["version"] == "1.0.0"
        assert details["selector"] == leaf["selector"]["kind"] and details["root"] is (case != "diamond")
        assert details["manifest_sha256"] == sha256(leaf["manifest"].encode()).hexdigest()
        assert details["manifest_sha256"] in html and details["selector_sha256"] in html
        result, = read(out / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == row["dependency_paths"]
        assert dependency_explain.packets(out, 1)[1]
        entry, = fleet._load(tmp_path, ["out"], [])[1]
        assert entry["purl"] == PURL
    else:
        assert not rows
    for path in out.rglob("*"):
        if path.is_file():
            body = path.read_bytes()
            assert all(key not in body for key in (b"secret-local", b"private.invalid", b"topic-demo", b"release-1"))
            if raw:
                assert b"acme/" not in body
    assert bool(watch._load(out)[0]["findings"]) == matched
    dest = tmp_path / "again"
    assert watch.main([str(out), *example.args[1:4], "--previous-advisories", example.args[3],
                       "-o", str(dest)]) == (0 if expected == [PURL] else 3)
    assert read(dest / "findings.json") == rows and read(dest / "watch.json")["events"] == []
    refreshed, = read(dest / "summary.json")["projects"]
    for key in ("shards_build", "shards_counts", "shards_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(dest)[0]["findings"]) == matched


@pytest.mark.parametrize("flag", ["--offline", "--purl-advisories", "--shards-build"])
def test_missing_required_option(tmp_path, flag):
    example = build(tmp_path)
    index = example.args.index(flag)
    del example.args[index:index + (1 if flag == "--offline" else 2)]
    with pytest.raises(SystemExit) as exc:
        _run(example, tmp_path / "invalid")
    assert exc.value.code == 2


@pytest.mark.parametrize("flags", [["--advisories", "other"], ["--source", "osv"], ["--omit-dev"],
                                   ["--apply"], ["--github-actions"], ["--base-root", "other"],
                                   ["--purl-build", "other"], ["--zig-build", "other"],
                                   ["--shards-build", "other"], ["--purl-advisories", "other"]])
def test_mixed_profiles_rejected(tmp_path, flags):
    with pytest.raises(SystemExit) as exc:
        _run(build(tmp_path), tmp_path / "out", extra=flags)
    assert exc.value.code == 2


def test_nested_lib_manifests_remain_visible_to_discovery(tmp_path):
    example = build(tmp_path)
    nested = example.app / "lib/demo/shard.yml"
    nested.parent.mkdir(parents=True)
    nested.write_bytes(example.rows["demo"]["manifest"].encode())
    assert discover(example.app) == ([example.lock], [
        {"path": "lib/demo/shard.yml", "reason": "unsupported_or_missing_lock"}])
    assert _run(example, tmp_path / "out", code=4)["errors"]


@pytest.mark.parametrize("marker", ["backup-shard.lock", "SHARD.LOCK", "shard.lock.bak"])
def test_manifest_without_exact_lock_has_a_gap(tmp_path, marker):
    (tmp_path / marker).touch()
    assert "crystal" not in detect_project_type(str(tmp_path))
    (tmp_path / "shard.yml").touch()
    assert "crystal" in detect_project_type(str(tmp_path))
    assert discover(tmp_path) == ([], [{"path": "shard.yml", "reason": "unsupported_or_missing_lock"}])


@pytest.mark.parametrize("change", ["origin", "tag", "override", "untrusted", "unlocked", "mixed", "dev",
                                    "ref", "child", "parent", "manifest", "lock", "duplicate", "catalog"])
def test_inconsistent_selection_refused_before_lookup(tmp_path, change, monkeypatch):
    example = build(tmp_path)
    data = read(example.approval)
    first, left, right = data["packages"]
    if change == "origin":
        example.manifest.write_bytes(example.manifest.read_bytes().replace(b"acme/left", b"elsewhere/left"))
        data["manifest_sha256"] = sha256(example.manifest.read_bytes()).hexdigest()
    elif change == "tag":
        first["selector"]["value"] = "v2.0.0"
    elif change == "override":
        (example.app / "shard.override.yml").write_bytes(b"{}")
    elif change == "untrusted":
        data["overrides"] = True
    elif change == "unlocked":
        example.lock.unlink()
    elif change == "mixed":
        (example.app / "requirements.txt").write_bytes(b"demo==1.0\n")
    elif change == "dev":
        data["production"] = False
    elif change == "ref":
        first["selector"]["kind"] = "branch"
    elif change == "child":
        right["manifest"] = right["manifest"].replace("acme/demo", "others/demo")
    elif change == "parent":
        right["manifest"] = right["manifest"].replace(">= 1.0.0", ">= 1.0.1")
    elif change == "duplicate":
        data["packages"].append(left)
    elif change == "catalog":
        write(example.catalog, dict(read(example.catalog), records=[record(PURL.replace("@" + "a" * 40, "@1.0.0"))]))
    else:
        data[change + "_sha256"] = "0" * 64
    write(example.approval, data)
    monkeypatch.setattr(purl_catalog.Index, "lookup", lambda *args: pytest.fail("unexpected lookup"))
    summary = _run(example, tmp_path / "out", code=4)
    assert summary["errors"] and not summary["findings"]


@pytest.mark.parametrize("change", ["catalog", "approval", "manifest", "lock", "override"])
def test_verify_every_captured_file_even_after_timestamp_restore(tmp_path, change, monkeypatch):
    example = build(tmp_path)
    target = {"catalog": example.catalog, "approval": example.approval, "manifest": example.manifest,
              "lock": example.lock, "override": example.app / "shard.override.yml"}[change]
    original = purl_catalog.Index.lookup

    def change_after_lookup(self, purl):
        result = original(self, purl)
        if purl == PURL:
            if change == "override":
                target.write_bytes(b"{}")
                return result
            state = target.stat()
            raw = target.read_bytes()
            target.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            os.utime(target, ns=(state.st_atime_ns, state.st_mtime_ns))
        return result

    monkeypatch.setattr(purl_catalog.Index, "lookup", change_after_lookup)
    out = tmp_path / "out"
    result = _run(example, out, code=4)
    assert result["errors"] and not result["findings"]
    assert not (out / "project-0001/findings.json").exists()


@pytest.mark.parametrize("case", ["digest", "registry", "version", "selected", "manifest", "count", "selector",
                                  "hash", "manifest_digest", "root", "ref", "steps", "parents", "revision", "origin",
                                  "invented_install", "claim", "new_source", "unapproved", "foreign"])
def test_rehashed_report_contradictions_are_refused(tmp_path, case):
    example = build(tmp_path, mode="diamond")
    out = tmp_path / "out"
    summary = _run(example, out)
    project, = summary["projects"]
    row, = read(out / "findings.json")
    path, = row["dependency_paths"]
    meta = project["shards_build"]
    if case == "digest":
        meta["build_sha256"] = "0" * 64
    elif case == "registry":
        meta["registry"] = "https://private.invalid"
    elif case == "version":
        meta["shards_version"] = "0.19.0"
    elif case == "selected":
        meta["selection_sha256"] = "0" * 64
    elif case == "manifest":
        meta["manifest_sha256"] = "0" * 64
    elif case == "count":
        project["shards_counts"]["development"] = False
    elif case == "selector":
        path["shards"]["selector"] = "commit"
    elif case == "hash":
        path["shards"]["selector_sha256"] = "0" * 64
    elif case == "manifest_digest":
        path["shards"]["manifest_sha256"] = "0" * 64
    elif case == "root":
        path["shards"]["root"] = True
    elif case == "ref":
        row["component_refs"] = [path["steps"][0]["to"]]
    elif case == "steps":
        path["steps"].pop(0)
    elif case == "parents":
        path["steps"][-1]["alternate_parents"] = []
    elif case == "revision":
        row["purl"] = PURL[:-1] + "b"
    elif case == "origin":
        row["purl_evidence"]["registry"] = "https://private.invalid"
    elif case == "invented_install":
        row["installation_paths"] = row["dependency_paths"]
    elif case == "claim":
        row["reachability"].update(status="reachable", is_reachable=True)
    elif case == "new_source":
        row["source"] = "osv"
    elif case == "unapproved":
        del project["shards_build"]
    else:
        project["purl_build"] = meta
    findings = write(out / "findings.json", [row])
    write(out / project["artifacts"] / "findings.json", [row])
    summary["findings_sha256"] = sha256(findings.read_bytes()).hexdigest()
    write(out / "summary.json", summary)
    with pytest.raises(ValueError):
        watch._load(out)
    with pytest.raises(ValueError):
        dependency_explain.packets(out, 1)
    assert not fleet._load(tmp_path, ["out"], [])[1]


@pytest.mark.parametrize("case", ["update", "other_commit", "other_repo", "stale"])
def test_historical_replay_is_exact_to_each_commit(tmp_path, case):
    example = build(tmp_path, mode="branch")
    out, dest = tmp_path / "out", tmp_path / "again"
    _run(example, out)
    target = {"other_repo": PURL.replace("/acme/", "/other/"),
              "other_commit": PURL[:-1] + "b"}.get(case, PURL)
    changed = write(tmp_path / "new.json", dict(read(example.catalog), records=[record(target, "CRITICAL")]))
    previous = changed if case == "stale" else example.catalog
    code = watch.main([str(out), "--offline", "--purl-advisories", str(changed), "--previous-advisories",
                       str(previous), "--fail-on-event", "severity_changed", "-o", str(dest)])
    if case == "stale":
        assert code == 4
        return
    assert code == (1 if case == "update" else 3)
    state = read(dest / "watch.json")
    if case == "update":
        assert state["event_policy"]["matched"] == {"severity_changed": 1}
    else:
        assert any(e["kind"] == "advisory_unconfirmed" and e["purl"] == PURL for e in state["events"])
        assert not read(dest / "diff.json")["resolved"]
    rows = read(dest / "findings.json")
    assert [r["purl"] for r in rows] == ([target] if case == "update" else [])
    watch._load(dest)
