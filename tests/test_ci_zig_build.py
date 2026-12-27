"""Exercise approved Zig archives, anonymous raw manifests and exact source-commit replay."""
from hashlib import sha256
import os

import pytest

from scripts import ci, dependency_explain, fleet, purl_catalog, watch
from scripts.detect_type import detect_project_type
from scripts.discovery import discover
from tests.test_fleet import offline
from tests.zig_fixtures import PURL, REGISTRY, build, read, record, write


pytestmark = pytest.mark.usefixtures("offline")


def _archive(example, label="demo"):
    return example.archives / (example.rows[label]["archive_sha256"] + ".tar.gz")


def _run(example, out, *, extra=(), code=1):
    assert ci.main([*example.args, "--fail-on", "any", *extra, "-o", str(out)]) == code
    return read(out / "summary.json")


@pytest.mark.parametrize("case", ["diamond", "direct", "aliases", "conflict", "lazy", "nested_lazy",
                                  "skipped", "missing", "raw"])
def test_approved_zig_paths(tmp_path, case, monkeypatch):
    raw = case == "raw"
    example = build(tmp_path, mode="diamond" if raw else case)
    app, out = example.app, tmp_path / "out"
    (app / "build.zig").write_text('@compileError("must never run");', encoding="ascii")
    for folder in (".zig-cache", "zig-out"):
        (app / folder).mkdir()
        (app / folder / "build.zig.zon").write_bytes(b"generated copy")
    assert "zig" in detect_project_type(str(app))
    assert discover(app) == ([example.manifest], [])
    calls = []
    original = purl_catalog.Index.lookup

    def trace(self, purl):
        calls.append(purl)
        return original(self, purl)

    monkeypatch.setattr(purl_catalog.Index, "lookup", trace)
    matched = case not in {"raw", "skipped"}
    if raw:
        empty = write(tmp_path / "empty.json", [])
        example.args = [str(app), "--offline", "--advisories", str(empty)]
    summary = _run(example, out, code=1 if matched else 3)
    project, = summary["projects"]
    assert project["provider"] == "zig" and project["manifest"] == "build.zig.zon"
    assert project["update"] == "not_requested" and not summary["applied"] and summary["coverage"] == "partial"
    assert project["completeness"] == ("unknown" if raw else "partial")
    expected = [] if raw else sorted(item["purl"] for item in example.rows.values())
    assert project["packages"] == calls == expected
    assert project["versions_checked"] == int(matched)
    counts = project["zig_counts"]
    assert counts["approved"] == len(expected)
    assert counts["local"] == int(case == "missing")
    assert counts["skipped_lazy"] == int(case in ("lazy", "skipped"))
    assert counts["lazy"] == {"lazy": 2, "nested_lazy": 1, "skipped": 1}.get(case, 0)
    transitive = case in ("diamond", "nested_lazy")
    assert counts["edges"] == (2 if transitive else 0)
    if not raw:
        assert counts["roots"] == (2 if transitive or case == "conflict" else 1)
        assert counts["missing"] == (2 if case == "missing" else 0)
        assert counts["aliases"] == counts["roots"] + counts["edges"] + (case == "aliases")
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Zig" in html and "approved source commits" in (out / "summary.md").read_text(encoding="utf-8")
    if raw:
        assert "zig_build" not in project and "--zig-build" in html
        assert "zig_registry_unapproved" in project["inventory_reasons"]
    else:
        selection = project["zig_build"]
        assert selection["registry"] == REGISTRY and selection["zig_version"] == "0.15.2"
        assert selection["manifest_sha256"] == sha256(example.manifest.read_bytes()).hexdigest()
        assert selection["build_sha256"] == sha256(example.approval.read_bytes()).hexdigest()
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
        assert len(path["steps"]) == (2 if transitive else 1)
        if transitive:
            assert path["steps"][0]["purl"] in {example.rows[key]["purl"] for key in ("left", "right")}
            assert len(path["steps"][-1]["alternate_parents"]) == 1
        leaf = example.rows["demo"]
        assert path["zig"] == {"hash": leaf["hash"], "archive_sha256": leaf["archive_sha256"],
                               "root": not transitive, "aliases": 2 if transitive or case == "aliases" else 1}
        assert "Zig package hash" in html and leaf["hash"] in html and leaf["archive_sha256"] in html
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
            assert all(key not in body for key in (b"private-child", b"private-root", b"private.invalid", b"../private"))
            if raw:
                assert b"acme/" not in body and example.rows["left"]["hash"].encode() not in body
    assert bool(watch._load(out)[0]["findings"]) == matched
    dest = tmp_path / "again"
    assert watch.main([str(out), *example.args[1:4], "--previous-advisories", example.args[3],
                       "-o", str(dest)]) == (0 if expected == [PURL] else 3)
    assert read(dest / "findings.json") == rows and read(dest / "watch.json")["events"] == []
    refreshed, = read(dest / "summary.json")["projects"]
    for key in ("zig_build", "zig_counts", "zig_graph_sha256", "packages"):
        assert refreshed.get(key) == project.get(key)
    assert bool(watch._load(dest)[0]["findings"]) == matched


@pytest.mark.parametrize(("flag", "duplicate"), [
    ("--offline", False),
    *((flag, duplicate) for flag in ("--zig-archives", "--zig-build", "--purl-advisories")
      for duplicate in (True, False)),
])
def test_one_complete_offline_approval(tmp_path, flag, duplicate):
    example = build(tmp_path)
    index = example.args.index(flag)
    stop = index + (1 if flag == "--offline" else 2)
    if duplicate:
        example.args += example.args[index:stop]
    else:
        del example.args[index:stop]
    with pytest.raises(SystemExit) as exc:
        _run(example, tmp_path / "invalid")
    assert exc.value.code == 2


@pytest.mark.parametrize("flags", [["--advisories", "other"], ["--source", "osv"], ["--omit-dev"],
                                   ["--apply"], ["--github-actions"], ["--base-root", "other"],
                                   ["--purl-build", "other"], ["--luarocks-build", "other"]])
def test_mixed_profiles_rejected(tmp_path, flags):
    with pytest.raises(SystemExit) as exc:
        _run(build(tmp_path), tmp_path / "out", extra=flags)
    assert exc.value.code == 2


@pytest.mark.parametrize("change", ["archive", "missing", "mixed", "root", "approval", "unapproved", "url",
                                    "archive_inside", "catalog_inside", "origin", "tag", "different_hash", "lazy",
                                    "duplicate", "version", "resolver", "no_manifest"])
def test_reject_ambiguous_source_before_lookup(tmp_path, change, monkeypatch):
    case = build(tmp_path)
    content = read(case.approval)
    first = content["packages"][0]
    if change == "archive":
        _archive(case).write_bytes(b"changed")
    elif change == "missing":
        _archive(case).unlink()
    elif change == "mixed":
        (case.app / "requirements.txt").write_bytes(b"demo==1.0\n")
    elif change == "root":
        case.manifest.write_bytes(case.manifest.read_bytes() + b"\n")
    elif change == "approval":
        content["manifest_sha256"] = "0" * 64
    elif change == "unapproved":
        first["purl"] = first["purl"].replace("/acme/", "/other/")
    elif change == "url":
        case.manifest.write_bytes(case.manifest.read_bytes().replace(b"github.com", b"other.invalid", 1))
        content["manifest_sha256"] = sha256(case.manifest.read_bytes()).hexdigest()
    elif change == "archive_inside":
        new = case.app / "archives"
        case.archives.rename(new)
        case.args[-1] = str(new)
    elif change == "catalog_inside":
        case.args[3] = str(write(case.app / "catalog.json", read(case.catalog)))
    elif change == "origin":
        first["purl"] += "?repository_url=private.invalid"
    elif change == "tag":
        first["purl"] = first["purl"].split("@")[0] + "@1.0.0"
    elif change == "different_hash":
        first["hash"] = case.rows["left"]["hash"]
    elif change == "lazy":
        content["lazy"].append({"parent": "root", "alias": "primary"})
    elif change == "duplicate":
        content["packages"].append(first)
    elif change == "version":
        content["zig_version"] = "0.14.0"
    elif change == "resolver":
        content["command"] = "never run"
    else:
        case.manifest.unlink()
    write(case.approval, content)
    monkeypatch.setattr(purl_catalog.Index, "lookup", lambda *args: pytest.fail("unexpected lookup"))
    summary = _run(case, tmp_path / "out", code=4)
    assert not summary["projects"] and summary["errors"]


@pytest.mark.parametrize("change", ["catalog", "approval", "manifest", "parent", "target"])
def test_verify_every_captured_file_even_after_timestamp_restore(tmp_path, change, monkeypatch):
    example = build(tmp_path)
    target = {"catalog": example.catalog, "approval": example.approval, "manifest": example.manifest,
              "parent": _archive(example, "right"), "target": _archive(example)}[change]
    original = purl_catalog.Index.lookup

    def change_after_lookup(self, purl):
        result = original(self, purl)
        if purl == PURL:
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


@pytest.mark.parametrize("case", ["digest", "registry", "version", "selected", "manifest", "count", "aliases",
                                  "hash", "archive", "root", "ref", "steps", "parents", "revision", "origin",
                                  "invented_install", "claim", "new_source", "unapproved", "foreign"])
def test_rehashed_report_contradictions_are_refused(tmp_path, case):
    example = build(tmp_path, mode="nested_lazy")
    out = tmp_path / "out"
    summary = _run(example, out)
    project, = summary["projects"]
    row, = read(out / "findings.json")
    path, = row["dependency_paths"]
    meta = project["zig_build"]
    if case == "digest":
        meta["build_sha256"] = "0" * 64
    elif case == "registry":
        meta["registry"] = "https://private.invalid"
    elif case == "version":
        meta["zig_version"] = "0.15.3"
    elif case == "selected":
        meta["selection_sha256"] = "0" * 64
    elif case == "manifest":
        meta["manifest_sha256"] = "0" * 64
    elif case == "count":
        project["zig_counts"]["lazy"] = True
    elif case == "aliases":
        path["zig"]["aliases"] = 1
    elif case == "hash":
        path["zig"]["hash"] = example.rows["left"]["hash"]
    elif case == "archive":
        path["zig"]["archive_sha256"] = example.rows["left"]["archive_sha256"]
    elif case == "root":
        path["zig"]["root"] = True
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
        del project["zig_build"]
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
    example = build(tmp_path, mode="conflict")
    out, dest = tmp_path / "out", tmp_path / "again"
    _run(example, out)
    target = {"other_repo": PURL.replace("/acme/", "/other/"),
              "other_commit": example.rows["other"]["purl"]}.get(case, PURL)
    changed = write(tmp_path / "new.json", dict(read(example.catalog), records=[record(target, "CRITICAL")]))
    previous = changed if case == "stale" else example.catalog
    code = watch.main([str(out), "--offline", "--purl-advisories", str(changed), "--previous-advisories",
                       str(previous), "--fail-on-event", "severity_changed", "-o", str(dest)])
    if case == "stale":
        assert code == 4
        return
    assert code == 3
    state = read(dest / "watch.json")
    if case == "update":
        assert state["event_policy"]["matched"] == {"severity_changed": 1}
    else:
        assert any(e["kind"] == "advisory_unconfirmed" and e["purl"] == PURL for e in state["events"])
        assert not read(dest / "diff.json")["resolved"]
    rows = read(dest / "findings.json")
    assert [r["purl"] for r in rows] == ([] if case == "other_repo" else [target])
    watch._load(dest)


@pytest.mark.parametrize("marker", [None, "directory", "BUILD.ZIG.ZON", "backup-build.zig.zon"])
def test_generated_folders_only_excluded_for_zig_projects(tmp_path, marker):
    if marker == "directory":
        (tmp_path / "build.zig.zon").mkdir()
    elif marker:
        (tmp_path / marker).touch()
    assert "zig" not in detect_project_type(str(tmp_path))
    for folder in (".zig-cache", "zig-out"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "requirements.txt").write_bytes(b"demo==1.0\n")
    inputs, gaps = discover(tmp_path)
    assert len(inputs) == 2 and not gaps
