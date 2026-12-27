"""Reconcile saved advisory sources before rechecking or disclosing evidence."""
import hashlib
import sys

import pytest

import depreach
from scripts import ai_review, ci_data, ci_explain, composition_analysis, repair_rank, shadow_provider, update_db, watch
from scripts.osv import OsvIndex
from tests.supply_example import project as npm_project
from tests.test_ci import advisory, read, release, write
from tests.test_ci_evidence_bundle import _scan, bundle
from tests.test_fleet import _snapshot, offline
from tests.test_watch_events import _legacy


_CONSUMERS = ("watch", "fleet", "updates", "dependencies", "reachability", "rank")


@pytest.fixture(autouse=True)
def forbid_transport(offline, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No model may see invalid or preview-only evidence")

    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(ci_explain, "_ask", forbidden)
    monkeypatch.setattr(shadow_provider, "ask", forbidden)


def _cli(monkeypatch, *args):
    monkeypatch.setattr(sys, "argv", ["depreach", *map(str, args)])
    return depreach.main()


def _consume(monkeypatch, folder, dest, kind, *, reject=False):
    """Fleet reads all services in the folder's parent. Other commands take one run."""
    expected = 4 if reject else 0
    before = _snapshot(folder)
    if kind == "watch":
        def forbidden(*args, **kwargs):
            pytest.fail("Advisory lookup started before validating the saved source")

        db = write(dest / "new.json", [])
        output = dest / "watch"
        with monkeypatch.context() as patch:
            if reject:
                patch.setattr(watch, "Advisories", forbidden)
            assert _cli(patch, "watch", folder, "--offline", "--advisories", db, "-o", output) == expected
        data = read(output / "watch.json")
        if reject:
            assert data["error"]["stage"] == "previous_report" and not data["events"]
            assert not (output / "summary.json").exists()
    elif kind == "fleet":
        output = dest / "fleet"
        assert _cli(monkeypatch, "fleet", folder.parent, "-o", output) == expected
        data = read(output / "fleet.json")
        assert data["counts"]["services"] == 1
        assert data["counts"]["unavailable"] == int(reject)
        if reject:
            assert not data["groups"] and not data["counts"]["findings"]
    else:
        output, html = dest / (kind + ".json"), dest / (kind + ".html")
        options = ["--provider", "openai", "--model", "offline-preview", "--output", output, "--html", html]
        if kind in ("rank", "repairs"):
            command = ["rank", folder]
            if kind == "repairs":
                command.append("--repairs")
            options.append("--live" if reject else "--dry-run")
        else:
            command = ["explain", folder, "--scope", kind]
            if not reject:
                options.append("--dry-run")
        assert _cli(monkeypatch, *command, *options) == expected
        if reject:
            assert not output.exists() and not html.exists()
            data = None
        else:
            data = read(output)
            assert data["dry_run"] and data["scan_unchanged"] and html.exists()
            assert data["scan_exit_code"] == read(folder / "summary.json")["exit_code"]
    assert _snapshot(folder) == before
    return data


def _damage(folder, change):
    summary = read(folder / "summary.json")
    source = summary["advisories"]
    if change == "network_with_snapshot":
        source["mode"] = "network"
    elif change == "disabled":
        summary["advisories"] = {"source": "osv", "mode": "disabled"}
    elif change == "invalid_hash":
        source["sha256"] = "z" * 64
    elif change == "no_mode":
        del source["mode"]
    elif change == "no_source":
        del summary["advisories"]
    elif change == "all_withdrawn":
        source["withdrawn"] = source["records"]
    elif change == "fewer_records":
        source["records"] -= 1
    elif change == "update":
        source["update"] = "invented"
    elif change == "snapshot_time":
        source["snapshot_time"] = "2026-03-01T10:11:12"
    elif change == "snapshot_on_network":
        source["sha256"] = "1" * 64
    else:
        raise AssertionError(change)
    if "repair_evidence" in summary:
        # A consistent new receipt cannot make contradictory source fields plausible.
        repair_rank.record(folder, summary)
    write(folder / "summary.json", summary)


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("change", [
    None, "network_with_snapshot", "invalid_hash", "no_mode", "no_source", "all_withdrawn",
])
def test_reviewed_copies_consume_one_source_record(bundle, change, tmp_path, monkeypatch):
    folder = tmp_path / "services" / "web"
    summary, row, _, _ = _scan(bundle, monkeypatch, "services/web", "--reviewed-evidence", str(bundle.config))
    assert summary["advisories"]["records"] == 1 and len(row["component_refs"]) == 2
    assert len(row["source_records"]) == 1 and row["reachability"]["is_reachable"] is None
    if change:
        _damage(folder, change)
    for kind in _CONSUMERS:
        result = _consume(monkeypatch, folder, tmp_path / "out", kind, reject=bool(change))
        if not change and kind == "rank":
            assert len(result["candidates"]) == 2 and result["requests"] == 0
        if not change and kind in ("updates", "dependencies", "reachability"):
            assert result["entries"] and result["scan_exit_code"] == 1


@pytest.mark.parametrize("change", [None, "fewer_records", "no_mode", "network_with_snapshot", "invalid_hash"])
def test_alias_group_across_projects_counts_original_records_once(tmp_path, monkeypatch, change):
    source = tmp_path / "src"
    for project in ("one", "two", "three"):
        root = source / project
        root.mkdir(parents=True)
        (root / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    items = [advisory(), dict(advisory(), id="TEST-2")]
    db = write(tmp_path / "db.json", items)
    releases = write(tmp_path / "approved.json", [release()])
    folder = tmp_path / "services" / "app"
    assert _cli(monkeypatch, "ci", source, "--offline", "--advisories", db, "--releases", releases, "-o", folder) == 0
    summary = read(folder / "summary.json")
    rows = read(folder / "findings.json")
    assert summary["repair_evidence"] and summary["advisories"]["records"] == 2
    assert len(rows) == 3 and all(len(row["source_records"]) == 2 for row in rows)
    if change:
        _damage(folder, change)
    for kind in ("watch", "fleet", "updates", "dependencies", "repairs"):
        result = _consume(monkeypatch, folder, tmp_path / "out", kind, reject=bool(change))
        if not change and kind == "repairs":
            assert len(result["candidates"]) == 3 and result["requests"] == 0


@pytest.mark.parametrize("change", ["base_withdrawn", "head_withdrawn", "different_snapshots"])
def test_supply_explanation_checks_both_sources_and_their_agreement(tmp_path, monkeypatch, change):
    base, head, folder = tmp_path / "base", tmp_path / "head", tmp_path / "run"
    affected_head = change == "head_withdrawn"
    npm_project(base, "1.1.0" if affected_head else "1.0.0")
    npm_project(head, "1.0.0" if affected_head else "1.1.0", script=True)
    db = write(tmp_path / "db.json", [advisory("npm", "sample-kit", "1.1.0")])
    assert _cli(monkeypatch, "ci", head, "--base-root", base, "--offline", "--advisories", db,
                "--fail-on-supply-chain", "-o", folder) == 1
    result = _consume(monkeypatch, folder, tmp_path / "before", "supply-chain")
    assert result["entries"] and result["scan_exit_code"] == 1
    base_path = folder / "base" / "summary.json"
    old, new = read(base_path), read(folder / "summary.json")
    assert (old["findings"], new["findings"]) == (int(not affected_head), int(affected_head))
    if change == "different_snapshots":
        old["advisories"]["sha256"] = "1" * 64
    else:
        # Descriptors agree, but only one side still has an active observation.
        old["advisories"]["withdrawn"] = new["advisories"]["withdrawn"] = 1
    write(base_path, old)
    new["supply_base_sha256"] = hashlib.sha256(base_path.read_bytes()).hexdigest()
    write(folder / "summary.json", new)
    _consume(monkeypatch, folder, tmp_path / "after", "supply-chain", reject=True)


@pytest.mark.parametrize("change", ["snapshot_time", "update", "snapshot_on_network"])
def test_local_database_and_server_results_keep_distinct_sources(tmp_path, monkeypatch, change):
    source = tmp_path / "src"
    source.mkdir()
    (source / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    folder = tmp_path / "services" / "app"
    if change == "snapshot_on_network":
        index = OsvIndex([advisory()])
        monkeypatch.setattr(ci_data, "_osv_query", lambda purl: index.lookup(purl, server_matched=True))
        flags = ["--source", "osv"]
    else:
        monkeypatch.setattr(composition_analysis, "ensure_vdb_available", lambda: None)
        monkeypatch.setattr(composition_analysis, "search_by_any", lambda *a, **k: [
            {"cve_id": "TEST-FIX", "source_data": {}, "fix_version": "1.3.0", "purl_prefix": "pkg:pypi/demo"}])
        monkeypatch.setattr(update_db, "snapshot_time", lambda: "2026-03-01T10:11:12+00:00")
        flags = ["--offline"]
    assert _cli(monkeypatch, "ci", source, *flags, "-o", folder) == 0
    assert len(read(folder / "findings.json")) == 1
    for kind in ("watch", "fleet", "dependencies", "updates"):
        _consume(monkeypatch, folder, tmp_path / "before", kind)
    _damage(folder, change)
    for kind in ("watch", "fleet", "dependencies", "updates"):
        _consume(monkeypatch, folder, tmp_path / "after", kind, reject=True)


def test_no_projects_needs_no_advisory_inventory_for_update_preview(tmp_path, monkeypatch):
    source, folder = tmp_path / "empty", tmp_path / "run"
    source.mkdir()
    assert _cli(monkeypatch, "ci", source, "--offline", "-o", folder) == 3
    summary = read(folder / "summary.json")
    assert not summary["projects"] and "advisories" not in summary
    result = _consume(monkeypatch, folder, tmp_path / "before", "updates")
    assert not result["entries"] and result["scan_exit_code"] == 3
    write(folder / "findings.json", [{"source": "osv"}])
    _consume(monkeypatch, folder, tmp_path / "after", "updates", reject=True)


def test_empty_snapshot_and_legacy_history_can_be_rechecked(tmp_path, monkeypatch):
    source = tmp_path / "src"
    source.mkdir()
    (source / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    folder = tmp_path / "services" / "app"
    db = write(tmp_path / "db.json", [advisory()])
    assert _cli(monkeypatch, "ci", source, "--offline", "--advisories", db, "-o", folder) == 0
    _legacy(folder)
    first = _consume(monkeypatch, folder, tmp_path / "first", "watch")
    assert first["unconfirmed"] == 1
    refreshed = tmp_path / "first" / "watch"
    assert read(refreshed / "summary.json")["advisories"]["records"] == 0
    assert read(refreshed / "findings.json") == []
    second = _consume(monkeypatch, refreshed, tmp_path / "next", "watch")
    assert second["unconfirmed"] == 1 and not second["events"]
    _damage(refreshed, "disabled")
    _consume(monkeypatch, refreshed, tmp_path / "bad", "watch", reject=True)


@pytest.mark.parametrize("shared", [True, False])
def test_one_snapshot_budget_covers_both_sides_of_the_comparison(tmp_path, monkeypatch, shared):
    base, head, folder = tmp_path / "base", tmp_path / "head", tmp_path / "run"
    npm_project(base, "1.0.0")
    npm_project(head, "1.1.0", script=True)
    records = [advisory("npm", "sample-kit", "1.2.0" if shared else "1.1.0")]
    if not shared:
        second = advisory("npm", "sample-kit", "1.2.0")
        second.update(id="TEST-2", aliases=[])
        second["affected"][0]["ranges"][0]["events"][0]["introduced"] = "1.1.0"
        records.append(second)
    db = write(tmp_path / "db.json", records)
    assert _cli(monkeypatch, "ci", head, "--base-root", base, "--offline", "--advisories", db,
                "--fail-on-supply-chain", "-o", folder) == 1
    base_path = folder / "base" / "summary.json"
    old, new = read(base_path), read(folder / "summary.json")
    assert old["findings"] == new["findings"] == 1
    _consume(monkeypatch, folder, tmp_path / "before", "supply-chain")
    old["advisories"]["records"] = new["advisories"]["records"] = 1
    write(base_path, old)
    new["supply_base_sha256"] = hashlib.sha256(base_path.read_bytes()).hexdigest()
    write(folder / "summary.json", new)
    _consume(monkeypatch, folder, tmp_path / "after", "supply-chain", reject=not shared)


@pytest.mark.parametrize("change", ["checked", "counts", "local_issue", "network_issue", "project_copy",
                                    "stale_plan", "duplicate", "missing_ranges"])
def test_summary_must_cover_the_findings_in_each_plan(tmp_path, monkeypatch, change):
    source = tmp_path / "src"
    source.mkdir()
    (source / "requirements.txt").write_bytes(b"demo==1.0.0\n")
    folder = tmp_path / "services" / "app"
    db = write(tmp_path / "db.json", [advisory()])
    assert _cli(monkeypatch, "ci", source, "--offline", "--advisories", db, "-o", folder) == 0
    summary = read(folder / "summary.json")
    project, = summary["projects"]
    if change == "checked":
        summary["versions_checked"] = project["versions_checked"] = 0
    elif change in ("local_issue", "network_issue"):
        project["lookup_issues"] = ["vdb_unsupported_package" if change == "local_issue" else "osv_server_disagreement"]
    elif change in ("duplicate", "missing_ranges"):
        row, = read(folder / "findings.json")
        rows = [row]
        if change == "duplicate":
            summary["findings"] = project["findings"] = 2
            rows.append(row)
        else:
            del row["source_records"][0]["ranges"]
        write(folder / "findings.json", rows)
        write(folder / "project-0001/findings.json", rows)
        summary["findings_sha256"] = hashlib.sha256((folder / "findings.json").read_bytes()).hexdigest()
    else:
        write(folder / "findings.json", [])
        summary["findings_sha256"] = hashlib.sha256((folder / "findings.json").read_bytes()).hexdigest()
        summary["findings"] = summary["advisories"]["records"] = 0
        if change in ("project_copy", "stale_plan"):
            project["findings"] = 0
        if change == "stale_plan":
            write(folder / "project-0001/findings.json", [])
    write(folder / "summary.json", summary)
    _consume(monkeypatch, folder, tmp_path / "after", "updates", reject=True)
    if change not in ("project_copy", "stale_plan"):
        _consume(monkeypatch, folder, tmp_path / "after", "watch", reject=True)
