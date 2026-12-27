"""Replay approved Mix inventory without a checkout or access to private aliases."""
import json

import pytest

from scripts import ci, dependency_explain, fleet, shadow_candidates, watch
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_hex import _CODEC, _PUBLIC, _pin
from tests.test_ci_mix_build import _package, _prepare
from tests.test_ci_mobile import record
from tests.test_fleet import _digest, offline
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")
_PRIVATE = (b"private_gateway", b"private_package", b"private_org", b"local_codec", b"unused_package",
            b"duplicate_app", b"private.invalid", b"Private manifest", b"1.1.1")


def _report(root, *, approved=True):
    args = _prepare(root)
    lock = root / "source/mix.lock"
    # Keep two installations of one public release. Only the second is a direct dependency.
    text = lock.read_text(encoding="utf-8").rsplit("}", 1)[0]
    lock.write_text(text + _pin("duplicate_app", "public_codec") + "}", encoding="utf-8")
    receipt = read(root / "build.json")
    receipt["lock_sha256"] = _digest(lock)
    receipt["public_packages"].append(_package("duplicate_app", "public_codec"))
    receipt["roots"].append("duplicate_app")
    write(root / "build.json", receipt)
    if not approved:
        index = args.index("--mix-build")
        del args[index:index + 2]
    previous = root / "services/api"
    assert ci.main([*args[:-1], str(previous)]) == 1
    return previous


def _no_aliases(root):
    for data in snapshot(root).values():
        assert not any(token in data for token in _PRIVATE)


def test_watch_preserves_distinct_mix_instances_and_fleet_groups_the_release(tmp_path):
    original = _report(tmp_path)
    before = snapshot(original)
    project, = read(original / "summary.json")["projects"]
    row, = read(original / "findings.json")
    assert row["purl"] == _CODEC and len(row["component_refs"]) == 2
    paths = row["dependency_paths"]
    assert [p["component_ref"] for p in paths] == row["component_refs"]
    assert [[step["purl"] for step in p["steps"]] for p in paths] == [[_PUBLIC, _CODEC], [_CODEC]]
    assert all(p["status"] == "resolved" and p["outer_sha256"] == "b" * 64 for p in paths)
    code, packets, omitted = dependency_explain.packets(original, 1)
    assert code == 1 and not omitted
    packet = packets[0][-1]
    assert packet["evidence"][0]["value"] == {
        "instances": 2, "direct": 1, "transitive": 1, "unknown": 0, "max_depth": 2, "alternate_parents": False,
    }
    assert "public_codec" not in json.dumps(packet) and packet["includes_code"] is False
    assert shadow_candidates.collect(original, 1) == (1, [], {"unreviewed_finding": 1})
    (tmp_path / "source").rename(tmp_path / "removed")
    (tmp_path / "build.json").write_bytes(b"no receipt during watch")
    previous = original
    for name in ("refresh", "repeat"):
        output = original.parent / name
        assert watch.main([str(previous), "--offline", "--advisories", str(tmp_path / "osv.json"),
                           "--require-complete", "-o", str(output)]) == 3
        summary = read(output / "summary.json")
        current, = summary["projects"]
        assert summary["coverage"] == current["completeness"] == "partial"
        for field in ("input_sha256", "manifest_sha256", "mix_build", "inventory_reasons", "packages"):
            assert current[field] == project[field]
        assert current["instances"] == 3 and current["versions_checked"] == 2
        finding, = read(output / "findings.json")
        assert finding["dependency_paths"] == paths
        assert finding["reachability"]["status"] == "unsupported" and finding["reachability"]["is_reachable"] is None
        result, = read(output / "results.sarif")["runs"][0]["results"]
        assert result["properties"]["dependency_paths"] == paths and "codeFlows" not in result
        assert "Mix production" in (output / "index.html").read_text(encoding="utf-8")
        previous = output
    view = tmp_path / "view"
    assert fleet.main([str(original.parent), "--fail-on", "high", "-o", str(view)]) == 1
    report = read(view / "fleet.json")
    group, = report["groups"]
    assert report["counts"]["partial"] == 3 and group["purl"] == _CODEC
    assert group["services"] == ["api", "refresh", "repeat"]
    assert [item["instances"] for item in group["occurrences"]] == [2, 2, 2]
    assert snapshot(original) == before
    _no_aliases(view)
    _no_aliases(original.parent)


def test_watch_builds_a_new_advisory_path_from_the_approved_mix_graph(tmp_path):
    previous = _report(tmp_path)
    db = tmp_path / "osv.json"
    write(db, read(db) + [dict(record("Hex", "gateway"), id="TEST-Gateway")])
    out = tmp_path / "watch"
    assert watch.main([str(previous), "--offline", "--advisories", str(db),
                       "--fail-on-event", "new_advisory", "-o", str(out)]) == 1
    rows = {r["purl"]: r for r in read(out / "findings.json")}
    assert set(rows) == {_PUBLIC, _CODEC}
    path, = rows[_PUBLIC]["dependency_paths"]
    assert path["status"] == "resolved" and [s["purl"] for s in path["steps"]] == [_PUBLIC]
    assert path["outer_sha256"] == "b" * 64
    _no_aliases(out)


def _vdb_report(tmp_path, monkeypatch):
    from scripts import composition_analysis as vdb

    calls = []

    def lookup(purl, *, with_data):
        assert with_data
        calls.append(purl)
        if purl != _CODEC:
            return []
        cna = {"metrics": [{"cvssV3_1": {"baseSeverity": "HIGH", "baseScore": "8.0"}}]}
        return [{"cve_id": "TEST-Hex", "source_data": {"containers": {"cna": cna}}}]

    monkeypatch.setattr(vdb, "search_by_any", lookup)
    monkeypatch.setattr(vdb, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr("scripts.update_db.snapshot_time", lambda: None)
    original = _report(tmp_path)
    previous = original.parent / "vdb"
    assert watch.main([str(original), "--offline", "--source", "vdb", "-o", str(previous)]) == 0
    assert sorted(calls) == sorted([_PUBLIC, _CODEC])
    return original, previous


def test_watch_changes_provider_without_changing_the_mix_graph(tmp_path, monkeypatch):
    original, previous = _vdb_report(tmp_path, monkeypatch)
    current = original.parent / "osv"
    assert watch.main([str(previous), "--offline", "--advisories", str(tmp_path / "osv.json"),
                       "-o", str(current)]) == 0
    expected, = read(original / "findings.json")
    for folder in (previous, current):
        row, = read(folder / "findings.json")
        assert row["source"] == folder.name and row["dependency_paths"] == expected["dependency_paths"]
    assert fleet.main([str(original.parent), "-o", str(tmp_path / "view")]) == 0
    _no_aliases(original.parent)


@pytest.mark.parametrize("name", ["mix.lock", "mix.exs", "build.json"])
def test_late_mix_changes_cannot_publish_findings(tmp_path, name, monkeypatch):
    args = _prepare(tmp_path)
    target = tmp_path / name if name == "build.json" else tmp_path / "source" / name
    original = ci.write_json

    def write_and_change(path, data):
        original(path, data)
        if path.name == "open-risks.json":
            target.write_bytes(target.read_bytes() + b" ")

    monkeypatch.setattr(ci, "write_json", write_and_change)
    output = tmp_path / "out"
    assert ci.main(args) == 4
    assert all(not read(file) for file in output.rglob("findings.json"))
    _no_aliases(output)


def _reject(previous, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A changed report must be rejected before advisory lookup")

    monkeypatch.setattr(watch, "Advisories", forbidden)
    root = previous.parent.parent
    out, view = root / "watch", root / "view"
    assert watch.main([str(previous), "--offline", "--advisories", str(root / "osv.json"), "-o", str(out)]) == 4
    assert read(out / "watch.json")["error"]["stage"] == "previous_report"
    assert not (out / "findings.json").exists()
    assert fleet.main([str(previous.parent), "-o", str(view)]) == 4
    report = read(view / "fleet.json")
    assert report["counts"]["unavailable"] == 1 and not report["groups"]
    _no_aliases(out)
    _no_aliases(view)


@pytest.mark.parametrize("versions,extra,issues", [
    (["1.2.3"], None, []),
    (["2.0.0"], None, ["osv_server_disagreement"]),
    ([], None, ["osv_affected_versions_missing"]),
    # Flattening multiple affected entries loses the boundary of the second row.
    (["2.0.0"], {}, ["osv_affected_versions_missing"]),
    (["2.0.0"], {"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}, ["osv_range_unresolved"]),
])
def test_watch_replays_server_matches_only_with_the_observed_limits(tmp_path, monkeypatch, versions, extra, issues):
    args = _prepare(tmp_path)
    build = tmp_path / "build.json"
    receipt = read(build)
    receipt.update(roots=["local_codec"], edges=[], public_packages=receipt["public_packages"][:1])
    write(build, receipt)
    calls = []

    def query(url, payload):
        calls.append(payload)
        item = record("Hex", "public_codec")
        item["affected"][0]["versions"] = versions
        if extra is not None:
            item["affected"].append({"package": item["affected"][0]["package"], "versions": [], **extra})
        return {"vulns": [item]}

    monkeypatch.setattr("scripts.ci_data._fetch_json", query)
    previous = tmp_path / "services/api"
    flags = args[args.index("--mix-build"):-1]
    assert ci.main([args[0], "--source", "osv", *flags, str(previous)]) == 1
    assert calls == [{"package": {"ecosystem": "Hex", "name": "public_codec"}, "version": "1.2.3"}]
    path = previous / "summary.json"
    summary = read(path)
    assert summary["advisories"]["mode"] == "network"
    assert summary["projects"][0]["lookup_issues"] == issues
    row, = read(previous / "findings.json")
    assert row["source_records"][0]["matched"] is True
    assert row["source_records"][0]["versions"] == versions
    refreshed = tmp_path / "replay"
    assert watch.main([str(previous), "--offline", "--advisories", str(tmp_path / "osv.json"),
                       "-o", str(refreshed)]) == 0
    assert fleet.main([str(previous.parent), "-o", str(tmp_path / "fleet")]) == 0
    if issues:
        summary["projects"][0]["lookup_issues"] = []
        write(path, summary)
        _reject(previous, monkeypatch)


def _replace_finding(previous, row):
    write(previous / "project-0001/findings.json", [row])
    findings = write(previous / "findings.json", [row])
    summary = previous / "summary.json"
    write(summary, dict(read(summary), findings_sha256=_digest(findings)))


@pytest.mark.parametrize("field,value", [("package", "private_package"), ("installed_version", "1.1.1")])
def test_vdb_mix_identity_must_match_the_selected_release(tmp_path, monkeypatch, field, value):
    original, previous = _vdb_report(tmp_path, monkeypatch)
    original.rename(tmp_path / "initial")
    row, = read(previous / "findings.json")
    row[field] = value
    _replace_finding(previous, row)
    _reject(previous, monkeypatch)


@pytest.mark.parametrize("change", [
    "drop", "environment", "lock_sha256", "manifest_sha256", "build_sha256", "selection_sha256",
    "pins", "selected", "roots", "edges", "alias", "manifest", "input", "include_dev", "update",
    "reasons", "coverage", "status", "legacy", "underreported", "boolean",
])
def test_mix_receipt_must_describe_the_saved_scan(tmp_path, change, monkeypatch):
    previous = _report(tmp_path)
    path = previous / "summary.json"
    summary = read(path)
    project, = summary["projects"]
    build = project["mix_build"]
    if change == "drop":
        del project["mix_build"]
    elif change == "environment":
        build["environment"] = "test"
    elif change.endswith("_sha256"):
        build[change] = "d" * 64
    elif change in ("pins", "selected", "roots", "edges"):
        build[change] += 1
    elif change == "alias":
        build["roots"] = ["private_gateway", "duplicate_app"]
    elif change == "manifest":
        project["manifest_sha256"] = None
    elif change == "input":
        project["input_sha256"] = "d" * 64
    elif change == "include_dev":
        summary["include_dev"] = False
    elif change == "update":
        project["update"] = "applied"
    elif change == "reasons":
        project["inventory_reasons"].append("hex_roots_unknown")
    elif change == "coverage":
        summary["coverage"] = "complete_for_inputs"
    elif change == "status":
        project["completeness"] = "complete"
    elif change == "legacy":
        del summary["findings_sha256"], project["open_risks_sha256"]
    else:
        summary["versions_checked"] = project["versions_checked"] = True if change == "boolean" else 1
    write(path, summary)
    _reject(previous, monkeypatch)


@pytest.mark.parametrize("change", ["roots", "edge", "ordinal", "alias", "digest", "private", "missing", "extra"])
def test_mix_graph_rejected_even_with_a_new_sbom_digest(tmp_path, change, monkeypatch):
    previous = _report(tmp_path)

    def mutate(bom):
        node = bom["components"][-1]
        if change == "roots":
            root, = [e for e in bom["dependencies"] if e["ref"] == "depreach:root"]
            root["dependsOn"].pop()
        elif change == "edge":
            bom["dependencies"] = [e for e in bom["dependencies"] if e["ref"] == "depreach:root"]
        elif change == "ordinal":
            bom["components"].reverse()
        elif change == "alias":
            node["name"] = "duplicate_app"
        elif change == "digest":
            node["properties"][0]["value"] = "d" * 64
        elif change == "private":
            node["purl"] += "?repository_url=private.invalid"
        elif change == "missing":
            del node["properties"]
        else:
            node["properties"].append({"name": "mix:alias", "value": "duplicate_app"})

    rewrite_bom(previous, mutate)
    _reject(previous, monkeypatch)


@pytest.mark.parametrize("change", [
    "path", "checksum", "verdict", "ordinal", "local", "package", "version", "fix", "matched", "label", "range",
])
def test_mix_finding_revalidated_against_the_approved_graph(tmp_path, change, monkeypatch):
    previous = _report(tmp_path)
    local = previous / "project-0001/findings.json"
    if change == "local":
        write(local, [])
    else:
        row, = read(local)
        if change == "path":
            row["dependency_paths"][0]["steps"].pop(0)
        elif change == "checksum":
            row["dependency_paths"][0]["outer_sha256"] = "d" * 64
        elif change == "verdict":
            row["reachability"].update(status="reachable", is_reachable=True)
        elif change == "package":
            row["package"] = "private_package"
        elif change == "version":
            row["installed_version"] = "1.1.1"
        elif change == "fix":
            row["osv_fix_versions"] = ["2.0.0"]
        elif change == "matched":
            row["source_records"][0]["matched"] = 1
        elif change == "label":
            row["source_records"][0]["id"] = "TEST-Other"
        elif change == "range":
            row["source_records"][0]["versions"] = ["1.1.1"]
        else:
            row["component_refs"].pop()
        _replace_finding(previous, row)
    _reject(previous, monkeypatch)


def test_raw_mix_lock_cannot_borrow_a_build_approval(tmp_path, monkeypatch):
    raw = _report(tmp_path, approved=False)
    approved = _report(tmp_path / "other")
    receipt = read(approved / "summary.json")["projects"][0]["mix_build"]
    path = raw / "summary.json"
    summary = read(path)
    project, = summary["projects"]
    assert project["input_sha256"] == receipt["lock_sha256"]
    project.update(mix_build=receipt, manifest_sha256=receipt["manifest_sha256"])
    write(path, summary)
    _reject(raw, monkeypatch)
