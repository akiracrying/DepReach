"""Reproduce exact local records and their gaps before comparing advisory snapshots."""
from copy import deepcopy
from hashlib import sha256

import pytest

from scripts import advisory_replay, advisory_source, ci, watch
from scripts.watch_events import validate_observation
from tests.purl_fixtures import CODEC, KIT, LUA, prepare, read, record, write
from tests.test_fleet import offline as offline


pytestmark = pytest.mark.usefixtures("offline")


def _catalog(path, *records):
    return write(path, {"format": "depreach.purl.advisories", "schema_version": 1, "records": list(records)})


def _scan(root, *records):
    options = prepare(root)
    if records:
        _catalog(root / "catalog.json", *records)
    assert ci.main(options) == 1
    return root / "out"


def _inputs(report):
    before, boms, *_ = watch._load(report)
    return report.parent / "catalog.json", before["summary"], read(report / "findings.json"), boms


def _refresh(report, old, current, dest, code, *, option="--purl-advisories"):
    assert watch.main([str(report), "--offline", "--previous-advisories", str(old),
                       option, str(current), "-o", str(dest)]) == code
    result = read(dest / "watch.json")
    assert result["exit_code"] == code
    return result


def test_replay_preserves_per_release_counts_and_severity(tmp_path):
    report = _scan(tmp_path, record(), record(KIT), dict(record(), id="LOCAL-2"), record(LUA))
    old, summary, rows, boms = _inputs(report)
    original = {p: p.read_bytes() for p in report.rglob("*") if p.is_file()}
    expected = {"source": "purl", "sha256": sha256(old.read_bytes()).hexdigest(),
                "records": 4, "versions_checked": 2, "findings": 3}
    assert advisory_replay.verify(old, summary, rows, boms) == expected
    current = _catalog(tmp_path / "next.json", dict(record(), severity="CRITICAL"),
                       record(KIT), dict(record(), id="LOCAL-2"))
    dest = tmp_path / "refreshed"
    result = _refresh(report, old, current, dest, 0)
    assert result["previous_advisories"] == expected
    event, = result["events"]
    assert (event["kind"], event["purl"], event["cve"]) == ("severity_changed", CODEC, "LOCAL-1")
    assert (event["previous_severity"], event["severity"]) == ("HIGH", "CRITICAL")
    assert not result["release_checks"]
    for name in ("summary.md", "index.html"):
        text = (dest / name).read_text(encoding="utf-8")
        assert "Previous local PURL snapshot replayed" in text
        assert old.name not in text and current.name not in text
    for row in read(dest / "findings.json"):
        assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
        assert row["dependency_paths"] == next(r["dependency_paths"] for r in rows if r["purl"] == row["purl"])
    assert original == {p: p.read_bytes() for p in report.rglob("*") if p.is_file()}


def test_disappearing_record_remains_unconfirmed_even_after_another_replay(tmp_path):
    report = _scan(tmp_path)
    empty = _catalog(tmp_path / "missing.json")
    dest = tmp_path / "refreshed"
    result = _refresh(report, tmp_path / "catalog.json", empty, dest, 3)
    assert [event["kind"] for event in result["events"]] == ["advisory_unconfirmed"]
    assert result["unconfirmed"] == 1 and read(dest / "findings.json") == []
    assert read(dest / "diff.json")["resolved"] == []
    summary = read(dest / "summary.json")
    assert summary["projects"][0]["lookup_issues"] == ["purl_no_record"]
    assert summary["versions_checked"] == 0 and summary["unconfirmed"][0]["purl"] == CODEC
    repeated = _refresh(dest, empty, empty, tmp_path / "again", 3)
    assert repeated["previous_advisories"] == {"source": "purl", "sha256": sha256(empty.read_bytes()).hexdigest(),
                                               "records": 0, "versions_checked": 0, "findings": 0}
    assert repeated["unconfirmed"] == 1 and repeated["events"] == []


def test_source_substitution_cannot_reclassify_an_unsupported_release(tmp_path):
    report = _scan(tmp_path)
    old = tmp_path / "catalog.json"
    osv = write(tmp_path / "osv.json", [])
    dest = tmp_path / "osv"
    result = _refresh(report, old, osv, dest, 3, option="--advisories")
    assert result["unconfirmed"] == 1 and result["previous_advisories"]["source"] == "purl"
    summary = read(dest / "summary.json")
    assert summary["versions_checked"] == 0 and summary["projects"][0]["lookup_issues"] == ["osv_unsupported_package"]
    resumed = _refresh(dest, osv, old, tmp_path / "restored", 3)
    assert resumed["previous_advisories"]["withdrawn"] == 0 and resumed["unconfirmed"] == 0
    assert read(tmp_path / "restored/findings.json")[0]["purl"] == CODEC


def test_unsupported_providers_cannot_hide_lookup_gaps_or_inject_history(tmp_path):
    report = _scan(tmp_path)
    dest = tmp_path / "osv"
    _refresh(report, tmp_path / "catalog.json", write(tmp_path / "osv.json", []), dest, 3, option="--advisories")
    summary = read(dest / "summary.json")
    project, = summary["projects"]
    previous, = summary["unconfirmed"]
    vdb = {"source": "vdb", "mode": "local", "snapshot_time": None, "update": "failed"}
    for descriptor in (summary["advisories"], vdb):
        issues = (["database_refresh_failed", "vdb_unsupported_package"] if descriptor == vdb
                  else ["osv_unsupported_package"])
        project["lookup_issues"] = issues
        summary["advisories"] = descriptor
        advisory_source.validate(summary, [])
        for change in ({"lookup_issues": []}, {"lookup_issues": ["purl_no_record"]},
                       {"versions_checked": 1}, {"findings": 1}):
            with pytest.raises(ValueError):
                advisory_source.validate(dict(summary, projects=[{**project, **change}]), [])
        for change in ({"aliases": ["A"]}, {"osv_fix_versions": ["1.03"]}, {"vdb_fix_versions": []},
                       {"purl_evidence": {}}, {"purl": LUA}):
            with pytest.raises(ValueError):
                advisory_source.validate(dict(summary, unconfirmed=[{**previous, **change}]), [])
    summary = read(dest / "summary.json")
    write(dest / "summary.json", dict(summary, unconfirmed=[dict(previous, osv_fix_versions=["1.03"])]))
    with pytest.raises(ValueError):
        watch._load(dest)


@pytest.mark.parametrize("case", ["changed_bytes", "removed", "added", "edited", "osv"])
def test_replay_catches_coherent_but_different_observations(tmp_path, case):
    report = _scan(tmp_path)
    old = tmp_path / "catalog.json"
    summary = read(report / "summary.json")
    if case == "changed_bytes":
        old.write_bytes(old.read_bytes() + b"\n")
    else:
        # A self-consistent report can still disagree with independently retained bytes.
        if case == "osv":
            write(old, {"vulns": []})
        else:
            original = {"removed": [record(), record(KIT)], "added": [record(LUA)],
                        "edited": [dict(record(), summary="Different")]}[case]
            _catalog(old, *original)
            summary["advisories"]["records"] = len(original)
        summary["advisories"]["sha256"] = sha256(old.read_bytes()).hexdigest()
        write(report / "summary.json", summary)
    dest = tmp_path / "refreshed"
    result = _refresh(report, old, tmp_path / "unavailable.json", dest, 4)
    assert result["error"]["stage"] == "previous_advisories"
    assert not result["events"] and "previous_advisories" not in result and not (dest / "summary.json").exists()


def test_counts_selection_and_gaps_are_required_before_comparison(tmp_path):
    old, summary, rows, boms = _inputs(_scan(tmp_path))
    project, = summary["projects"]
    assert project["lookup_issues"] == ["purl_no_record"]
    for key, changes in (
        ("advisories", [{"records": True}, {"records": 0}, {"records": 10_001}, {"withdrawn": 0},
                        {"mode": "network"}, {"sha256": "A" * 64}, {"source": "osv"}]),
        ("project", [{"lookup_issues": []}, {"lookup_issues": ["osv_unsupported_package"]},
                     {"versions_checked": 2}, {"versions_checked": True}, {"findings": False},
                     {"packages": [KIT]}, {"packages": [CODEC, CODEC]}, {"provider": "deno"},
                     {"purl_build": None}, {"deno_build": project["purl_build"]}]),
        ("summary", [{"versions_checked": True}, {"findings": True}, {"projects": [project, project]},
                     {"projects_scanned": True}]),
    ):
        for change in changes:
            altered = deepcopy(summary)
            targets = {"advisories": altered["advisories"], "project": altered["projects"][0], "summary": altered}
            targets[key].update(change)
            with pytest.raises(ValueError, match="Invalid saved advisory source"):
                advisory_source.validate(altered, rows)
    rows[0]["component_refs"] = ["other"]
    with pytest.raises(ValueError):
        advisory_replay.verify(old, summary, rows, boms)


def test_reject_injected_evidence_from_either_source(tmp_path):
    _, summary, rows, _ = _inputs(_scan(tmp_path))
    row, = rows
    for changes in ({"purl_evidence": {}}, {"purl_evidence": dict(row["purl_evidence"], record_sha256="0" * 64)},
                    {"source_records": []}, {"osv_fix_versions": []}, {"vdb_fix_versions": []},
                    {"go_package_evidence": {}}, {"aliases": ["OTHER"]}, {"source": "vdb"}):
        altered = {**row, **changes}
        with pytest.raises(ValueError):
            advisory_source.validate(summary, [altered])
        with pytest.raises(ValueError):
            validate_observation(altered, source="purl")
    osv = {"source": "osv", "mode": "network"}
    vdb = {"source": "vdb", "mode": "local", "snapshot_time": None, "update": "skipped"}
    record_fields = {"id": "LOCAL-1", "modified": None, "matched": True, "ranges": [], "versions": ["1.02"]}
    for descriptor in (osv, vdb):
        data = {"source": descriptor["source"], "cve": "LOCAL-1", "severity": "HIGH", "score": None, "references": []}
        if descriptor == osv:
            data["source_records"] = [record_fields]
        advisory_source.validate({"advisories": descriptor}, [data])
        validate_observation(data, source=data["source"])
        data["purl_evidence"] = row["purl_evidence"]
        with pytest.raises(ValueError):
            advisory_source.validate({"advisories": descriptor}, [data])
        with pytest.raises(ValueError):
            validate_observation(data, source=data["source"])


def test_case_variant_of_same_advisory_cannot_inflate_finding_count(tmp_path):
    _, summary, rows, _ = _inputs(_scan(tmp_path, dict(record(), id="CVE-2000-0001")))
    _, _, second, _ = _inputs(_scan(tmp_path / "second", dict(record(), id="cve-2000-0001")))
    summary["advisories"]["records"] = summary["findings"] = summary["projects"][0]["findings"] = 2
    with pytest.raises(ValueError):
        advisory_source.validate(summary, rows + second)



def test_catalog_requires_consistent_policy_result_and_risk_projection(tmp_path):
    report = _scan(tmp_path)
    _, summary, rows, _ = _inputs(report)
    with pytest.raises(ValueError):
        advisory_source.validate(dict(summary, exit_code=0), rows)
    with pytest.raises(ValueError):
        advisory_source.validate(summary, [dict(rows[0], risk={})])
