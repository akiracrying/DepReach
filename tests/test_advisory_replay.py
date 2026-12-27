"""Verify independently retained snapshots against offline CI and watch results."""
import hashlib

import pytest

from scripts import advisory_replay, ci, watch
from tests import test_ci_go_list as go
from tests.test_ci_go_scope import _OTHER, _scoped
from tests.test_ci_risk import _project
from tests.test_fleet import _record, offline as offline
from tests.test_watch import advisory, previous as previous, read, recheck, write
from tests.test_watch_go_scope import _start


pytestmark = pytest.mark.usefixtures("offline")


def _inputs(report):
    before, boms, *_ = watch._load(report)
    return report.parent / "snapshot.json", before["summary"], read(report / "findings.json"), boms


@pytest.mark.parametrize("data", [advisory(), [advisory()], {"vulns": [advisory()], "next_page_token": ""}])
def test_snapshot_shapes_are_read_only(previous, data, monkeypatch):
    current, _ = recheck(previous, data)
    inputs = _inputs(current)
    snapshot = inputs[0]
    original = {p: p.read_bytes() for p in current.rglob("*") if p.is_file()}
    digest = hashlib.sha256(snapshot.read_bytes()).hexdigest()

    def forbidden(*args, **kwargs):
        pytest.fail("Replay must use a local index without opening a fresh advisory provider")

    monkeypatch.setattr("scripts.ci_data.Advisories.__init__", forbidden)
    assert advisory_replay.verify(*inputs) == {
        "sha256": digest, "records": 1, "withdrawn": 0, "versions_checked": 1, "findings": 1}
    assert original == {p: p.read_bytes() for p in current.rglob("*") if p.is_file()}
    assert digest == hashlib.sha256(snapshot.read_bytes()).hexdigest()


def test_exact_bytes_required_before_loading_records(previous, monkeypatch):
    inputs = _inputs(previous)
    snapshot = inputs[0]
    snapshot.write_bytes(snapshot.read_bytes() + b"\n")
    monkeypatch.setattr(advisory_replay, "OsvIndex", lambda _: pytest.fail("Unbound records were indexed"))
    with pytest.raises(ValueError):
        advisory_replay.verify(*inputs)


@pytest.mark.parametrize("change", [{"source": "vdb"}, {"mode": "network"}, {"records": 2}, {"withdrawn": 1},
                                    {"records": True}, {"withdrawn": False}])
def test_reconcile_descriptor(previous, change):
    snapshot, summary, rows, boms = _inputs(previous)
    summary["advisories"].update(change)
    with pytest.raises(ValueError):
        advisory_replay.verify(snapshot, summary, rows, boms)


@pytest.mark.parametrize("data", [{"vulns": [advisory()], "next_page_token": "more"},
                                 {"vulns": [advisory()], "error": {}}, {"vulns": advisory()}, [{}]])
def test_matching_digest_does_not_authorize_incomplete_input(previous, data):
    snapshot, summary, rows, boms = _inputs(previous)
    write(snapshot, data)
    summary["advisories"]["sha256"] = hashlib.sha256(snapshot.read_bytes()).hexdigest()
    with pytest.raises(ValueError):
        advisory_replay.verify(snapshot, summary, rows, boms)


@pytest.mark.parametrize("field,replacement", [
    ("source", "vdb"), ("source_records", []), ("aliases", ["TEST-2"]), ("osv_fix_versions", ["3.0"]),
    ("description", "other"), ("references", ["https://example.invalid/"]), ("severity", "HIGH"), ("score", 8.0),
    ("cve", "TEST-2"), ("package", "other"), ("installed_version", "1.1"), ("purl", "pkg:pypi/demo@1.1"),
    ("component_refs", ["other"]), ("manifest", "other/requirements.txt"),
])
def test_raw_observation_must_match(previous, field, replacement):
    inputs = _inputs(previous)
    inputs[2][0][field] = replacement
    with pytest.raises(ValueError):
        advisory_replay.verify(*inputs)


def test_matching_aliases_retain_negative_evidence_and_json_types(previous):
    current, _ = recheck(previous, [advisory(fix="2.0"), advisory("TEST-2", aliases=["TEST-1"], fix="1.0")],
                         code=3)
    inputs = _inputs(current)
    assert inputs[1]["projects"][0]["lookup_issues"] == ["osv_alias_disagreement"]
    assert advisory_replay.verify(*inputs)["versions_checked"] == 1
    records = inputs[2][0]["source_records"]
    negative = next(record for record in records if not record["matched"])
    negative["matched"] = 0
    with pytest.raises(ValueError):
        advisory_replay.verify(*inputs)


def test_unresolved_ranges_cannot_be_counted_as_a_negative_lookup(previous):
    record = advisory()
    record["affected"][0]["ranges"][0]["type"] = "GIT"
    current, _ = recheck(previous, [record], code=3)
    inputs = _inputs(current)
    assert advisory_replay.verify(*inputs)["versions_checked"] == 0
    summary = inputs[1]
    summary["projects"][0]["lookup_issues"] = []
    with pytest.raises(ValueError):
        advisory_replay.verify(*inputs)
    summary["projects"][0]["lookup_issues"] = ["osv_range_unresolved"]
    summary["versions_checked"] = summary["projects"][0]["versions_checked"] = 1
    with pytest.raises(ValueError):
        advisory_replay.verify(*inputs)


def test_withdrawal_keeps_history_out_of_active_rows(previous):
    current, _ = recheck(previous, [advisory(withdrawn="2026-02-01T00:00:00Z")])
    snapshot, summary, rows, boms = _inputs(current)
    assert summary["unconfirmed"] and not rows
    assert advisory_replay.verify(snapshot, summary, rows, boms) == {
        "sha256": summary["advisories"]["sha256"], "records": 1, "withdrawn": 1,
        "versions_checked": 1, "findings": 0}
    summary["findings"] = summary["projects"][0]["findings"] = 1
    with pytest.raises(ValueError):
        advisory_replay.verify(snapshot, summary, read(previous / "findings.json"), boms)


@pytest.mark.parametrize("copies", [0, 2])
def test_changed_totals_cannot_hide_missing_or_duplicate_findings(previous, copies):
    snapshot, summary, rows, boms = _inputs(previous)
    summary["findings"] = summary["projects"][0]["findings"] = copies
    with pytest.raises(ValueError):
        advisory_replay.verify(snapshot, summary, rows * copies, boms)


@pytest.mark.parametrize("partial", [True, False])
def test_go_import_scope_is_projected_separately_from_raw_facts(tmp_path, partial):
    report, row = _start(tmp_path, _scoped(_OTHER, limited=True), partial=partial)
    assert row["go_package_evidence"]["complete"] is not partial and "go_import_scope" not in row
    _, summary, rows, boms = _inputs(report)
    assert advisory_replay.verify(tmp_path / "osv.json", summary, rows, boms)["findings"] == 1
    rows[0]["go_package_evidence"]["platform_restricted"] = False
    with pytest.raises(ValueError):
        advisory_replay.verify(tmp_path / "osv.json", summary, rows, boms)


@pytest.mark.parametrize("change", ["control", "removed", "forged"])
def test_rehashed_go_scope_cannot_suppress_an_import_event(tmp_path, change):
    report, row = _start(tmp_path, _scoped(_OTHER))
    assert row["go_package_evidence"]["status"] == "not_in_export"
    if change == "removed":
        del row["go_package_evidence"]
    elif change == "forged":
        row["go_package_evidence"].update(affected_packages=[go._CODEC], imported_refs=[go._ref(go._CODEC)],
                                          status="imported")
    if change != "control":
        summary = read(report / "summary.json")
        findings = write(report / "findings.json", [row])
        summary["findings_sha256"] = hashlib.sha256(findings.read_bytes()).hexdigest()
        write(report / "project-0001/findings.json", [row])
        write(report / "summary.json", summary)

    snapshot = write(tmp_path / "new.json", [_scoped(go._CODEC)])
    output = tmp_path / "watch"
    result = watch.main([str(report), "--offline", "--previous-advisories", str(tmp_path / "osv.json"),
                         "--advisories", str(snapshot), "--fail-on-event", "go_import_match", "-o", str(output)])
    state = read(output / "watch.json")
    if change == "control":
        assert result == 1 and [event["kind"] for event in state["events"]] == ["go_import_match"]
        _, summary, rows, boms = _inputs(output)
        assert advisory_replay.verify(snapshot, summary, rows, boms)["findings"] == 1
    else:
        assert result == 4 and state["error"] == {"stage": "previous_advisories", "kind": "ValueError"}


def test_go_evidence_must_be_absent_for_an_unscoped_advisory(tmp_path):
    report, row = _start(tmp_path, go._advisory())
    assert "go_package_evidence" not in row
    _, summary, rows, boms = _inputs(report)
    assert advisory_replay.verify(tmp_path / "osv.json", summary, rows, boms)["findings"] == 1
    rows[0]["go_package_evidence"] = None
    with pytest.raises(ValueError):
        advisory_replay.verify(tmp_path / "osv.json", summary, rows, boms)


def test_go_import_intersection_uses_the_retained_graph_not_claimed_routes(tmp_path):
    report, _ = _start(tmp_path, _scoped(go._CODEC))
    _, summary, rows, boms = _inputs(report)
    row, = rows
    assert row["go_package_evidence"]["status"] == "imported"
    row["dependency_paths"] = []
    row["go_package_evidence"].update(imported_refs=[], status="unknown", complete=False,
                                      reasons=["go_unresolved_import_path"])
    with pytest.raises(ValueError):
        advisory_replay.verify(tmp_path / "osv.json", summary, rows, boms)


def test_cached_go_lookup_is_projected_only_for_the_matching_build(tmp_path):
    root = tmp_path / "source"
    go._save(root, go._records())
    (root / "go.mod").write_bytes(b"module example.org/application\n\ngo 1.22\nrequire example.org/leaf v1.2.3\n")
    report, _, _ = go._scan(root, advisories=[_scoped(go._CODEC, limited=True)])
    _, summary, rows, boms = _inputs(report)
    assert advisory_replay.verify(tmp_path / "osv.json", summary, rows, boms)["findings"] == 2
    by_name = {row["manifest"]: row for row in rows}
    by_name["go.mod"]["go_package_evidence"] = by_name[go._FILE]["go_package_evidence"]
    with pytest.raises(ValueError):
        advisory_replay.verify(tmp_path / "osv.json", summary, rows, boms)


def test_one_npm_match_must_account_for_every_instance(tmp_path):
    root = tmp_path / "source"
    _project(root, nested=True)
    snapshot = write(tmp_path / "snapshot.json", [_record()])
    report = tmp_path / "ci"
    assert ci.main([str(root), "-o", str(report), "--offline", "--advisories", str(snapshot)]) == 0
    inputs = _inputs(report)
    assert advisory_replay.verify(*inputs)["findings"] == 1
    refs = inputs[2][0]["component_refs"]
    assert len(refs) == 2
    refs.pop()
    with pytest.raises(ValueError):
        advisory_replay.verify(*inputs)


def test_project_counts_and_per_version_cache(tmp_path, monkeypatch):
    root = tmp_path / "source"
    for folder, version in (("app", "1.0"), ("cli", "1.0"), ("service", "2.0")):
        directory = root / folder
        directory.mkdir(parents=True)
        (directory / "requirements.txt").write_text(f"demo=={version}\nsafe==1.0\n", encoding="utf-8")
    snapshot = write(tmp_path / "snapshot.json", [advisory(fix="2.0")])
    report = tmp_path / "ci"
    assert ci.main([str(root), "-o", str(report), "--offline", "--advisories", str(snapshot)]) == 0
    inputs = _inputs(report)
    calls = []
    lookup = advisory_replay.OsvIndex.lookup

    def count(index, purl):
        calls.append(purl)
        return lookup(index, purl)

    monkeypatch.setattr(advisory_replay.OsvIndex, "lookup", count)
    assert advisory_replay.verify(*inputs) == {
        "sha256": inputs[1]["advisories"]["sha256"], "records": 1, "withdrawn": 0,
        "versions_checked": 6, "findings": 2}
    assert sorted(calls) == ["pkg:pypi/demo@1.0", "pkg:pypi/demo@2.0", "pkg:pypi/safe@1.0"]
    monkeypatch.setattr(advisory_replay, "_MAX_LOOKUPS", 2)
    with pytest.raises(ValueError):
        advisory_replay.verify(*inputs)
