"""Reconcile saved advisory sources with authored offline provider responses."""
from copy import deepcopy
from hashlib import sha256

import pytest

from scripts.advisory_source import validate
from scripts.ci_data import Advisories
from tests.test_ci_actions import _outputs, _prepare
from tests.test_fleet import offline
from tests.test_watch import advisory, write


pytestmark = pytest.mark.usefixtures("offline")
_SNAPSHOT = {"source": "osv", "mode": "snapshot", "sha256": "a" * 64, "records": 1, "withdrawn": 0}
_NETWORK = {"source": "osv", "mode": "network"}
_LOCAL = {"source": "vdb", "mode": "local", "update": "skipped", "snapshot_time": None}
_VDB = {"source": "vdb", "cve": "ID-1", "CWE": "CWE-1", "vdb_fix_versions": []}
_RECORD = {"id": "ID-1", "matched": True, "modified": None, "ranges": [], "versions": ["1.0"]}
_ROW = {"source": "osv", "cve": "ID-1", "aliases": ["A", "B"], "osv_fix_versions": [],
        "source_records": [_RECORD]}


def _reject(descriptor, rows, **fields):
    with pytest.raises(ValueError, match="^Invalid saved advisory source$"):
        validate({"advisories": descriptor, **fields}, rows)


def test_one_record_can_match_many_affected_sections_versions_and_projects(tmp_path):
    record = advisory("ID-1", aliases=["FIRST", "SECOND"])
    section, = record["affected"]
    record["affected"] += [section, dict(section, package={"name": "other", "ecosystem": "PyPI"})]
    snapshot = write(tmp_path / "records.json", [record, {"id": "OLD", "withdrawn": "2030-01-01T00:00:00Z"}])
    provider = Advisories(snapshot=snapshot, offline=True)
    rows = []
    for package in ("demo@1.2", "demo@2.3", "other@2.4"):
        (row,), issues = provider.lookup("pkg:pypi/" + package)
        assert not issues and len(row["source_records"]) == 1
        rows.extend(dict(row, manifest=path) for path in ("a/requirements.txt", "b/requirements.txt"))
    assert provider.info == dict(_SNAPSHOT, records=2, withdrawn=1, sha256=sha256(snapshot.read_bytes()).hexdigest())
    summary = {"advisories": provider.info, "findings": 6, "unconfirmed": [{"cve": "OLD"}]}
    original = deepcopy((summary, rows))
    assert validate(summary, rows) is None
    assert (summary, rows) == original
    _reject(dict(provider.info, withdrawn=2), rows)


def test_duplicate_ids_and_unmatched_alias_members_each_use_one_record(tmp_path):
    first = advisory("ID-1", aliases=["NAME"])
    second = advisory("ID-1", aliases=["NAME"])
    third = advisory("NAME", fix="0.5")
    provider = Advisories(snapshot=write(tmp_path / "db.json", [first, second, third]), offline=True)
    rows, issues = provider.lookup("pkg:pypi/demo@1.0")
    assert issues == ["osv_alias_disagreement"]
    assert [r["matched"] for r in rows[0]["source_records"]] == [True, True, False]
    validate({"advisories": provider.info}, rows)
    _reject(dict(provider.info, records=2), rows)
    _reject(dict(provider.info, withdrawn=1), rows)


def test_lower_bound_sums_each_id_peak_across_all_rows():
    rows = [dict(_ROW, source_records=[dict(_RECORD, id=key) for key in group])
            for group in ("AAB", "ABB", "AB")]
    for order in (rows, list(reversed(rows))):
        validate({"advisories": dict(_SNAPSHOT, records=4)}, order)
        _reject(dict(_SNAPSHOT, records=3), order)


def test_empty_snapshot_does_not_count_pending_risks_as_active():
    for records in (0, 3):
        source = dict(_SNAPSHOT, records=records, withdrawn=records)
        validate({"advisories": source, "findings": 0, "unconfirmed": [_ROW]}, [])
        _reject(source, [_ROW])


@pytest.mark.parametrize("source", [_SNAPSHOT, _NETWORK, _LOCAL])
def test_every_producer_field_is_required_and_only_its_own_fields_are_allowed(source):
    for key in source:
        _reject({k: v for k, v in source.items() if k != key}, [])
    for changes in ({"source": "custom"}, {"mode": "fallback"}, {"unexpected": True}):
        _reject({**source, **changes}, [])


@pytest.mark.parametrize("field,bad", [
    ("records", -1), ("records", None), ("records", "1"), ("records", True), ("records", 1.0),
    ("withdrawn", -1), ("withdrawn", 2), ("withdrawn", False), ("withdrawn", "0"), ("withdrawn", 0.0),
    ("sha256", None), ("sha256", []), ("sha256", "0" * 63), ("sha256", "A" * 64),
    ("sha256", "a" * 64 + "\n"), ("sha256", "g" * 64), ("mode", "network"), ("source", "vdb"),
])
def test_invalid_snapshot_descriptor_is_rejected_even_without_findings(field, bad):
    _reject({**_SNAPSHOT, field: bad}, [])


@pytest.mark.parametrize("source", [_SNAPSHOT, _NETWORK])
@pytest.mark.parametrize("records", [
    None, {}, [], ["ID-1"], [None], [{}], [{"id": "", "matched": True}],
    [{"id": [], "matched": True}], [{"id": "OTHER", "matched": True}],
    [{"id": "ID-1"}], [{"id": "ID-1", "matched": 1}], [{"id": "ID-1", "matched": False}],
])
def test_osv_requires_a_matched_record_in_the_reported_group(source, records):
    _reject(source, [dict(_ROW, source_records=records)])


@pytest.mark.parametrize("field", _RECORD)
def test_osv_preserves_all_record_fields(field):
    incomplete = {key: value for key, value in _RECORD.items() if key != field}
    for source in (_NETWORK, _SNAPSHOT):
        _reject(source, [dict(_ROW, source_records=[incomplete])])


@pytest.mark.parametrize("gap", ["osv_package_mismatch", "osv_detail_withdrawn", "osv_server_disagreement"])
def test_network_only_issues_require_a_server_lookup(gap):
    projects = [{"status": "scanned", "lookup_issues": [gap]}]
    validate({"advisories": _NETWORK, "projects": projects}, [])
    for source in (_LOCAL, _SNAPSHOT):
        _reject(source, [], projects=projects)


@pytest.mark.parametrize("source", [_NETWORK, _SNAPSHOT])
def test_unrelated_modified_metadata_is_never_an_identity(source):
    row = deepcopy(_ROW)
    row["source_records"][0]["modified"] = ["historical", {"value": True}]
    validate({"advisories": source}, [row])


@pytest.mark.parametrize("source", [_SNAPSHOT, _NETWORK])
def test_sources_cannot_be_mixed_or_relabelled(source):
    for rows in ([_VDB], [_ROW, _VDB], [dict(_ROW, vdb_fix_versions=[])], [dict(_ROW, CWE=None)]):
        _reject(source, rows)
    for rows in ([_ROW], [_VDB, _ROW], [dict(_VDB, source_records=[])], [dict(_VDB, osv_fix_versions=[])]):
        _reject(_LOCAL, rows)


@pytest.mark.parametrize("stamp", [None, "2024-02-29T10:00:00Z", "2024-02-29T10:00:00.123456+00:00",
                                   "2024-02-29T10:00:00.1Z"])
@pytest.mark.parametrize("update", ["current", "updated", "failed", "skipped"])
def test_vdb_refresh_fields_match_scanned_projects(stamp, update):
    source = dict(_LOCAL, snapshot_time=stamp, update=update)
    complete = {"status": "scanned", "lookup_issues": []}
    incomplete = {"status": "scanned", "lookup_issues": ["database_refresh_failed"]}
    selected = incomplete if update == "failed" else complete
    validate({"advisories": source, "projects": [selected, selected]}, [_VDB])
    _reject(source, [_VDB], projects=[complete, incomplete])


@pytest.mark.parametrize("stamp", [
    "2023-02-29T00:00:00Z", "2024-04-04T24:00:00Z", "2024-04-04", "2024-04-04T12:00:00",
    "2024-04-04T12:00:00+02:00", "2024-04-04T12:00:00.1234567Z", "", True, 0, {},
])
def test_bad_vdb_snapshot_time_rejected(stamp):
    _reject(dict(_LOCAL, snapshot_time=stamp), [_VDB])


@pytest.mark.parametrize("changes", [
    {"update": "pending"}, {"update": None}, {"mode": "network"}, {"source": "osv"},
    {"records": 1}, {"withdrawn": 0}, {"sha256": "a" * 64},
])
def test_bad_vdb_origin_rejected(changes):
    _reject({**_LOCAL, **changes}, [_VDB])


@pytest.mark.parametrize("problem", [
    "source", "mode", "key", "scope", "empty", "approved", "counts", "version", "versions_checked",
    "findings", "provider", "checked", "packages", "refresh", "digest",
])
def test_disabled_mode_requires_unapproved_github_action_references(tmp_path, problem):
    argv = _prepare(tmp_path, approved=False)
    _, summary, rows = _outputs(argv[:3] + argv[5:], 3)
    assert not rows
    validate(summary, rows)
    project, = summary["projects"]
    evidence = project["actions_inventory"]
    if problem in ("source", "mode", "key"):
        summary["advisories"][problem] = "unknown"
    elif problem == "scope":
        del summary["github_actions"]
    elif problem == "digest":
        summary["github_actions"]["files_sha256"] = "0" * 64
    elif problem == "empty":
        summary["projects"] = []
    elif problem == "approved":
        evidence["approval_sha256"] = "0" * 64
    elif problem == "counts":
        evidence["counts"]["approved"] = 1
    elif problem == "version":
        evidence["references"][0]["version"] = "1.2.3"
    elif problem in ("versions_checked", "findings"):
        project[problem] = False
    elif problem == "checked":
        summary["versions_checked"] = 1
    elif problem == "provider":
        project["provider"] = "npm"
    elif problem == "packages":
        project["packages"] = ["pkg:github/example/tool@1.2.3"]
    else:
        summary["inventory_reused"] = True
    with pytest.raises(ValueError):
        validate(summary, rows)
