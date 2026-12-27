"""Verify modern advisory observations against both offline finding producers."""
from copy import deepcopy

import pytest

from scripts import composition_analysis, update_db
from scripts.ci_data import Advisories
from scripts.osv import LEVELS, OsvIndex
from scripts.watch_events import severity, validate_observation
from tests.test_watch import advisory


_PURL = "pkg:pypi/demo@1.0"
_URL = "https://example.invalid/β"


def _observation(source, **changes):
    return {"source": source, "severity": "UNKNOWN", "score": None, "references": [], **changes}


def test_osv_projection_preserves_its_normalized_order_and_score():
    record = advisory(
        database_specific={"severity": "important"},
        severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        references=[{"url": url} for url in (_URL, "http://example.invalid", "https://a.invalid", _URL)],
    )
    (row,), issues = OsvIndex([record]).lookup(_PURL)
    assert not issues and row["severity"] == "CRITICAL" and row["score"] == 9.8
    assert row["references"] == ["https://a.invalid", _URL]
    original = deepcopy(row)
    assert validate_observation(row, source="osv") is None
    assert row == original


@pytest.mark.parametrize("level,score", [
    (None, None), (None, 4.7), ("NONE", 0), ("Low", "2.0"), ("HIGH", "8.1"), ("CRITICAL", "10.0"),
])
def test_vdb_metrics_keep_their_source_representation(monkeypatch, level, score):
    refs = [_URL, "http://example.invalid", _URL]
    cna = {"references": [{"url": url} for url in refs]}
    if score is not None:
        cna["metrics"] = [{"cvssV3_1": {"baseScore": score, "baseSeverity": level}}]
    result = {"source_data": {"containers": {"cna": cna}}, "cve_id": "TEST-1"}
    monkeypatch.setattr(composition_analysis, "search_by_any", lambda *a, **k: [result])
    monkeypatch.setattr(composition_analysis, "ensure_vdb_available", lambda: None)
    monkeypatch.setattr(update_db, "snapshot_time", lambda: None)
    (row,), issues = Advisories("vdb", offline=True).lookup(_PURL)
    assert not issues and row["severity"] == level and row["score"] == score and row["references"] == refs
    original = deepcopy(row)
    assert validate_observation(row, source="vdb") is None
    assert row == original


@pytest.mark.parametrize("source", ["osv", "vdb"])
@pytest.mark.parametrize("level", LEVELS)
def test_complete_observation_accepts_closed_score_interval(source, level):
    for score in (None, 0, 0.1, 9.9, 10):
        validate_observation(_observation(source, score=score, severity=level), source=source)


@pytest.mark.parametrize("missing", ["source", "severity", "score", "references"])
def test_digest_bound_rows_require_explicit_fields(missing):
    row = _observation("vdb")
    del row[missing]
    with pytest.raises(ValueError):
        validate_observation(row, source="vdb")


@pytest.mark.parametrize("source", ["osv", "vdb"])
@pytest.mark.parametrize("changes", [
    {"source": "other"}, {"severity": "private-data"}, {"severity": 1}, {"severity": []},
    {"score": False}, {"score": True}, {"score": float("nan")}, {"score": float("inf")},
    {"score": -0.1}, {"score": 10.1}, {"score": 10**400}, {"score": "11"}, {"score": "-1"},
    {"score": "10.1"}, {"score": "10.000000000000001"}, {"score": "0." + "0" * 1000},
    {"score": "1e1"}, {"score": " 1"}, {"score": "١.٠"}, {"score": {}},
    {"references": None}, {"references": _URL}, {"references": [_URL, 4]}, {"references": [{}]},
])
def test_bad_observation_rejects_without_echoing_content(source, changes):
    row = _observation(source)
    row.update(changes)
    with pytest.raises(ValueError, match="^Invalid saved ") as exc:
        validate_observation(row, source=source)
    assert "private-data" not in str(exc.value)


@pytest.mark.parametrize("changes", [
    {"severity": None}, {"severity": "high"}, {"severity": "NONE"}, {"score": "4.0"},
    {"references": [_URL, _URL]}, {"references": [_URL, "https://a.invalid"]},
    {"references": ["http://example.invalid"]},
])
def test_mixed_provider_shapes_are_not_osv_outputs(changes):
    validate_observation(_observation("vdb", **changes), source="vdb")
    with pytest.raises(ValueError):
        validate_observation(_observation("osv", **changes), source="osv")


@pytest.mark.parametrize("source,expected", [("osv", "vdb"), ("vdb", "osv"), ("other", "other")])
def test_provenance_matches_summary(source, expected):
    with pytest.raises(ValueError):
        validate_observation(_observation(source), source=expected)


@pytest.mark.parametrize("source,key", [
    ("osv", "vdb_fix_versions"), ("osv", "affected_version"), ("osv", "CWE"),
    ("vdb", "osv_fix_versions"), ("vdb", "source_records"), ("vdb", "go_package_evidence"),
])
def test_provenance_rejects_foreign_fields(source, key):
    with pytest.raises(ValueError):
        validate_observation(dict(_observation(source), **{key: []}), source=source)


def test_legacy_severity_still_abstains_on_unrecognized_data():
    assert severity({}) is None
    assert severity({"severity": "malformed"}) is None
    assert severity({"source": "vdb", "severity": None}) == "UNKNOWN"
