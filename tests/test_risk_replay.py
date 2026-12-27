"""Reproduce synthetic saved assessments without trusting counters or contacting providers."""
from argparse import Namespace
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import os

import pytest

from scripts import risk, risk_data, risk_fetch, risk_replay
from scripts.risk_replay import Snapshots, validate
from tests.test_ci_risk import _ALIAS, _OTHER, _PRIMARY, _epss, _kev
from tests.test_fleet import offline


def _saved(kev=None, epss=None, *, age=14, fail=False, strict=False, selected=True, rows=None):
    args = Namespace(kev=kev, epss=epss, fetch_kev=False, fetch_epss=False, risk_max_age_days=age)
    signals = risk.load(args)
    if rows is None:
        rows = [{"cve": _PRIMARY, "aliases": ["GHSA-local", _ALIAS, _ALIAS.lower()]}]
    signals.enrich(rows)
    gate = signals.summarize(rows, rows if selected else [], fail)
    if (strict and gate["coverage"] == "partial") or (fail and gate["sources"]["kev"]["stale"]):
        status, code = "incomplete", 3
    elif gate["triggered"]:
        status, code = "policy_failed", 1
    else:
        status, code = "observed" if rows else "scanned", 0
    return {"risk": gate, "status": status, "exit_code": code, "policy": {"require_complete": strict}}, rows


@pytest.mark.parametrize("channels", ["kev", "epss", "both"])
@pytest.mark.parametrize("compressed", [True, False])
@pytest.mark.parametrize("empty", [True, False])
def test_original_channels_replay_without_mutation(tmp_path, channels, compressed, empty):
    kev = _kev(tmp_path) if channels != "epss" else None
    epss = _epss(tmp_path, compressed=compressed) if channels != "kev" else None
    summary, rows = _saved(kev, epss, fail=kev is not None, rows=[] if empty else None)
    before = deepcopy((summary, rows))
    snapshots = Snapshots(kev, epss, outside=(tmp_path / "report", tmp_path / "output"))
    assert snapshots.digests == {key: hashlib.sha256(path.read_bytes()).hexdigest()
                                 for key, path in (("kev", kev), ("epss", epss)) if path is not None}
    for copies in (None, snapshots):
        signals = validate(summary, rows, rows, copies)
        assert signals.summarize(rows, rows, kev is not None) == summary["risk"]
    snapshots.confirm()
    assert (summary, rows) == before


def test_checked_local_files_can_replay_original_https_bytes(tmp_path, monkeypatch):
    kev, epss = _kev(tmp_path), _epss(tmp_path, compressed=True)
    summary, rows = _saved(kev, epss)
    sources = summary["risk"]["sources"]
    sources["kev"].update(transport="https", source_url=risk_fetch._KEV_URL)
    sources["epss"].update(transport="https", source_url=risk_fetch._EPSS_URL)
    snapshots = Snapshots(kev, epss, outside=())
    for name in ("read_kev", "read_epss"):
        monkeypatch.setattr(risk_data, name, lambda *_: pytest.fail("feed parsed more than once"))
    for _ in range(3):
        assert validate(summary, rows, rows, snapshots).sources == sources
    snapshots.confirm()


def test_gzip_envelope_is_part_of_the_approval(tmp_path):
    path = _epss(tmp_path, compressed=True)
    summary, rows = _saved(epss=path)
    path.write_bytes(gzip.compress(gzip.decompress(path.read_bytes()), mtime=1))
    with pytest.raises(ValueError):
        validate(summary, rows, rows, Snapshots(None, path, outside=()))


@pytest.mark.parametrize("kev,epss", [(True, False), (False, True), (True, True)])
def test_require_the_exact_set_of_feeds(tmp_path, kev, epss):
    path, scores = _kev(tmp_path), _epss(tmp_path)
    snapshots = Snapshots(path if kev else None, scores if epss else None, outside=())
    summary, rows = _saved(path, scores if not (kev and epss) else None)
    with pytest.raises(ValueError):
        validate(summary, rows, rows, snapshots)
    with pytest.raises(ValueError):
        validate({}, [], [], snapshots)


def test_absent_risk_is_compatible_only_with_unenriched_findings():
    assert validate({}, [{"cve": _PRIMARY}], []) is None
    with pytest.raises(ValueError):
        validate({}, [{"cve": _PRIMARY, "risk": None}], [])


@pytest.mark.parametrize("field,value", [
    ("kev_findings", True), ("epss_findings", 1.0), ("unmapped_findings", False), ("missing_scores", 1),
    ("coverage", "partial"), ("triggered", 0), ("fail_on_kev", 0), ("extra", True), ("max_age_days", 14.0),
])
def test_summary_values_and_types_are_exact(tmp_path, field, value):
    summary, rows = _saved(_kev(tmp_path), _epss(tmp_path))
    summary["risk"][field] = value
    with pytest.raises(ValueError):
        validate(summary, rows, rows)


@pytest.mark.parametrize("change", ["duplicate", "age", "date", "url", "future", "count", "cves", "match",
                                    "score", "kev_required", "unknown", "invalid_metadata"])
def test_internal_consistency_rejects_impossible_values(tmp_path, change):
    summary, rows = _saved(_kev(tmp_path), _epss(tmp_path))
    sources = summary["risk"]["sources"]
    kev, epss = sources["kev"], sources["epss"]
    evidence = rows[0]["risk"]
    if change == "duplicate":
        kev["sha256"] = epss["sha256"]
    elif change == "age":
        kev["age_days"] += 1
    elif change == "date":
        kev["date"] = "1900-01-01"
    elif change == "url":
        kev.update(transport="https", source_url="https://invalid.example")
    elif change == "future":
        tomorrow = (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()
        kev["date"] = epss["date"] = tomorrow
    elif change == "count":
        epss["records"] = 1
    elif change == "cves":
        evidence["cves"].reverse()
    elif change == "match":
        evidence["kev"]["matches"].append({"cve": _OTHER, "date_added": kev["date"]})
    elif change == "score":
        evidence["epss"]["percentile"] = True
    elif change == "kev_required":
        summary, rows = _saved(epss=_epss(tmp_path))
        summary["risk"]["fail_on_kev"] = True
    elif change == "unknown":
        evidence["kev"]["status"] = "unknown"
    else:
        del kev["source"]
    with pytest.raises(ValueError, match="^Invalid saved risk assessment$"):
        validate(summary, rows, rows)


@pytest.mark.parametrize("change", ["probability", "chosen", "count", "added", "records", "version", "digest"])
def test_original_input_rejects_internally_consistent_rewrites(tmp_path, change):
    path, scores = _kev(tmp_path), _epss(tmp_path)
    summary, rows = _saved(path, scores)
    metadata = summary["risk"]["sources"]
    evidence = rows[0]["risk"]
    if change == "probability":
        evidence["epss"]["max_probability"] = 0.62
    elif change == "chosen":
        evidence["epss"]["cve"] = _PRIMARY
    elif change == "count":
        evidence["epss"]["scored"] = 1
        summary["risk"].update(missing_scores=1, coverage="partial")
    elif change == "added":
        evidence["kev"]["matches"][0]["date_added"] = metadata["kev"]["date"]
    elif change == "records":
        metadata["epss"]["records"] += 1
    elif change == "version":
        metadata["epss"]["version"] = "v2025.01.01"
    else:
        metadata["kev"]["sha256"] = "a" * 64
    assert validate(summary, rows, rows)
    with pytest.raises(ValueError):
        validate(summary, rows, rows, Snapshots(path, scores, outside=()))


def test_prior_age_is_reconstructed_at_original_utc_day(tmp_path):
    kev, epss = _kev(tmp_path, age=20), _epss(tmp_path, age=19)
    summary, rows = _saved(kev, epss, fail=True)
    gate = summary["risk"]
    for source in gate["sources"].values():
        source.update(age_days=source["age_days"] - 6, stale=False)
    gate["coverage"] = "complete_for_findings"
    summary.update(status="policy_failed", exit_code=1)
    assert validate(summary, rows, rows, Snapshots(kev, epss, outside=()))


@pytest.mark.parametrize("selected", [True, False])
def test_policy_is_scoped_to_selected_instances(tmp_path, selected):
    summary, rows = _saved(_kev(tmp_path), fail=True, selected=selected)
    assert validate(summary, rows, rows if selected else [])
    with pytest.raises(ValueError):
        validate(summary, rows, [] if selected else rows)


@pytest.mark.parametrize("value", [1e-16, 0.1234567890123456, 0.0])
def test_score_must_fit_the_original_decimal_grammar_and_tie_break(tmp_path, value):
    summary, rows = _saved(epss=_epss(tmp_path))
    # The last alias cannot be the top CVE when both aliases are scored at zero.
    rows[0]["risk"]["epss"]["max_probability"] = value
    with pytest.raises(ValueError):
        validate(summary, rows, rows)


def test_zero_scores_allow_an_earlier_missing_alias(tmp_path):
    path = _epss(tmp_path, rows=[(_ALIAS, "0.00000", "0.00000")])
    summary, rows = _saved(epss=path)
    assert validate(summary, rows, rows, Snapshots(None, path, outside=()))


@pytest.mark.parametrize("reverse", [True, False])
def test_superset_cannot_have_fewer_scores_than_partial_subset(tmp_path, reverse):
    rows = [{"cve": _ALIAS, "aliases": [_PRIMARY, _OTHER]},
            {"cve": _ALIAS, "aliases": [_PRIMARY, _OTHER, "CVE-2025-1112"]}]
    summary, rows = _saved(epss=_epss(tmp_path), rows=rows)
    superset = rows[1]
    if reverse:
        rows.reverse()
    assert validate(summary, rows, rows)
    superset["risk"]["epss"]["scored"] = 1
    summary["risk"]["missing_scores"] += 1
    with pytest.raises(ValueError):
        validate(summary, rows, rows)


def test_hidden_score_constraints_propagate_between_alias_groups(tmp_path):
    extra = "CVE-2025-1112"
    rows = [{"cve": _ALIAS, "aliases": [_PRIMARY, extra]},
            {"cve": _ALIAS, "aliases": [_PRIMARY, _OTHER]},
            {"cve": _ALIAS, "aliases": [_OTHER]}]
    summary, rows = _saved(epss=_epss(tmp_path), rows=rows)
    assert validate(summary, rows, rows)
    # The last row rules out _OTHER, forcing _PRIMARY in the middle row.
    rows[0]["risk"]["epss"]["scored"] = 1
    summary["risk"]["missing_scores"] += 1
    with pytest.raises(ValueError):
        validate(summary, rows, rows)


def test_same_unresolved_aliases_must_have_one_count_even_with_different_winners(tmp_path):
    extra = "CVE-2025-1112"
    unknown = [_OTHER, extra, "CVE-2025-1113"]
    path = _epss(tmp_path, rows=[(_ALIAS, "0.81", "0.92"), (_PRIMARY, "0.71", "0.82"),
                                 (extra, "0.13", "0.21"), ("CVE-2025-1114", "0.0", "0.0")])
    summary, rows = _saved(epss=path, rows=[{"cve": key, "aliases": unknown} for key in (_PRIMARY, _ALIAS)])
    assert validate(summary, rows, rows)
    rows[0]["risk"]["epss"]["scored"] = 3
    summary["risk"]["missing_scores"] -= 1
    with pytest.raises(ValueError):
        validate(summary, rows, rows)


def test_policy_failure_can_come_from_an_independent_gate(tmp_path):
    summary, rows = _saved(_kev(tmp_path))
    summary.update(status="policy_failed", exit_code=1)
    with pytest.raises(ValueError):
        validate(summary, rows, rows)
    summary["policy"]["triggered"] = True
    assert validate(summary, rows, rows)
    summary["policy"]["triggered"] = False
    summary["supply_chain"] = {"triggered": True}
    assert validate(summary, rows, rows)


@pytest.mark.parametrize("age,fail,strict", [(15, True, False), (15, False, True), (14, True, False)])
def test_incomplete_or_triggered_gate_cannot_be_relabelled_clean(tmp_path, age, fail, strict):
    summary, rows = _saved(_kev(tmp_path, age=age), fail=fail, strict=strict)
    assert validate(summary, rows, rows)
    summary.update(status="observed", exit_code=0)
    with pytest.raises(ValueError):
        validate(summary, rows, rows)


def test_watch_assessment_does_not_inherit_the_previous_kev_gate(tmp_path):
    summary, rows = _saved(_kev(tmp_path, age=15))
    summary.update(inventory_reused=True, unconfirmed=[{"risk": "historical"}])
    assert validate(summary, rows, rows)
    summary["event_policy"] = {"require_complete": True}
    with pytest.raises(ValueError):
        validate(summary, rows, rows)
    summary.update(status="incomplete", exit_code=3)
    assert validate(summary, rows, rows)
    summary["risk"].update(fail_on_kev=True, triggered=True)
    with pytest.raises(ValueError):
        validate(summary, rows, rows)


@pytest.mark.parametrize("input_kind", ["none", "excluded", "child", "parent", "directory", "missing", "malformed"])
def test_approved_snapshots_are_local_regular_files_outside_report_trees(tmp_path, input_kind):
    folder = tmp_path / "private"
    folder.mkdir()
    path = _kev(folder)
    outside = ()
    if input_kind == "none":
        path = None
    elif input_kind == "excluded":
        outside = (folder,)
    elif input_kind == "child":
        outside = (tmp_path / "unrelated", tmp_path)
    elif input_kind == "parent":
        path = folder / ".." / "private" / path.name
    elif input_kind == "directory":
        path = folder
    elif input_kind == "missing":
        path = folder / "missing"
    else:
        path.write_text("private", encoding="utf-8")
    with pytest.raises(ValueError, match="^Invalid original risk snapshot$"):
        Snapshots(path, None, outside=outside)


@pytest.mark.parametrize("kind", ["symlink", "parent", "hardlink"])
def test_refuse_linked_approvals(tmp_path, kind):
    folder = tmp_path / "sources"
    folder.mkdir()
    original = _kev(folder)
    path = tmp_path / "copy"
    try:
        if kind == "hardlink":
            path.hardlink_to(original)
        elif kind == "symlink":
            path.symlink_to(original)
        else:
            path.symlink_to(folder, target_is_directory=True)
            path = path / original.name
    except OSError:
        pytest.skip("File system has no link support")
    with pytest.raises(ValueError):
        Snapshots(path, None, outside=())


@pytest.mark.parametrize("change", ["same_size", "identity", "missing", "growth", "digest"])
def test_checks_inputs_again_before_publication(tmp_path, change, monkeypatch):
    path = _epss(tmp_path)
    snapshots = Snapshots(_kev(tmp_path), path, outside=())
    info, raw = path.stat(), path.read_bytes()
    if change == "same_size":
        changed = raw.replace(b"0.61000", b"0.62000")
        assert changed != raw and len(changed) == len(raw)
        path.write_bytes(changed)
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    elif change == "identity":
        path.rename(tmp_path / "prior")
        path.write_bytes(raw)
    elif change == "missing":
        path.rename(tmp_path / "prior")
    elif change == "growth":
        path.write_bytes(raw + b"\n")
    else:
        monkeypatch.setattr(risk_replay, "declaration_digest", lambda *a, **k: "a" * 64)
    with pytest.raises(ValueError, match="^Original risk snapshot changed$"):
        snapshots.confirm()


def test_hidden_scores_in_disjoint_sets_need_distinct_records():
    from scripts.risk import _check_score_counts

    scores = {"first", "second"}
    counts = {("first", "a", "b"): 2, ("second", "c", "d"): 2}
    with pytest.raises(ValueError):
        _check_score_counts(counts, scores.copy(), set(), 3)
    _check_score_counts(counts, scores.copy(), set(), 4)
    # One hidden score can satisfy both groups when their aliases overlap.
    overlap = {("first", "a", "b"): 2, ("second", "b", "c"): 2}
    _check_score_counts(overlap, scores.copy(), set(), 3)
