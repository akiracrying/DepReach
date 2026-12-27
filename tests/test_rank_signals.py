"""Verify policies and risk signals before any outbound ranking request."""
from copy import deepcopy

import pytest

from scripts import ci, risk, shadow, shadow_candidates
from tests.test_ci import read, write
from tests.test_ci_go_calls import _save
from tests.test_ci_go_list import _advisory
from tests.test_ci_risk import _ALIAS, _OTHER, _PRIMARY, _epss, _kev
from tests.test_fleet import offline
from tests.test_go_capture import _fixture
from tests.test_rank_acceptance import _LIVE, _provider, no_credentials
from tests.test_shadow_candidates import _rewrite


def _scan(root, age):
    root.mkdir()
    args = _save(root, *_fixture(), advisory=dict(_advisory(), aliases=[_PRIMARY, _ALIAS, _OTHER]))
    assert ci.main([*args, "--kev", str(_kev(root, age=age)), "--epss", str(_epss(root)),
                    "--fail-on-kev"]) == (1 if age <= 14 else 3)
    return root / "report"


@pytest.fixture
def scans(tmp_path, no_credentials):
    fresh = _scan(tmp_path / "fresh", 14)
    stale = _scan(tmp_path / "stale", 15)
    return fresh, stale


def test_replay_preserves_gate_at_exact_boundary_and_later(scans, tmp_path):
    fresh, stale = scans
    out = tmp_path / "queue.json"
    assert shadow.main([str(fresh), "--compare-run", str(stale), "-o", str(out)]) == 0
    data = read(out)
    assert data["scan_exit_codes"] == [1, 3]
    assert [item["features"]["language"] for item in data["candidates"]] == ["go", "go"]
    assert all(value not in str(data["body"]) for value in ("kev", "epss", _PRIMARY, _ALIAS, _OTHER))


@pytest.mark.parametrize("damage", ["no_risk", "no_kev", "empty", "date", "age", "stale", "counter",
                                    "key", "cves", "probability", "percentile", "scored", "limit",
                                    "origin", "sha256", "version", "cve", "repeated", "flag", "trigger"])
def test_contradictions_in_an_omitted_run_block_the_whole_comparison(scans, tmp_path, monkeypatch, damage):
    fresh, stale = scans
    source = fresh / "summary.json"
    summary = read(source)
    rows = read(fresh / "findings.json")
    signals = summary["risk"]
    meta = signals["sources"]["kev"]
    item = rows[0]["risk"]
    kev, epss = item["kev"], item["epss"]
    if damage == "no_risk":
        del summary["risk"]
        summary.update(status="observed", exit_code=0)
    elif damage == "no_kev":
        del signals["sources"]["kev"]
    elif damage == "empty":
        kev["matches"].clear()
    elif damage == "date":
        kev["matches"][0]["date_added"] = "9999-12-31"
    elif damage == "age":
        meta["age_days"] -= 1
    elif damage == "stale":
        meta["stale"] = True
        signals["coverage"] = "partial"
        summary.update(status="incomplete", exit_code=3)
    elif damage == "counter":
        meta["records"] = True
    elif damage == "key":
        kev["matches"][0]["cve"] = "CVE-2099-1111"
    elif damage == "cves":
        item["cves"].reverse()
    elif damage == "probability":
        epss["max_probability"] = -0.5
    elif damage == "percentile":
        epss["percentile"] = True
    elif damage == "scored":
        epss["scored"] = 3
    elif damage == "limit":
        signals["max_age_days"] = 3651
    elif damage == "origin":
        meta.update(transport="https", source_url="https://example.invalid/kev")
    elif damage == "sha256":
        meta["sha256"] = "bad"
    elif damage == "version":
        meta["version"] = "9999.12.31"
    elif damage == "cve":
        epss["cve"] = "CVE-2099-1111"
    elif damage == "repeated":
        kev["matches"] *= 2
    elif damage == "flag":
        signals["fail_on_kev"] = 1
    else:
        signals["triggered"] = False
    write(source, summary)
    _rewrite(fresh, rows)
    with pytest.raises(ValueError):
        shadow_candidates.collect_batch([stale, fresh], 1)
    output = tmp_path / "priority.json"
    calls = _provider(monkeypatch, "reverse")
    assert shadow.main([str(stale), "--compare-run", str(fresh), "-o", str(output), *_LIVE]) == 4
    assert not calls and not output.exists()


def test_a_known_score_for_an_alias_cannot_exceed_another_findings_maximum(scans):
    fresh, _ = scans
    summary = read(fresh / "summary.json")
    first, = read(fresh / "findings.json")
    second = deepcopy(first)
    second.update(cve=_PRIMARY, aliases=[])
    second["risk"] = risk.Signals({}, {}, {_PRIMARY: (0.12, 0.42)}, 14).evidence(second)
    assert risk.restore(summary, [first, second])
    second["risk"]["epss"]["max_probability"] = 0.95
    with pytest.raises(ValueError):
        risk.restore(summary, [first, second])


@pytest.mark.parametrize("aliases", [[_PRIMARY, _ALIAS], [_PRIMARY, _ALIAS, _OTHER]])
def test_score_counts_are_consistent_across_sibling_findings(scans, aliases):
    fresh, _ = scans
    summary = read(fresh / "summary.json")
    first, = read(fresh / "findings.json")
    second = deepcopy(first)
    second.update(cve=_ALIAS, aliases=aliases)
    second["risk"]["cves"] = sorted(aliases)
    second["risk"]["epss"]["scored"] = 1
    # The first finding reports both scores. Either an identical set or a
    # complete subset must account for the same scored identifiers.
    if len(aliases) == 2:
        first["aliases"] = [_PRIMARY, _ALIAS]
        first["risk"]["cves"] = sorted([_PRIMARY, _ALIAS])
        second.update(aliases=[_PRIMARY, _ALIAS, _OTHER])
        second["risk"]["cves"] = sorted(second["aliases"])
    with pytest.raises(ValueError):
        risk.restore(summary, [first, second])
