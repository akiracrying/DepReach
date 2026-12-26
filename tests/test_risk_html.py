"""Synthetic risk signals for the offline CI report and browser checks."""
import json
from pathlib import Path

from scripts import ci_html


def _example(*, kev=True, epss=True):
    sources = {}
    for key, enabled, stale in [("kev", kev, False), ("epss", epss, True)]:
        if enabled:
            sources[key] = {"source": key, "sha256": ("a" if stale else "b") * 64, "version": "sample",
                            "date": "2099-01-01" if stale else "2099-02-01", "records": 3,
                            "age_days": 32 if stale else 1, "stale": stale}
    summary = {
        "status": "policy_failed" if kev else "passed", "coverage": "partial", "versions_checked": 3,
        "projects_scanned": 1, "findings": 3, "applied": [], "skipped": [], "errors": [],
        "advisories": {"source": "osv", "mode": "snapshot"}, "policy": {"triggered": kev, "fail_on": "never"},
        "projects": [{"manifest": "requirements.txt", "status": "scanned", "artifacts": "project-0001",
                      "findings": 3, "completeness": "partial", "update": "not_requested"}],
        "risk": {"sources": sources, "kev_findings": int(kev), "epss_findings": 2 if epss else 0,
                 "unmapped_findings": 1, "fail_on_kev": kev, "triggered": kev},
    }
    rows = []
    for name, level, cves, status, score in (
        ("client", "HIGH", ["CVE-2099-1111", "CVE-2099-2222"], "listed", 0.125),
        ("bridge", "LOW", ["CVE-2099-3333"], "not_listed", 0),
        ("waiting", "HIGH", [], "unknown", None),
    ):
        matches = [{"cve": cves[0], "date_added": "2099-01-12"}] if kev and status == "listed" else []
        scored = epss and score is not None
        rows.append({
            "manifest": "requirements.txt", "purl": f"pkg:pypi/{name}@1.0", "package": name,
            "installed_version": "1.0", "severity": level, "cve": "TEST-" + name,
            "risk": {
                "cves": cves, "kev": {"status": status if kev else "not_checked", "matches": matches},
                "epss": {"status": ("scored" if scored else "unknown") if epss else "not_checked",
                         "max_probability": score if scored else None, "percentile": 0.95 if scored else None,
                         "cve": cves[-1] if scored else None, "scored": len(cves) if scored else 0},
            },
        })
    return summary, rows


def _render(root, summary, rows):
    directory = root / "project-0001"
    directory.mkdir(parents=True)
    risks = [{"advisory": row["cve"], "aliases": [], "purl": row["purl"], "fix_status": "no_known_fix",
              "next_action": {"kind": "review_upstream"}} for row in rows]
    (directory / "open-risks.json").write_text(json.dumps(risks), encoding="utf-8")
    ci_html.write_report(root, summary, rows)
    return root / "index.html"


def fixture(root):
    _render(root / "epss", *_example(kev=False))
    return _render(root / "output", *_example())


def test_priorities_do_not_change_evidence_and_maximum_has_its_own_cve(tmp_path):
    summary, rows = _example()
    rows[0]["reviewed_static_evidence"] = {"status": "unknown", "reasons": ["missing_evidence"]}
    original = json.dumps([summary, rows])
    html = _render(tmp_path, summary, rows).read_text(encoding="utf-8")
    assert original == json.dumps([summary, rows])
    overview, client, bridge, waiting = html.split('<details class="finding"')
    assert 'id="risk-summary"' in overview and 'id="kev-only" type="checkbox"' in overview
    assert "KEV matches <strong>1" in overview and "Findings with EPSS <strong>2" in overview
    assert "Without a mapped CVE <strong>1" in overview and "KEV policy" in overview
    assert "EPSS snapshot is stale" in overview and "KEV snapshot is stale" not in overview
    assert all(value in overview for value in ("CISA KEV", "FIRST EPSS", "2099-01-01", "b" * 64, "a" * 64))
    assert 'data-kev="listed"' in client and "KEV listed" in client and "EPSS 12.5%" in client
    assert "KEV · CVE-2099-1111 · Added 2099-01-12" in client
    assert "Highest EPSS · CVE-2099-2222 · 12.5% probability" in client
    assert "Percentile · 95%" in client and "CVEs scored · 2" in client
    assert "Reviewed npm evidence · unknown" in client
    assert 'data-kev="not_listed"' in bridge and "EPSS 0%" in bridge
    assert 'data-kev="unknown"' in waiting and "No mapped CVE" in waiting
    assert "EPSS unknown" in waiting and "0%" not in waiting


def test_single_source_and_no_matches(tmp_path):
    fixture(tmp_path)
    html = (tmp_path / "epss/index.html").read_text(encoding="utf-8")
    assert 'id="kev-only"' not in html and "CISA KEV" not in html and "KEV policy" not in html
    assert "KEV not listed" not in html and "EPSS 0%" in html
    summary, rows = _example(epss=False)
    summary["risk"].update(kev_findings=0, triggered=False)
    rows[0]["risk"]["kev"] = {"status": "not_listed", "matches": []}
    html = _render(tmp_path / "kev", summary, rows).read_text(encoding="utf-8")
    assert "KEV not listed" in html and 'id="kev-only"' not in html
    assert "FIRST EPSS" not in html and "EPSS unknown" not in html and "EPSS 0%" not in html
    assert "not triggered" in html


def test_missing_or_invalid_score_is_unknown_and_small_positive_is_nonzero(tmp_path):
    for index, value in enumerate((None, float("nan"), -1, 1.1, False, "0", 0.00001)):
        summary, rows = _example()
        rows[0]["risk"]["epss"].update(max_probability=value, percentile=None)
        html = _render(tmp_path / str(index), summary, rows).read_text(encoding="utf-8")
        client = html.split('<details class="finding"')[1]
        assert "EPSS 0%" not in client
        if value == 0.00001:
            assert "EPSS 0.001%" in client and "Percentile · unknown" in client
        else:
            assert "EPSS unknown" in client and "Highest EPSS" not in client


def test_risk_data_is_bounded_inert_text(tmp_path):
    summary, rows = _example()
    attack = '"><img src=x onerror=bad()></script><script>unexpected()</script>'
    summary["risk"]["sources"]["kev"].update(sha256=attack, date=attack, version=attack)
    rows[0]["risk"]["kev"]["matches"] = [{"cve": attack, "date_added": attack}] * 10000
    rows[0]["risk"]["cves"] = [attack] * 10000
    rows[0]["risk"]["epss"]["cve"] = attack
    rows[1]["risk"]["kev"]["status"] = attack
    report = _render(tmp_path, summary, rows)
    html = report.read_text(encoding="utf-8")
    assert "Showing 5 KEV matches" in html and report.stat().st_size < 40_000
    assert "&lt;img" in html and "<img" not in html and html.count("<script>") == 1
    assert "default-src 'none'" in html and "unsafe-inline" not in html
    assert html.count('data-kev="unknown"') == 2


if __name__ == "__main__":
    import sys
    print(fixture(Path(sys.argv[1])))
