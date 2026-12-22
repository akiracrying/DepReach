"""Synthetic fleet reports, with no external assets, provider calls or project access."""
import base64
import hashlib
import re
from copy import deepcopy
from html import escape

import pytest

from scripts import fleet_html


def _report():
    current = {"service": "alerts", "manifest": "api/requirements.txt", "instances": 2, "state": "current",
               "severity": "HIGH", "kev": True, "epss": 0.63, "fix_status": "candidate",
               "mitigation_status": "active", "candidate_version": "1.1"}
    pending = {**current, "service": "billing", "manifest": "jobs/requirements.txt", "instances": 1,
               "state": "unconfirmed", "severity": "CRITICAL", "kev": False, "epss": None,
               "fix_status": "unknown", "mitigation_status": "unknown", "candidate_version": None}
    group = {"purl": "pkg:pypi/demo@1.0", "advisory": "CVE-2099-1111", "severity": "HIGH", "kev": True,
             "epss": 0.63, "services": ["alerts", "billing"], "findings": 1, "unconfirmed": 1,
             "occurrences": [current, pending]}
    service = {"name": "alerts", "status": "complete", "source": "ci", "exit_code": 1, "projects": 1,
               "findings": 1, "unconfirmed": 0, "applied": True, "summary_sha256": "a" * 64, "reasons": []}
    watch = {**service, "name": "billing", "status": "partial", "source": "watch", "exit_code": 3,
             "findings": 0, "unconfirmed": 1, "applied": False, "reasons": ["unconfirmed_findings"]}
    missing = {**service, "name": "catalog", "status": "unavailable", "source": None, "exit_code": None,
               "projects": 0, "findings": 0, "applied": False, "summary_sha256": None, "reasons": ["missing_report"]}
    return {"format": "depreach.fleet", "schema_version": 1, "status": "error", "coverage": "partial",
            "exit_code": 4, "policy": {"fail_on": "high", "require_complete": True, "triggered": True},
            "counts": {"services": 3, "available": 2, "unavailable": 1, "partial": 1, "projects": 2,
                       "findings": 1, "unconfirmed": 1, "groups": 1, "kev": 1, "critical": 0},
            "services": [service, watch, missing], "groups": [group]}


def test_standalone_view_with_static_assets_and_no_side_effects(monkeypatch):
    report = _report()
    original = deepcopy(report)

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected file, network or process access")

    with monkeypatch.context() as isolated:
        for operation in ("builtins.open", "io.open", "os.open", "socket.getaddrinfo", "socket.socket.connect",
                          "subprocess.Popen"):
            isolated.setattr(operation, forbidden)
        page = fleet_html.render(report)
    assert report == original and page == fleet_html.render(report)
    policy, = re.findall(r'http-equiv="Content-Security-Policy" content="([^"]+)"', page)
    assert "default-src 'none'" in policy and "base-uri 'none'" in policy and "form-action 'none'" in policy
    for kind in ("script", "style"):
        content, = re.findall(fr"<{kind}>(.*?)</{kind}>", page, re.S)
        digest = base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()
        assert f"{kind}-src 'sha256-{digest}'" in policy
    assert not re.search(r'\s(?:href|src|style|on\w+)=|<iframe|unsafe-inline|unsafe-eval|innerHTML|eval\(', page)
    assert "width=device-width" in page and "@media(max-width:" in page and ":focus-visible" in page
    ids = re.findall(r' id="([^"]+)"', page)
    assert len(set(ids)) == len(ids)
    assert {"level", "state", "search", "kev-only", "reset", "count", "no-match"}.issubset(ids)


def test_mixed_group_preserves_current_severity_and_renders_all_services():
    page = fleet_html.render(_report())
    assert '<h1>Fleet overview</h1>' in page and 'id="count" aria-live="polite">1 of 1 groups shown' in page
    assert 'id="incomplete"' in page and "2 of 3 reports available" in page
    assert "Partial coverage" in page and "Exit 4" in page and "Policy triggered" in page
    assert page.index("catalog") < page.index("billing") < page.index("alerts")
    assert "missing report" in page and "unconfirmed findings" in page and "original inventory" in page
    assert re.findall(r"<dd>(\d+)</dd>", page) == ["1", "1", "1", "0", "1"]
    assert '<details class="group" data-state="mixed" data-level="HIGH" data-kev="listed">' in page
    body = page.split('<details class="group"', 1)[1].split("</details>", 1)[0]
    assert "CVE-2099-1111" in body and "pkg:pypi/demo@1.0" in body and "2 services" in body
    assert "alerts" in body and "api/requirements.txt" in body and "Candidate 1.1" in body
    assert "billing" in body and "jobs/requirements.txt" in body and "Last severity Critical" in body
    assert "2 instances" in body and "EPSS 63.00%" in body and "Mitigation · active" in body
    assert "recorded at scan time" in page and "Unconfirmed findings remain open" in page


@pytest.mark.parametrize("pending", [False, True])
def test_current_and_unconfirmed_groups_have_distinct_filter_values(pending):
    report = _report()
    group, = report["groups"]
    group.update(findings=int(not pending), unconfirmed=int(pending), occurrences=[group["occurrences"][int(pending)]],
                 services=["billing" if pending else "alerts"], severity="UNKNOWN" if pending else "HIGH",
                 kev=not pending, epss=None if pending else 0.000002)
    page = fleet_html.render(report)
    if pending:
        assert 'data-state="unconfirmed" data-level="UNKNOWN" data-kev="unknown"' in page
    else:
        assert 'data-state="current" data-level="HIGH" data-kev="listed"' in page and "EPSS &lt;0.01%" in page


def test_missing_reports_stay_visible_in_empty_state():
    report = _report()
    report.update(groups=[], services=report["services"][-1:], coverage="unknown")
    report["counts"].update(services=1, available=0, projects=0, findings=0, unconfirmed=0, groups=0, kev=0, partial=0)
    page = fleet_html.render(report)
    assert 'id="no-match">No advisory groups' in page and "0 of 0 groups shown" in page
    assert "0 of 1 reports available" in page and "catalog" in page and "missing report" in page
    assert 'id="truncated"' not in page and "Unknown coverage" in page


def test_untrusted_fields_cannot_change_script_style_or_markup():
    report = _report()
    safe = fleet_html.render(report)
    payload = """</script><img src="x" onerror="alert(1)"> & '"""
    report["services"][0].update(name=payload, reasons=[payload], extra="private-description")
    group, = report["groups"]
    group.update(purl=payload, advisory=payload, severity=payload, url="private-link")
    group["occurrences"][0].update(service=payload, manifest=payload, candidate_version=payload)
    page = fleet_html.render(report)
    assert escape(payload) in page and payload not in page and "<img" not in page and "private-" not in page
    assert 'data-level="UNKNOWN"' in page
    for kind in ("style", "script"):
        pattern = fr"<{kind}>(.*?)</{kind}>"
        assert re.findall(pattern, page, re.S) == re.findall(pattern, safe, re.S)


@pytest.mark.parametrize("limit", ["_MAX_GROUPS", "_MAX_ROWS", "_MAX_BYTES"])
def test_display_limits_preserve_whole_rows_and_keep_full_totals(limit, monkeypatch):
    report = _report()
    group, = report["groups"]
    report["groups"].append({**group, "advisory": "CVE-2099-2222"})
    report["counts"].update(groups=2, findings=2, unconfirmed=2, kev=2)
    if limit == "_MAX_BYTES":
        group["occurrences"][1]["manifest"] = "界" * 1800
        monkeypatch.setattr(fleet_html, limit, 15_000)
    else:
        monkeypatch.setattr(fleet_html, limit, 1)
    page = fleet_html.render(report)
    assert len(page.encode()) <= fleet_html._MAX_BYTES
    assert 'id="truncated"' in page and "fleet.json" in page and "1 of 1 groups shown" in page
    assert '<dt>Advisory groups</dt><dd>2</dd>' in page
    assert page.count("<details ") == page.count("</details>") == 2 and page.endswith("</html>")
    assert page.count('class="occurrence"') == (2 if limit == "_MAX_GROUPS" else 1)
    if limit != "_MAX_GROUPS":
        assert '1 of 2 entries shown' in page
