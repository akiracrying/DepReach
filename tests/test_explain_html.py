"""Self-contained explanation pages from synthetic, anonymous evidence."""
import base64
import copy
import hashlib
import re
from collections import Counter
from html import escape
from types import SimpleNamespace

import pytest

from scripts import ci_explain, explain_html, supply_explain


_PRIVATE = "private-provider-credential"
_OPINION = {"summary": "Check the proposed version against the recorded constraints.",
            "evidence_ids": ["e1", "e3"], "next_steps": ["review_constraints", "run_isolated_tests"]}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, provider calls or external programs")

    for operation in ("requests.Session.request", "socket.getaddrinfo", "socket.socket.connect", "subprocess.Popen",
                      "scripts.ci_explain._ask"):
        monkeypatch.setattr(operation, forbidden)


def _report(*, supply=False, responses=(), **options):
    args = SimpleNamespace(provider="openai", model="fixture", scope="supply-chain" if supply else "updates",
                           dry_run=not responses, max_tokens=500, max_total_tokens=2500, max_input_chars=40000,
                           timeout=30)
    if supply:
        packet = supply_explain._packet(
            {"kind": "install_script_added", "purl": "pkg:npm/demo@1.2.3", "previous_purl": None},
            {"coverage": "partial", "fail_on": True, "triggered": True},
            {"gaps": ["npm_inventory_incomplete"], "added": 1, "removed": 0, "compared": 9})
    else:
        packet = ci_explain._packet(
            {"provider": "pinned_requirements", "completeness": "partial", "lookup_issues": [],
             "inventory_reasons": ["transitive_closure_not_established"], "update": "proposed"},
            {"purl": "pkg:pypi/demo@1.0", "candidate_version": "1.1", "status": "review_candidate",
             "advisories": [{"id": _PRIVATE}], "instances": [{"relationship": "transitive"}]},
            {"rescan": {"status": "passed", "removed": [{}], "remaining": []}, "apply_eligible": False},
            {"status": "proposed"}, [{"fix_status": "candidate", "mitigation_status": "active"}],
            {"status": "blocked", "before": {"status": "failed"}})
    packets = [(2, 4, packet), (5, 7, copy.deepcopy(packet))]
    with pytest.MonkeyPatch.context() as patch:
        if responses:
            results = iter(copy.deepcopy(responses))
            patch.setattr(ci_explain, "_ask", lambda *args: next(results))
        return ci_explain._explain(args, 3, packets, Counter(options))


def _completed(**overrides):
    return {"status": "completed", "opinion": {**_OPINION, **overrides}}


def test_review_is_a_pure_render_with_unique_local_evidence_targets_and_hashed_css(monkeypatch):
    report = _report(responses=[_completed(), _completed(evidence_ids=["e1", "e2", "e6"])])
    original = copy.deepcopy(report)
    with monkeypatch.context() as isolated:
        for operation in ("builtins.open", "io.open", "os.open"):
            isolated.setattr(operation, lambda *args, **kwargs: pytest.fail("Unexpected file access"))
        page = explain_html.render(report)
    assert report == original and explain_html.render(report) == page
    ids = re.findall(r' id="([^"]+)"', page)
    assert len(ids) == len(set(ids))
    assert re.findall(r'href="([^"]+)"', page) == [
        "#entry-1-e1", "#entry-1-e3", "#entry-2-e1", "#entry-2-e2", "#entry-2-e6"]
    assert all(f"entry-{entry}-e{fact}" in ids for entry in (1, 2) for fact in range(1, 7))
    css, = re.findall(r"<style>(.*?)</style>", page, re.S)
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    assert f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'" in page
    assert ".fact:target" in css
    assert all(value not in page for value in ("<script", "unsafe-inline", " src=", "https:", "http:", _PRIVATE))
    assert "Advisory only." in page and 'id="scan-exit">3<' in page
    assert "Project 2 · Action 4" in page and "Project 5 · Action 7" in page
    assert "Recommended checks" in page and "Review dependency constraints." in page
    assert "<dt>Candidate version</dt><dd>1.1</dd>" in page
    assert "<dt>Eligible for staging</dt><dd>No</dd>" in page
    assert "<dt>Transitive</dt><dd>1</dd>" in page and "<dt>After</dt><dd>Not run</dd>" in page


def test_preview_never_includes_request_bodies_credentials_or_extra_fields():
    report = _report(input_budget=3, output_budget=1, limit=2, unscanned_project=4)
    report.update(api_key=_PRIVATE, model=_PRIVATE)
    for entry in report["entries"]:
        entry["body"]["instructions"] = _PRIVATE
        entry["evidence"][0]["value"]["token"] = _PRIVATE
    page = explain_html.render(report)
    assert _PRIVATE not in page and "No requests were sent." in page and "JSON" in page
    assert "Request preview" in page and "Partial" in page and "Scanner evidence" in page
    assert "Input budget · 3" in page and "Output budget · 1" in page
    assert "Request limit · 2" in page and "Unscanned projects · 4" in page
    assert f'class="input-chars">{report["input_chars"]}<' in page and 'class="output-tokens">1000<' in page
    assert "AI explanation" not in page and "href=" not in page


def test_supply_chain_review_shows_events_and_errors_without_an_approval():
    report = _report(supply=True, responses=[
        _completed(next_steps=["inspect_install_scripts"], summary="Review the new install script."),
        {"status": "error", "reason": "missing_credentials"}])
    page = explain_html.render(report)
    assert "npm lockfile changes" in page and "Project 2 · Event 4" in page and "Project 5 · Event 7" in page
    assert "Install script added" in page and "No previous version" in page
    assert "<dt>Triggered</dt><dd>Yes</dd>" in page and "Inspect the install scripts" in page
    assert "Partial" in page and "Missing credentials." in page and "<dt>Errors</dt><dd>1</dd>" in page
    assert "approved" not in page.lower() and "supply-chain.json" in page


def test_escaped_summary_and_unrecognized_error_cannot_add_markup_or_links():
    text = '<svg onload="bad()"> & [inspect](#evil) </script>'
    report = _report(responses=[_completed(summary=text), {"status": "error", "reason": _PRIVATE}])
    page = explain_html.render(report)
    assert escape(text) in page and _PRIVATE not in page
    assert "<svg" not in page and "</script>" not in page and 'href="#evil"' not in page
    assert "The explanation could not be verified." in page


@pytest.mark.parametrize("ids", [[], ["e1", "e1"], ["e7"], ["e1", "e9"], ['e1" onclick="bad'], [None], [{}]])
def test_invalid_citation_withholds_only_that_opinion(ids):
    report = _report(responses=[_completed(evidence_ids=ids, summary=_PRIVATE), _completed()])
    page = explain_html.render(report)
    assert _PRIVATE not in page and "onclick" not in page
    assert 'href="#entry-1-' not in page and 'href="#entry-2-e1"' in page
    assert "The evidence references could not be verified." in page and "Partial" in page


def test_duplicate_fact_ids_unknown_inline_references_and_unsafe_steps_are_withheld():
    report = _report(responses=[_completed(), _completed(summary="Review e999.")])
    report["entries"][0]["evidence"][1]["id"] = "e1"
    page = explain_html.render(report)
    assert "Unverified ID" in page and 'id="entry-1-e1"' not in page
    assert "e999" not in page and "href=" not in page and page.count('class="error-message"') == 2
    report["entries"][1]["opinion"] = {**_OPINION, "next_steps": ["approve_now"]}
    page = explain_html.render(report)
    assert "approve_now" not in page and "The suggested steps could not be verified." in page


def test_empty_report_still_shows_unchanged_scanner_code():
    report = _report()
    report.update(entries=[], input_chars=0, reserved_output_tokens=0)
    page = explain_html.render(report)
    assert 'id="empty"' in page and 'id="scan-exit">3<' in page
    assert "<article" not in page and "No requests were sent." in page


@pytest.mark.parametrize("responses, message", [
    ([], "Review was previewed only."),
    ([{"status": "error", "error": "timeout"}, _completed()], "Some advice failed."),
    ([_completed(), _completed()], "Advice is incomplete."),
])
def test_optional_advice_preserves_the_policy_block(responses, message):
    report = _report(responses=responses, input_budget=1)
    report["scan_exit_code"] = 1
    original = copy.deepcopy(report)
    page = explain_html.render(report)
    assert message in page and "Discard advice from a different revision" in page
    assert '<dd id="scan-exit">1</dd>' in page and report == original
    assert "Policy blocked the scan" not in explain_html.render(dict(report, scan_exit_code=0))
