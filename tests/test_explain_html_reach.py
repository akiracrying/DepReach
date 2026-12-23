"""Synthetic, anonymous reachability reviews. No provider or project access."""
import base64
import copy
import hashlib
import re

import pytest

from scripts import explain_html
from tests.test_explain_html import _completed, _report, offline


_PRIVATE = "private_provider_input"


def _entry(ecosystem, status, count, *, project=2, finding=4):
    evidence = [
        {"id": "e1", "kind": "static_review", "value": {
            "ecosystem": ecosystem, "status": "reviewed_static_path", "paths": 2, "instances": 1}},
        {"id": "e2", "kind": "test_observation", "value": {"status": status, "observations": count}},
        {"id": "e3", "kind": "assessment_limits", "value": {
            "runtime_proven": False, "conditions_evaluated": False,
            "build_identity_verified": False, "is_reachable": None}},
    ]
    steps = (["review_advisory_conditions", "check_test_identity", "collect_test_coverage"] if ecosystem == "pypi"
             else ["extend_path_analysis", "verify_package_sources", "add_targeted_tests"])
    return {"project_index": project, "finding_index": finding, "evidence": evidence,
            **_completed(summary="Review e1 and e2 within the limits of e3.",
                         evidence_ids=["e1", "e2", "e3"], next_steps=steps)}


def _reach(*entries, preview=False):
    return {"scope": "reachability", "dry_run": preview, "provider": "openai", "scan_exit_code": 1,
            "status": "preview" if preview else "completed", "entries": list(entries),
            "input_chars": 840, "reserved_output_tokens": 450, "omitted": {}}


def test_review_links_each_finding_to_its_own_facts_and_preserves_scanner_limits():
    report = _reach(_entry("pypi", "body_line_reported", 3),
                    _entry("npm", "function_count_reported", 11, project=6, finding=1))
    original = copy.deepcopy(report)
    page = explain_html.render(report)
    assert report == original and "<h1>Reviewed reachability</h1>" in page
    assert "Project 2 · Finding 4" in page and "Project 6 · Finding 1" in page
    assert "finding number in the project’s findings.json" in page
    assert '<dd id="scan-exit">1</dd>' in page and "Scanner policy is unchanged." in page
    assert "do not prove that the advisory’s runtime conditions hold" in page
    assert "Missing observations do not imply safety." in page
    assert re.findall('href="([^"]+)"', page) == [
        f"#entry-{entry}-e{fact}" for entry in (1, 2) for fact in (1, 2, 3)]
    for entry in (1, 2):
        for fact, title in enumerate(("Static review", "Test observation", "Assessment limits"), 1):
            assert page.count(f'id="entry-{entry}-e{fact}"') == 1
            assert f'e{fact} · {title}</a>' in page
    assert "<dt>Ecosystem</dt><dd>PyPI</dd>" in page and "<dt>Ecosystem</dt><dd>npm</dd>" in page
    assert "<dt>Static paths</dt><dd>2</dd>" in page and "<dt>Package instances</dt><dd>1</dd>" in page
    assert "<dt>Python body lines</dt><dd>3</dd>" in page and "<dt>V8 function calls</dt><dd>11</dd>" in page
    for label in ("Runtime proven", "Conditions evaluated", "Build identity verified"):
        assert page.count(f"<dt>{label}</dt><dd>No</dd>") == 2
    assert page.count("<dt>Runtime reachability</dt><dd>Unknown</dd>") == 2
    assert page.count("<li>") == 6 and "Add tests for the affected behavior." in page
    css, = re.findall(r"<style>(.*?)</style>", page, re.S)
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    assert f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'" in page
    assert "<script" not in page and " src=" not in page


@pytest.mark.parametrize(("ecosystem", "unit"), [("pypi", "Python body lines"), ("npm", "V8 function calls")])
@pytest.mark.parametrize(("status", "count", "label", "value"), [
    ("not_observed", 0, "Not observed", "0"), ("not_provided", None, "Not provided", "Unknown"),
    ("unknown", None, "Unknown", "Unknown"), ("unknown", 0, "Unknown", "Unknown"),
])
def test_preview_preserves_zero_and_distinguishes_unavailable_evidence(ecosystem, unit, status, count, label, value):
    item = _entry(ecosystem, status, count)
    item.update(status="preview", body={"prompt": _PRIVATE})
    item["evidence"][0]["value"].update(status="unknown", paths=0, source=_PRIVATE)
    item["evidence"][1]["value"]["name"] = _PRIVATE
    report = _reach(item, preview=True)
    report.update(omitted={"unreviewed_finding": 2}, api_key=_PRIVATE, model=_PRIVATE)
    page = explain_html.render(report)
    assert "Partial" in page and "Unreviewed findings · 2" in page and "No requests were sent." in page
    assert _PRIVATE not in page and "AI explanation" not in page and "href=" not in page
    assert "<dt>Static paths</dt><dd>0</dd>" in page and "Reviewed static path" not in page
    assert f"<dt>Status</dt><dd>{label}</dd><dt>{unit}</dt><dd>{value}</dd>" in page


def test_anonymous_limits_are_lower_bounds_for_large_counts():
    item = _entry("npm", "function_count_reported", 10000)
    item["evidence"][0]["value"]["instances"] = 10000
    page = explain_html.render(_reach(item))
    assert "<dt>Package instances</dt><dd>10,000+</dd>" in page
    assert "<dt>V8 function calls</dt><dd>10,000+</dd>" in page


@pytest.mark.parametrize("problem", ["limits_missing", "wrong_id", "step", "excess_steps", "duplicate_steps"])
def test_invalid_reach_review_does_not_hide_the_evidence_or_the_neighbor(problem):
    item = _entry("npm", "not_observed", 0)
    opinion = item["opinion"]
    opinion["summary"] = _PRIVATE
    if problem == "limits_missing":
        opinion["evidence_ids"].remove("e3")
    elif problem == "wrong_id":
        item["evidence"][2]["id"] = "e8"
        opinion["evidence_ids"][-1] = "e8"
    elif problem == "step":
        opinion["next_steps"] = ["review_lock_change"]
    elif problem == "duplicate_steps":
        opinion["next_steps"] = ["add_targeted_tests"] * 2
    else:
        opinion["next_steps"].append("check_test_identity")
    page = explain_html.render(_reach(item, _entry("pypi", "body_line_reported", 1, finding=5)))
    assert "Partial" in page and _PRIVATE not in page and 'href="#entry-1-' not in page
    assert "<dt>V8 function calls</dt><dd>0</dd>" in page and 'href="#entry-2-e3"' in page
    assert "Compare the lockfile" not in page and page.count("AI explanation") == 1


def test_untrusted_fields_cannot_invent_a_verdict_or_cross_into_other_scopes():
    item = _entry("npm", "body_line_reported", 12)
    item["evidence"][0]["value"].update(status=_PRIVATE, paths=_PRIVATE)
    item["evidence"][2]["value"].update(conditions_evaluated=True, runtime_proven=True, is_reachable=True)
    page = explain_html.render(_reach(item))
    assert _PRIVATE not in page and "<dd>Yes</dd>" not in page
    assert "<dt>V8 function calls</dt><dd>Unknown</dd>" in page
    for supply in (False, True):
        other = _report(supply=supply, responses=[_completed(next_steps=["add_targeted_tests"]), _completed()])
        other["entries"][0]["evidence"].append({**item["evidence"][2], "id": "e90"})
        page = explain_html.render(other)
        assert "Assessment limits" not in page and "reach-limits" not in page
        assert "Add tests for the affected behavior." not in page and "suggested steps could not be verified" in page
