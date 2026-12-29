"""The reachability opinion contains only local sentences and selected checks."""
import json

import pytest

from scripts import action_explain, ci_explain, reach_guidance
from tests.test_ci import read
from tests.test_ci_evidence_bundle import bundle, project, _cli
from tests.test_fleet import offline


def _packet(status="function_count_reported", static="reviewed_static_path"):
    return {"scope": "reviewed_reachability_only", "includes_code": False, "evidence": [
        {"id": "e1", "kind": "static_review", "value": {
            "ecosystem": "pypi" if status == "body_line_reported" else "npm", "status": static,
            "paths": int(static == "reviewed_static_path"), "instances": 1,
        }},
        {"id": "e2", "kind": "test_observation", "value": {
            "status": status, "observations": None if status in ("not_provided", "unknown")
            else 0 if status == "not_observed" else 1,
        }},
        {"id": "e3", "kind": "assessment_limits", "value": {
            "runtime_proven": False, "conditions_evaluated": False, "build_identity_verified": False,
            "is_reachable": None,
        }},
    ]}


def _opinion(**overrides):
    return {"focus": "review_advisory_conditions", "evidence_ids": ["e3", "e2", "e1"], "next_steps": [], **overrides}


@pytest.mark.parametrize("static", ["reviewed_static_path", "unknown"])
@pytest.mark.parametrize("status", [
    "not_provided", "unknown", "not_observed", "body_line_reported", "function_count_reported",
])
def test_provider_can_only_order_relevant_checks(static, status):
    packet = _packet(status, static)
    prompt, allowed = reach_guidance.task(packet)
    assert "cannot establish safety" in prompt
    assert ("extend_path_analysis" in allowed) == (static == "unknown")
    assert ("verify_package_sources" in allowed) == ("unknown" in (status, static))
    assert ("collect_test_coverage" in allowed) == (status in ("not_provided", "unknown"))
    assert ("check_test_identity" in allowed) == (status != "not_provided")
    assert ("add_targeted_tests" in allowed) == (static != "unknown" and status in ("not_observed", "not_provided"))
    for step in allowed:
        extra = [s for s in allowed if s != step][:2]
        value = _opinion(focus=step, next_steps=extra)
        opinion = ci_explain._assessment(value, packet, "private-key")["opinion"]
        assert opinion["evidence_ids"] == ["e1", "e2", "e3"]
        assert opinion["next_steps"] == [step, *extra]
        assert "Production reachability and advisory conditions remain unverified." in opinion["summary"]
        assert step not in opinion["summary"]
        if status == "not_observed":
            assert "Other executions can differ." in opinion["summary"]
    schema = ci_explain._request("openai", "preview", packet, 500)["text"]["format"]["schema"]
    assert schema["required"] == ["focus", "evidence_ids", "next_steps"]
    assert set(schema["properties"]) == set(schema["required"])
    assert schema["properties"]["focus"] == schema["properties"]["next_steps"]["items"] == {
        "type": "string", "enum": list(allowed)}


@pytest.mark.parametrize("change", [
    {"focus": []}, {"focus": "collect_test_coverage"}, {"summary": "Safe to close"},
    {"focus": "safe"}, {"next_steps": ["approve"]}, {"next_steps": ["check_test_identity"] * 2},
    {"next_steps": ["review_advisory_conditions"]}, {"next_steps": [None]}, {"next_steps": "abc"},
    {"evidence_ids": ["e1", "e2"]}, {"evidence_ids": ["e1", "e2", "e1"]}, {"evidence_ids": None},
    {"evidence_ids": ["e1", "e2", "e3", "other"]}, {"evidence_ids": [["e1"], {}, None]},
])
def test_dismissal_or_missing_qualifications_never_enter_a_report(change):
    with pytest.raises(ValueError, match="invalid_"):
        ci_explain._assessment(_opinion(**change), _packet(), "private-key")


def test_isolated_preview_preserves_a_failed_policy_and_never_uses_credentials(bundle, tmp_path, monkeypatch, offline):
    out = tmp_path / "report"
    assert _cli(monkeypatch, bundle.root, bundle.db, out, "--reviewed-evidence", str(bundle.config),
                "--fail-on", "any") == 1
    before = {p: p.read_bytes() for p in out.rglob("*") if p.is_file()}
    for key in ("GITHUB_TOKEN", "GH_TOKEN", "DEPREACH_GITHUB_TOKEN", "DRAFT_TOKEN", "ACTIONS_RUNTIME_TOKEN",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "OPENAI_API_KEY", "DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    for name, value in {"KEY": "private-key-123", "SCOPE": "reachability", "MODE": "preview",
                        "PROVIDER": "openai", "MODEL": ""}.items():
        monkeypatch.setenv("DEPREACH_AI_" + name, value)
    monkeypatch.setattr(ci_explain, "_ask", lambda *a: pytest.fail("No network review"))
    assert action_explain.main([str(out)]) == 0
    assert all(p.read_bytes() == contents for p, contents in before.items())
    assert read(out / "summary.json")["exit_code"] == 1
    report = read(out / "ai-review.json")
    assert report["scope"] == "reachability" and report["dry_run"] is True
    entry, = report["entries"]
    assert entry["status"] == "preview"
    assert entry["evidence"][1]["value"]["status"] == bundle.observed
    page = (out / "ai-review.html").read_text(encoding="utf-8")
    assert "Reviewed reachability" in page
    assert not any(v in page + json.dumps(report) for v in ("private-key-123", bundle.root.name + "/", "main.cjs"))


@pytest.mark.parametrize("state,coverage,kind,expected", [
    ("unsupported", "complete_for_inputs", "parent_call", "analyzer support"),
    ("unknown", "partial", "parent_call", "scan coverage"),
    ("unknown", "unknown", "unknown", "scan coverage"),
    ("no_path_found", "complete_for_inputs", "parent_call", "does not establish safety"),
    ("unknown", "complete_for_inputs", "parent_call", "Trace the parent call"),
    ("unknown", "complete_for_inputs", "package_call", "unsupported calls"),
    ("reviewed_static_path", "complete_for_inputs", "parent_call", "preconditions"),
    ("reachable", "complete_for_inputs", "unknown", "preconditions"),
])
def test_local_check_is_per_installation_and_does_not_change_the_brief(state, coverage, kind, expected):
    entry = {"status": state, "runtime_proven": False, "application": {"kind": kind, "sites": ["private"]}}
    before = json.dumps(entry)
    choice, text = reach_guidance.next_check(entry, coverage=coverage)
    assert (choice, text) == reach_guidance.next_check(entry, coverage=coverage)
    assert expected in text and "private" not in text and json.dumps(entry) == before
    if state in ("unknown", "reviewed_static_path"):
        assert choice in reach_guidance.task(_packet("not_provided", state))[1]


def test_local_check_cannot_infer_a_parent_call_from_a_label_or_anonymous_packet():
    entry = {"status": "unknown", "application": {"kind": "parent_call", "sites": []}}
    check = reach_guidance.next_check
    assert check(entry, coverage="complete_for_inputs") == check({"status": "unknown"}, coverage="complete_for_inputs")
    with pytest.raises(ValueError):
        check({"status": "parent_call"}, coverage="complete_for_inputs")
    with pytest.raises(ValueError):
        check(entry, coverage="complete")
