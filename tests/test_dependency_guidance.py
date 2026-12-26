"""Provider choices can prioritize checks, never write prose or change a finding."""
from copy import deepcopy
import json
import re

import pytest

from scripts import ci_explain, dependency_guidance, explain_html
from tests.test_explain_html import offline as offline


_PRIVATE = "private-example-package"


def _packet(direct=0, transitive=1, unknown=0, *, alternate=False, hints=0, inventory=True, lookup=True):
    return {"scope": "dependency_paths_only", "includes_code": False, "evidence": [
        {"id": "e1", "kind": "dependency_paths", "value": {
            "instances": min(10000, direct + transitive + unknown), "direct": direct, "transitive": transitive,
            "unknown": unknown, "max_depth": 3 if transitive else 1 if direct else 0, "alternate_parents": alternate}},
        {"id": "e2", "kind": "remediation_signals", "value": {
            "fix_hints": hints, "inventory_complete": inventory, "lookup_complete": lookup}},
        {"id": "e3", "kind": "dependency_limits", "value": {"runtime_verified": False, "fix_verified": False}},
    ]}


def _choice(**changes):
    return {"focus": "review_parent_dependency", "evidence_ids": ["e3", "e1", "e2"], "next_steps": [], **changes}


@pytest.mark.parametrize("packet,expected", [
    (_packet(1, 0), {"review_direct_constraint", "monitor_fix_hints"}),
    (_packet(hints=1), {"review_parent_dependency", "verify_registry_release"}),
    (_packet(0, 0, 1, lookup=False), {"collect_dependency_paths", "retry_advisory_lookup", "monitor_fix_hints"}),
    (_packet(1, 0, inventory=False), {"review_direct_constraint", "collect_dependency_paths", "monitor_fix_hints"}),
    (_packet(1, 2, 1, alternate=True, hints=2, lookup=False),
     {"review_direct_constraint", "review_parent_dependency", "check_each_instance", "compare_parent_paths",
      "collect_dependency_paths", "retry_advisory_lookup", "verify_registry_release"}),
])
def test_menu_and_output_are_bound_to_this_finding(packet, expected):
    original = deepcopy(packet)
    prompt, allowed = dependency_guidance.task(packet)
    assert set(allowed) == expected and len(allowed) == len(expected)
    assert "Other parents may exist" in prompt and "does not prove execution" in prompt
    for focus in allowed:
        extra = [s for s in allowed if s != focus][:2]
        value = _choice(focus=focus, next_steps=extra)
        result = ci_explain._assessment(value, packet, _PRIVATE)
        assert result["status"] == "completed"
        opinion = result["opinion"]
        assert opinion["evidence_ids"] == ["e1", "e2", "e3"] and opinion["next_steps"] == [focus, *extra]
        assert "Runtime exposure remains unverified." in opinion["summary"]
        assert focus not in opinion["summary"] and _PRIVATE not in str(result)
        assert ("No fixed version was suggested" in opinion["summary"]) == ("monitor_fix_hints" in expected)
    assert packet == original


@pytest.mark.parametrize("provider", ["openai", "claude", "deepseek"])
def test_request_carries_only_the_anonymous_packet_and_an_enum_menu(provider):
    packet = _packet(1, 1, hints=2)
    prompt, allowed = dependency_guidance.task(packet)
    body = ci_explain._request(provider, "fixture", packet, 500)
    if provider == "openai":
        assert body["instructions"] == prompt and json.loads(body["input"]) == packet
        schema = body["text"]["format"]["schema"]
        assert schema["required"] == ["focus", "evidence_ids", "next_steps"]
        assert set(schema["properties"]) == set(schema["required"]) and not schema["additionalProperties"]
        assert schema["properties"]["focus"] == schema["properties"]["next_steps"]["items"] == {
            "type": "string", "enum": list(allowed)}
    else:
        assert json.loads(body["messages"][-1]["content"]) == packet
        assert (body["system"] if provider == "claude" else body["messages"][0]["content"]) == prompt


@pytest.mark.parametrize("change", [
    {"summary": "Close this finding"}, {"focus": None}, {"focus": []}, {"focus": "approve"},
    {"focus": "review_direct_constraint"}, {"focus": "verify_registry_release"},
    {"next_steps": "monitor_fix_hints"}, {"next_steps": ["monitor_fix_hints"] * 2}, {"next_steps": [{}]},
    {"next_steps": ["review_parent_dependency"]}, {"next_steps": ["review_advisory_conditions"]},
    {"evidence_ids": None}, {"evidence_ids": ["e1", "e2"]}, {"evidence_ids": ["e1", "e1", "e2"]},
    {"evidence_ids": ["e1", "e2", "e3", "extra"]}, {"evidence_ids": [{"private": True}, None, "e3"]},
])
def test_model_cannot_write_prose_or_invent_checks_and_citations(change):
    with pytest.raises(ValueError, match="^invalid_"):
        dependency_guidance.assessment(_choice(**change), _packet())


def test_limit_is_two_additional_checks_even_when_more_are_relevant():
    choice = _choice(next_steps=["check_each_instance", "review_direct_constraint", "monitor_fix_hints"])
    with pytest.raises(ValueError, match="invalid_next_steps"):
        dependency_guidance.assessment(choice, _packet(1, 1))


def test_unknown_paths_cannot_identify_other_parents():
    with pytest.raises(ValueError, match="invalid_explanation"):
        dependency_guidance.task(_packet(0, 0, 1, alternate=True))


@pytest.mark.parametrize("change", [
    lambda p: p.update(includes_code=True), lambda p: p.update(name=_PRIVATE),
    lambda p: p["evidence"].reverse(), lambda p: p["evidence"].pop(),
    lambda p: p["evidence"][0].update(id="e9"), lambda p: p["evidence"][2].update(kind="assessment_limits"),
    lambda p: p["evidence"][0]["value"].update(name=_PRIVATE),
    lambda p: p["evidence"][0]["value"].update(instances=0),
    lambda p: p["evidence"][0]["value"].update(direct=1),
    lambda p: p["evidence"][0]["value"].update(max_depth=1),
    lambda p: p["evidence"][0]["value"].update(alternate_parents=1),
    lambda p: p["evidence"][1]["value"].update(lookup_complete=_PRIVATE),
    lambda p: p["evidence"][1]["value"].update(fix_hints=10001),
    lambda p: p["evidence"][1]["value"].update(fix_hints=True),
    lambda p: p["evidence"][2]["value"].update(fix_verified=True),
    lambda p: p["evidence"][2]["value"].update(runtime_verified=0),
])
def test_reject_identifiers_unbounded_counts_and_inconsistent_facts_before_sending(change):
    packet = _packet()
    change(packet)
    with pytest.raises(ValueError, match="^invalid_explanation$"):
        dependency_guidance.task(packet)
    with pytest.raises(ValueError, match="^invalid_explanation$"):
        dependency_guidance.assessment(_choice(), packet)


def _entry(packet, index=2):
    result = dependency_guidance.assessment(_choice(next_steps=["monitor_fix_hints"]), packet)
    return {"project_index": 1, "finding_index": index, "evidence": packet["evidence"], **result}


def _page(*entries, preview=False):
    return explain_html.render({"scope": "dependencies", "dry_run": preview, "provider": "openai",
                                "scan_exit_code": 1, "status": "preview" if preview else "completed",
                                "entries": list(entries), "input_chars": 870, "reserved_output_tokens": 400,
                                "omitted": {}})


def test_each_review_links_to_its_own_paths_signals_and_limits():
    entry = _entry(_packet(1, 2, 3, alternate=True, inventory=False))
    original = deepcopy(entry)
    page = _page(entry, _entry(_packet(), index=3))
    assert entry == original and "<h1>Dependency paths</h1>" in page and "Project 1 · Finding 2" in page
    assert "Project 1 · Finding 3" in page and "finding number in the project’s findings.json" in page
    assert re.findall('href="([^"]+)"', page) == [
        f"#entry-{entry}-e{fact}" for entry in (1, 2) for fact in (1, 2, 3)]
    for label, value in [("Package instances", 6), ("Direct", 1), ("Transitive", 2), ("Unknown", 3),
                         ("Maximum path depth", 3), ("Other parents recorded", "Yes"), ("Fix hints", 0),
                         ("Inventory complete", "No"), ("Lookup complete", "Yes"),
                         ("Runtime verified", "No"), ("Fix verified", "No")]:
        assert f"<dt>{label}</dt><dd>{value}</dd>" in page
    assert "Scanner policy is unchanged." in page and '<dd id="scan-exit">1</dd>' in page
    assert "do not prove runtime exposure" in page and "Review the direct package" in page
    assert "default-src 'none'" in page and "<script" not in page and " src=" not in page


def test_preview_preserves_capped_counts_and_omits_raw_requests():
    entry = _entry(_packet(10000, 25, 2))
    entry.update(status="preview", body={"prompt": _PRIVATE})
    page = _page(entry, preview=True)
    assert page.count("<dd>10,000+</dd>") == 2 and "<dt>Transitive</dt><dd>25</dd>" in page
    assert _PRIVATE not in page and "No requests were sent." in page and "href=" not in page


@pytest.mark.parametrize("change", [
    lambda e: e["opinion"].update(summary=_PRIVATE),
    lambda e: e["opinion"].update(next_steps=["verify_registry_release"]),
    lambda e: e["opinion"]["evidence_ids"].remove("e3"),
    lambda e: e["evidence"][0].update(id="e2"),
    lambda e: e["evidence"][0]["value"].update(direct=_PRIVATE),
    lambda e: e["evidence"][2]["value"].update(runtime_verified=True, fix_verified=True),
    lambda e: e["evidence"].append({"id": "e4", "kind": "candidate", "value": {"ecosystem": "npm"}}),
])
def test_tampering_with_one_card_cannot_leak_text_claim_a_fix_or_hide_its_neighbor(change):
    entry = _entry(_packet())
    change(entry)
    page = _page(entry, _entry(_packet(), index=5))
    assert "Partial" in page and _PRIVATE not in page and "Update candidate" not in page
    assert 'href="#entry-1-' not in page and 'href="#entry-2-e3"' in page and page.count("AI explanation") == 1
    assert "Runtime verified</dt><dd>Yes" not in page and "Fix verified</dt><dd>Yes" not in page
