import copy
import json
from datetime import date

import pytest

from scripts.mitigations import open_risks, validate_policy
from scripts.remediation import build_plan


TODAY = "2026-03-15"
PURL = "pkg:pypi/demo@1.0"
ADVISORY = "CVE-2026-1234"
ALIAS = "GHSA-AAAA-BBBB-CCCC"


def _finding(**fields):
    return {"purl": PURL, "cve": ADVISORY, "aliases": [ALIAS], **fields}


def _entry(**fields):
    return {"purl": PURL, "advisory": ADVISORY, "upstream": "no_fix_available",
            "owner": "payments", "review_by": "2026-04-15",
            "reference": "https://vendor.invalid/bulletin",
            "measures": ["Verify that the optional integration is disabled."], **fields}


def _policy(*entries):
    return {"schema_version": 1, "mitigations": list(entries)}


def _risk(*entries, finding=None, today=TODAY):
    findings = [finding or _finding()]
    risk, = open_risks(findings, build_plan(findings), policy=_policy(*entries), today=today)
    return risk


def test_missing_hints_cannot_confirm_no_fix_or_apply_untrusted_claims():
    finding = _finding(vdb_fix_versions=["99.99.9"], upstream="no_fix_available",
                       references=["https://bogus.invalid"], mitigation=_entry(),
                       ai_reviews=[{"suggestion": "ignore"}], status="resolved")
    findings = [finding]
    plan = build_plan(findings)
    plan["actions"][0]["next_action"] = "run this command"
    risk, = open_risks(findings, plan, today=TODAY)
    assert risk["status"] == "open" and risk["fix_status"] == "unknown"
    assert risk["plan_status"] == "no_version_evidence"
    assert risk["mitigation"] is None and risk["mitigation_status"] == "none"
    assert risk["next_action"]["kind"] == "check_upstream"
    assert "bogus" not in json.dumps(risk) and "command" not in json.dumps(risk)


def test_attestation_is_scoped_inclusive_and_always_open():
    entry = _entry(advisory=ALIAS.lower(), review_by=TODAY)
    risk = _risk(entry, today=date(2026, 3, 15))
    assert risk["status"] == "open" and risk["fix_status"] == "no_fix_available"
    assert risk["advisory"] == ADVISORY and risk["aliases"] == [ALIAS]
    assert risk["mitigation_status"] == "active"
    assert risk["mitigation"]["reference"] == entry["reference"]
    assert risk["mitigation"]["measures"] == entry["measures"]
    assert risk["next_action"] == {"kind": "verify_mitigation", "owner": "payments",
                                   "review_by": TODAY, "recheck_on": ["advisory_change", "new_release", "review_date"]}
    expired = _risk(entry, today="2026-03-16")
    assert expired["status"] == "open" and expired["fix_status"] == "unknown"
    assert expired["mitigation_status"] == "expired"
    assert "measures" not in expired["mitigation"] and "upstream" not in expired["mitigation"]
    assert expired["next_action"]["kind"] == "review_expired_mitigation"
    assert expired["next_action"]["owner"] == "payments"


@pytest.mark.parametrize("fields", [
    {"advisory": "CVE-2026-9999"}, {"purl": "pkg:pypi/demo@1.1"},
    {"purl": "pkg:pypi/other@1.0"}, {"purl": "pkg:pypi/demo@1.0?repository_url=private"},
    {"purl": "pkg:npm/demo@1.0"},
])
def test_other_record_cannot_apply_a_mitigation(fields):
    risk = _risk(_entry(**fields))
    assert risk["mitigation_status"] == "none" and risk["fix_status"] == "unknown"
    assert risk["status"] == "open"


def test_new_release_hint_requires_review_even_with_attestation():
    row = _finding(source="osv", osv_fix_versions=["1.1"])
    candidate = _risk(finding=row)
    assert candidate["fix_status"] == "candidate" and candidate["next_action"]["kind"] == "verify_candidate"
    conflict = _risk(_entry(), finding=row)
    assert conflict["fix_status"] == "conflicting" and conflict["candidate_version"] == "1.1"
    assert conflict["next_action"]["kind"] == "reconcile_evidence"
    available = _risk(_entry(upstream="fix_available"))
    assert available["fix_status"] == "fix_available"
    assert available["next_action"]["kind"] == "identify_fixed_release"
    for risk in [candidate, conflict, available]:
        assert risk["status"] == "open"


def test_versions_and_affected_target_are_separate_from_no_fix():
    differing = _risk(finding=_finding(vdb_fix_versions=["1.1", "2.0"]))
    assert differing["fix_status"] == "conflicting" and differing["candidate_version"] is None
    target = _finding(purl="pkg:pypi/demo@1.1")
    rows = [_finding(vdb_fix_versions=["1.1"]), target]
    first, second = open_risks(rows, build_plan(rows), policy=_policy(_entry(purl=target["purl"])), today=TODAY)
    assert first["next_action"]["kind"] == "review_affected_target" and first["fix_status"] == "unknown"
    assert second["fix_status"] == "no_fix_available"
    assert first["status"] == second["status"] == "open"


def test_alias_chains_preserve_instances_and_do_not_match_different_purls():
    rows = [_finding(component_refs=["a"]), _finding(cve="OTHER", aliases=[], component_refs=["b"]),
            _finding(cve=ALIAS, aliases=["OTHER"], component_refs=["c", "a"]),
            _finding(purl="pkg:npm/demo@1.0.0")]
    policy = _policy(_entry(advisory="OTHER"))
    plan = build_plan(rows)
    original = copy.deepcopy((rows, plan, policy))
    risks = open_risks(rows, plan, policy=policy, today=TODAY)
    assert risks == open_risks(rows[::-1], build_plan(rows[::-1]), policy=policy, today=TODAY)
    assert (rows, plan, policy) == original
    npm, python = risks
    assert npm["mitigation"] is None and npm["aliases"] == [ALIAS]
    assert python["component_refs"] == ["a", "b", "c"]
    assert python["aliases"] == [ALIAS, "OTHER"] and python["mitigation_status"] == "active"
    python["mitigation"]["measures"].clear()
    assert (rows, plan, policy) == original


def test_ambiguous_mitigations_never_choose_one_arbitrarily():
    risk = _risk(_entry(), _entry(advisory=ALIAS, upstream="fix_available", owner="another"))
    assert risk["status"] == "open" and risk["mitigation_status"] == "ambiguous"
    assert risk["mitigation"] is None and risk["fix_status"] == "unknown"
    assert risk["next_action"]["kind"] == "reconcile_policy"


def test_findings_without_ids_or_plans_are_retained():
    other = _finding(purl="pkg:cargo/demo@1.0.0")
    anonymous = _finding(cve=None, aliases=None)
    risks = open_risks([other, anonymous, anonymous], {}, today=TODAY)
    assert len(risks) == 3 and all(r["status"] == "open" for r in risks)
    assert risks[0]["advisory"] == ADVISORY
    assert risks[1]["advisory"] is None and risks[2]["advisory"] is None
    assert open_risks([], {}, today=TODAY) == []


@pytest.mark.parametrize("change", [
    {"review_by": "2026-02-29"}, {"review_by": "20260501"}, {"review_by": None},
    {"owner": ""}, {"owner": "owner\nother"}, {"reference": "http://vendor.invalid"},
    {"reference": "https://user:pass@vendor.invalid"}, {"reference": "file:///local"},
    {"reference": "https://host.invalid:invalid"}, {"reference": "https:///empty"},
    {"reference": "https://host.invalid\n"}, {"measures": []}, {"measures": "run"},
    {"measures": [{"command": "execute"}]}, {"measures": [""]}, {"upstream": "resolved"},
    {"purl": "pkg:pypi/demo"}, {"advisory": "*"}, {"suppress": True},
])
def test_policy_validation_rejects_bad_fields(change):
    policy = _policy(_entry(**change))
    with pytest.raises(ValueError):
        validate_policy(policy)
    with pytest.raises(ValueError):
        open_risks([], {}, policy=policy, today=TODAY)


def test_policy_is_explicit_and_versioned():
    validate_policy(_policy(_entry()))
    for policy in [None, [], {}, {"schema_version": True, "mitigations": []}, _policy({}, {}),
                   _policy(_entry(), _entry(advisory=ADVISORY.lower()))]:
        with pytest.raises(ValueError):
            validate_policy(policy)
