"""Forward owner review using only the two-service offline rehearsal."""
from hashlib import sha256
import json

import pytest

from scripts import protection_checks, protection_review
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import _pair, measured, rehearsal
from tests.test_protection_evidence import _digest, _read, _write
from tests.test_temporary_protection import PROTECTED, RULE, SOURCE


def refused(args, pairs):
    with pytest.raises(ValueError, match="^Protection packet withheld$") as exc:
        protection_review.owner_packet(**args, **pairs)
    assert exc.value.__context__ is None


def test_exact_packet_selects_one_copy_without_paths_or_source(measured, tmp_path):
    args, pairs = measured
    before = snapshot(tmp_path)
    packet = protection_review.owner_packet(**args, **pairs)
    assert packet == dict(
        schema="depreach.protection-review.v1", recommendation="recommend_owner_review",
        approval="outstanding", risk="open", advisory="DEMO-PREVIEW-1",
        installation=dict(project_number=1, purl="pkg:pypi/fictional-preview@1.0.0",
                          component_ref="python:fictional-preview@1.0.0#1"),
        owner=RULE["owner"], review_by=RULE["review_by"], max_bytes=4096,
        revision=args["revision"], rule_sha256=_digest(args["rule_path"]),
        original_sha256=sha256(SOURCE).hexdigest(), candidate_sha256=sha256(PROTECTED).hexdigest(),
        scope_sha256=_digest(args["risk_scope"]), review_sha256=_digest(args["candidate_dir"] / "review.json"),
        results_sha256={name: sha256(raw).hexdigest() for name, (raw, _) in pairs.items()},
    )
    assert _read(args["risk_report"] / "summary.json")["exit_code"] == 1
    for project in ("project-0001", "project-0002"):
        risk, = _read(args["risk_report"] / project / "open-risks.json")
        assert risk["status"] == "open" and risk["component_refs"] == [packet["installation"]["component_ref"]]
    assert snapshot(tmp_path) == before


def test_require_four_authenticated_results_and_success(measured):
    args, pairs = measured
    for name, (raw, pin) in pairs.items():
        refused(args, {key: value for key, value in pairs.items() if key != name})
        refused(args, pairs | {name: (raw + b" ", pin)})
    regression = json.loads(pairs["after_regression"][0])
    refused(args, pairs | {"after_regression": _pair(dict(regression, regression="failed"))})


def test_reject_partial_selection_expiry_and_rule_drift_even_with_new_pins(measured):
    args, pairs = measured
    path, rule = args["risk_scope"], args["rule_path"]
    selection, trusted = _read(path), _read(rule)
    for change, edit in [
        (dict(project="project-0002", manifest="worker/uv.lock"), {}),
        (dict(component_ref="python:fictional-preview@1.0.0#2"), {}),
        (dict(purl="pkg:pypi/fictional-preview@1.1.0"), {}),
        (dict(advisory="DEMO-PREVIEW"), dict(advisory="DEMO-PREVIEW")),
        ({}, dict(review_by="2000-01-01")), ({}, dict(owner="other-team")),
    ]:
        _write(rule, trusted | edit)
        _write(path, dict(selection | change, rule_sha256=_digest(rule)))
        updated = {key: _pair(dict(json.loads(raw), scope_sha256=_digest(path)))
                   for key, (raw, _) in pairs.items()}
        refused(args, updated)


@pytest.mark.parametrize("target", ["rule", "scope", "report", "candidate", "review", "source"])
def test_drift_after_successful_comparison_withholds_packet(measured, monkeypatch, target):
    args, pairs = measured
    compare = protection_checks.compare_results
    path = dict(rule=args["rule_path"], scope=args["risk_scope"], report=args["risk_report"] / "summary.json",
                candidate=args["candidate_dir"] / "candidate.py", review=args["candidate_dir"] / "review.json",
                source=args["root"] / args["source"])[target]
    observed = []

    def drift(*inputs, **options):
        result = compare(*inputs, **options)
        observed.append(result)
        path.write_bytes(path.read_bytes() + b" ")
        return result

    monkeypatch.setattr(protection_checks, "compare_results", drift)
    refused(args, pairs)
    assert observed == ["recommend_owner_review"]
