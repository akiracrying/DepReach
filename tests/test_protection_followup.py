"""Authored follow-up records for the two-service rehearsal."""
import json

import pytest

from scripts import protection_followup as api, protection_review
from tests.test_protection_checks import _pair, measured, rehearsal
from tests.test_protection_cleanup_review import linked


@pytest.fixture
def reviewed(measured):
    original, pairs = measured
    packet = _pair(protection_review.owner_packet(**original, **pairs))
    approval = _pair(dict(schema="depreach.protection-decision.v1", packet_sha256=packet[1], decision="approved"))
    return packet, approval


def test_decision_is_owner_scoped_and_open(reviewed):
    packet, approval = reviewed
    for state in ("pending", "rejected", "approved"):
        signed = None if state == "pending" else _pair(dict(json.loads(approval[0]), decision=state))
        assert api.decision(packet, signed) == dict(project_number=1, review=packet[1][:16],
                                                    approval=state, risk="open")
    for field in ("owner", "advisory"):
        other = _pair(dict(json.loads(packet[0]), **{field: "other"}))
        with pytest.raises(ValueError):
            api.decision(other, approval)
    for invalid in ((approval[0], packet[1]), _pair(dict(json.loads(approval[0]), log="private")),
                    _pair(dict(json.loads(approval[0]), decision="merged"))):
        with pytest.raises(ValueError, match="^Protection decision withheld$"):
            api.decision(packet, invalid)


@pytest.fixture
def installed(reviewed, measured):
    packet, approval = reviewed
    suite = measured[1]["after_suite"][0]
    row = json.loads(suite)
    record = dict(schema="depreach.protection-application.v1", approval_sha256=approval[1],
                  **{k: row[k] for k in ("scope_sha256", "candidate_sha256", "snapshot_sha256")})
    return dict(packet=packet, approval=approval, receipt=_pair(record), after_suite=suite,
                observed_sha256=row["snapshot_sha256"])


def test_application_is_limited_to_the_exact_reviewed_copy(installed, measured):
    assert len(json.loads((measured[0]["risk_report"] / "summary.json").read_bytes())["projects"]) == 2
    assert api.application(installed["packet"], installed["approval"])["application"] == "missing"
    result = api.application(**installed)
    assert (result["application"], result["project_number"], result["risk"]) == ("verified", 1, "open")
    assert api.application(**dict(installed, observed_sha256="b" * 64))["application"] == "drift"
    for key in ("approval_sha256", "scope_sha256", "candidate_sha256", "snapshot_sha256"):
        stale = _pair(dict(json.loads(installed["receipt"][0]), **{key: "c" * 64}))
        assert api.application(**dict(installed, receipt=stale))["application"] == "stale"
    for invalid in (dict(approval=None), dict(after_suite=b"{}"), dict(receipt=installed["approval"])):
        with pytest.raises(ValueError):
            api.application(**(installed | invalid))


def test_deadline_is_inclusive_and_never_renews(installed, baseline):
    installed = dict(installed, scope=baseline["scope"])
    from datetime import datetime, timezone

    for day, state in (("2099-01-30", "active"), ("2099-01-31", "due"), ("2099-02-01", "expired")):
        clock = datetime.fromisoformat(day + "T23:59:59+00:00")
        result = api.assess(**installed, evaluated_at=clock)
        assert result["protection"] == state and result["risk"] == "open"
    for invalid in (None, day, datetime(2099, 1, 1), datetime.fromisoformat("2099-01-30T00:00:00+02:00")):
        assert api.assess(**installed, evaluated_at=invalid)["protection"] == "invalid"
    assert api.assess(packet=installed["packet"], scope=baseline["scope"], evaluated_at=datetime(2099, 1, 1, tzinfo=timezone.utc))[
        "protection"] == "unverified"


@pytest.fixture
def baseline(measured, reviewed):
    original = measured[0]
    return dict(packet=reviewed[0], scope=original["risk_scope"].read_bytes(), prior_report=original["risk_report"])


def test_upstream_requires_a_matching_positive_control(baseline, tmp_path):
    from tests.test_protection_cleanup import _reports

    assert api.upstream(**baseline)["upstream"] == "unavailable"
    old = _pair(json.loads((tmp_path / "snapshot.json").read_bytes()))
    assert api.upstream(**baseline, latest=old)["upstream"] == "no_documented_fix"
    base = tmp_path / "release"
    base.mkdir()
    latest = _pair(json.loads(_reports(base)["snapshot"].read_bytes()))
    result = api.upstream(**baseline, latest=latest)
    assert (result["candidate"], result["snapshot"], result["risk"]) == ("1.1.0", latest[1][:16], "open")
    rows = json.loads(latest[0])
    rows[0]["affected"][0]["package"]["name"] = "other"
    assert api.upstream(**baseline, latest=_pair(rows))["upstream"] == "unavailable"
    with pytest.raises(ValueError):
        api.upstream(**baseline, latest=(latest[0], old[1]))


def _scan(base, variant=None):
    from datetime import datetime, timezone
    from tests.test_protection_cleanup import _reports
    from tests.test_protection_evidence import _digest

    base.mkdir()
    args = _reports(base, variant)
    snapshot = args["snapshot"]
    return dict(latest=(snapshot.read_bytes(), _digest(snapshot)), evaluated_at=datetime.now(timezone.utc),
                **{k: args[k] for k in ("root", "source", "current_report", "current_sha256", "scanned_on")})


def test_copies_preserve_missing_changed_and_stale_evidence(tmp_path, baseline):
    for variant, expected in (("mixed", "needed"), ("renamed", "unknown"), ("replacement", "unknown"),
                              ("dropped", "unaccounted"), (None, "verified")):
        scan = _scan(tmp_path / str(variant), variant)
        view = api.copies(**baseline, **scan)
        assert [c["upgrade"] for c in view["copies"]] == ["verified", expected]
        assert view["risk"] == "open"
    assert api.copies(**baseline, **dict(scan, scanned_on="2001-01-01"))["inventory"] == "stale"
    (scan["root"] / "worker/uv.lock").write_bytes(b"changed")
    with pytest.raises(ValueError):
        api.copies(**baseline, **scan)


def _linked_inputs(linked):
    from datetime import datetime, timezone
    from tests.test_protection_evidence import _digest

    packet = linked["forward_packet"], linked["forward_sha256"]
    approval = _pair(dict(schema="depreach.protection-decision.v1", packet_sha256=packet[1], decision="approved"))
    suite = linked["forward_results"]["after_suite"]
    row = json.loads(suite)
    receipt = _pair(dict(schema="depreach.protection-application.v1", approval_sha256=approval[1],
                         **{k: row[k] for k in ("scope_sha256", "candidate_sha256", "snapshot_sha256")}))
    now = datetime.now(timezone.utc)
    evidence = dict(packet=packet, approval=approval, receipt=receipt, after_suite=suite,
                    observed_sha256=row["snapshot_sha256"], evaluated_at=now)
    scan = dict(current_sha256=_digest(linked["current_report"] / "summary.json"), scanned_on=now.date().isoformat(),
                **{k: linked[k] for k in ("root", "source", "current_report")})
    snapshot = linked["snapshot"]
    return dict(evidence=evidence, scope=linked["forward_scope"], prior_report=linked["prior_report"],
                latest=(snapshot.read_bytes(), _digest(snapshot)), scan=scan)


def test_cleanup_needs_independent_inverse_checks(linked):
    args = _linked_inputs(linked)
    assert api.follow_up(**dict(args, scan=None))["next_check"] == "upgrade_and_rescan"
    assert api.follow_up(**args)["next_check"] == "verify_inverse_and_regression"
    view = api.follow_up(**args, inverse=linked)
    assert (view["approval"], view["removal"], view["risk"]) == ("approved", "unapproved", "open")
    assert view["next_check"] == "request_removal_approval"
    with pytest.raises(ValueError):
        api.follow_up(**args, inverse=dict(linked, forward_sha256="b" * 64))


def test_portfolio_keeps_conflicting_overdue_and_unknown_attempts(baseline, installed):
    from datetime import datetime, timezone

    inputs = dict(scope=baseline["scope"], prior_report=baseline["prior_report"],
                  evidence=dict(installed, evaluated_at=datetime(2099, 2, 1, tzinfo=timezone.utc)))
    broken = dict(inputs, scope=b"private")
    a, b = api.portfolio([(2, inputs), (1, inputs), (1, inputs.copy()), (1, broken)])
    assert a["conflict"] and [v["protection"] for v in a["attempts"]] == ["expired", "unknown"]
    assert not b["conflict"] and len(b["attempts"]) == 1
    assert "private" not in json.dumps(a)
    for invalid in ([], [(1, inputs)] * 33, [(True, inputs)]):
        with pytest.raises(ValueError):
            api.portfolio(invalid)


def test_resealed_contradictory_outcomes_are_withheld(installed, baseline):
    from datetime import datetime, timezone

    for changes in (dict(status="failed"), dict(exit_code=False), dict(exit_code=1), dict(skipped=False),
                    dict(skipped=1), dict(tests=0), dict(tests=True), dict(tests=1000001), dict(extra=1),
                    dict(environment_sha256="0" * 64), dict(suite_sha256="0" * 64), dict(snapshot_sha256="0" * 64)):
        raw, pin = _pair(dict(json.loads(installed["after_suite"]), **changes))
        row = json.loads(installed["packet"][0])
        row["results_sha256"]["after_suite"] = pin
        packet = _pair(row)
        approval = _pair(dict(json.loads(installed["approval"][0]), packet_sha256=packet[1]))
        receipt = _pair(dict(json.loads(installed["receipt"][0]), approval_sha256=approval[1]))
        with pytest.raises(ValueError):
            api.application(**dict(installed, packet=packet, approval=approval, receipt=receipt, after_suite=raw))
    for changes in (dict(max_bytes=True), dict(extra=True), dict(revision="0" * 40), dict(rule_sha256="0" * 64)):
        with pytest.raises(ValueError):
            api.decision(_pair(dict(json.loads(installed["packet"][0]), **changes)))
    evidence = dict(installed, evaluated_at=datetime(2001, 1, 1, tzinfo=timezone.utc))
    args = dict(scope=baseline["scope"], prior_report=baseline["prior_report"], evidence=evidence)
    with pytest.raises(ValueError):
        api.follow_up(**args)
    assert api.portfolio([(1, args)])[0]["attempts"][0]["protection"] == "unknown"
