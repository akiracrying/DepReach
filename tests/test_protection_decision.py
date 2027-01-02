"""Offline operator decisions over authored check receipts."""
import json

import pytest

from scripts import protection_decision as api
from tests.test_protection_proposal import measured, pair, rehearsal, verified
from tests.test_protection_cleanup_preview import clean, linked, rescan
from tests.test_protection_followup import _linked_inputs, _scan


@pytest.fixture
def review(verified):
    params = {k: v for k, v in verified.items() if k != "results"}
    request = api.proposal.approval_request(**params)
    return dict(selected=verified, request_sha256=api.proposal._pin(request),
                packet=pair(api.proposal.checked(**verified)["packet"]))


def test_inspect(review):
    view = api.inspect(**review)
    assert view["installation"]["project_number"] == 1
    assert not view["approved"] and view["risk"] == "open"
    invalid = json.loads(review["packet"][0])
    invalid["installation"]["project_number"] = True
    for change in (dict(request_sha256="a" * 64), dict(packet=pair({})), dict(packet=pair(invalid)),
                   dict(selected=dict(review["selected"], component_ref="other"))):
        with pytest.raises(ValueError):
            api.inspect(**dict(review, **change))


def test_summary(review):
    from datetime import datetime, timezone

    args = dict(review, evaluated_at=datetime.now(timezone.utc), current_request=review["request_sha256"])
    view = api.summary(**args)
    assert view["state"] == "ready" and "diff" not in view
    assert "thumbnail" in api.summary(**args, include_diff=True)["diff"]
    for change, state in ((dict(current_request="b" * 64), "superseded"),
                          (dict(evaluated_at=datetime.max.replace(tzinfo=timezone.utc)), "expired"),
                          (dict(packet=None), "pending")):
        result = api.summary(**dict(args, **change), include_diff=True)
        assert result["state"] == state and "diff" not in result


def test_compare(review):
    for raw, reason in ((b'{"choice":"limit_bytes"}', "duplicates_host_rule"),
                        (b'{"choice":"abstain"}', "abstained"),
                        (b'{"choice":"limit_bytes","max_bytes":1}', "rejected")):
        result = api.compare(**review, response=raw)
        assert result["recorded"] == reason and not result["changed"]


def decline(review, reason="behavior_change"):
    return pair(dict(request_sha256=review["request_sha256"], packet_sha256=review["packet"][1], reason=reason))


def test_decision(review, tmp_path):
    from tests.test_protection_advice import snapshot

    before = snapshot(tmp_path)
    for note, state in ((None, "pending"), (decline(review), "declined")):
        result = api.decision(**review, decline=note)
        assert result["decision"] == state and not result["approved"] and result["risk"] == "open"
    with pytest.raises(ValueError):
        api.decision(**review, decline=decline(review, "private"))
    assert snapshot(tmp_path) == before


def refresh_report(review):
    from tests.test_protection_evidence import _digest, _read, _write

    selected = review["selected"]
    summary = selected["risk_report"] / "summary.json"
    summary.write_bytes(summary.read_bytes() + b"\n")
    path = selected["risk_scope"]
    _write(path, dict(_read(path), summary_sha256=_digest(summary)))
    results = dict(selected["results"])
    for key in ("before_suite", "after_suite", "before_regression", "after_regression"):
        results[key] = pair(dict(json.loads(results[key][0]), scope_sha256=_digest(path)))
    fresh = dict(selected, scope_sha256=_digest(path), results=results)
    params = {k: v for k, v in fresh.items() if k != "results"}
    return dict(selected=fresh, request_sha256=api.proposal._pin(api.proposal.approval_request(**params)),
                packet=pair(api.proposal.checked(**fresh)["packet"]))


def test_revisit(review):
    note = decline(review)
    previous = pair(api.decision(**review, decline=note))
    assert api.revisit(**review, previous=previous)["decision"] == "declined"
    fresh = refresh_report(review)
    assert api.revisit(**review, previous=previous)["next_check"] == "refresh_report_and_checks"
    assert api.revisit(**fresh, previous=previous)["decision"] == "pending"
    with pytest.raises(ValueError):
        api.decision(**fresh, decline=note)


def test_cleanup(clean, tmp_path):
    follow = _linked_inputs(clean["review_inputs"])
    args = dict(packet=follow["evidence"]["packet"], follow=follow, rescan=clean)
    ready = api.cleanup(**args)
    assert ready["next_check"] == "request_removal_approval" and "diff" not in ready
    print(json.dumps(ready))
    assert not ready["deployed"] and not ready["removal_authorized"]
    mixed = _scan(tmp_path / "mixed", "mixed")
    follow["latest"] = mixed.pop("latest")
    mixed.pop("evaluated_at")
    follow["scan"] = mixed
    result = api.cleanup(**args, include_diff=True)
    assert [row["upgrade"] for row in result["copies"]] == ["verified", "needed"]
    assert result["guard"] == "retain" and "diff" not in result
    print(json.dumps(result))


def test_walkthrough(review, tmp_path):
    import shutil
    from tests.test_protection_advice import snapshot

    selected = review["selected"]
    original = snapshot(selected["risk_report"])
    pending = api.decision(**review)
    declined = api.decision(**review, decline=decline(review))
    copied = dict(selected, risk_report=shutil.copytree(selected["risk_report"], tmp_path / "new-report"),
                  risk_scope=shutil.copyfile(selected["risk_scope"], tmp_path / "new-scope.json"))
    fresh = refresh_report(dict(review, selected=copied))
    renewed = api.revisit(**fresh, previous=pair(declined))
    states = [item["decision"] for item in (pending, declined, renewed)]
    assert states == ["pending", "declined", "pending"]
    assert all(item["risk"] == "open" and not item["approved"] for item in (pending, declined, renewed))
    assert snapshot(selected["risk_report"]) == original
    print(json.dumps(dict(decisions=states, risk="open", next_check=renewed["next_check"])))


def test_failed_regression(review):
    from datetime import datetime, timezone

    selected = review["selected"]
    results = dict(selected["results"])
    row = json.loads(results["after_regression"][0])
    results["after_regression"] = pair(dict(row, regression="failed", reason="oversize_forwarded"))
    for ref in (selected["component_ref"], "unrelated"):
        inputs = dict(selected, results=results, component_ref=ref)
        view = api.summary(**dict(review, selected=inputs), evaluated_at=datetime.now(timezone.utc),
                           current_request=review["request_sha256"], include_diff=True)
        assert view == dict(state="pending", next_check="verify_current_evidence", risk="open", approved=False)


def test_failed_cleanup(clean):
    follow = _linked_inputs(clean["review_inputs"])
    packet = follow["evidence"]["packet"]
    row = json.loads(packet[0])
    unrelated = pair(dict(row, installation=dict(row["installation"], project_number=2)))
    for selected, scan in ((packet, dict(clean, receipt_sha256="b" * 64)), (unrelated, clean)):
        result = api.cleanup(packet=selected, follow=follow, rescan=scan, include_diff=True)
        assert result == dict(guard="retain", risk="open", deployed=False, removal_authorized=False,
                              next_check="verify_cleanup_evidence")
