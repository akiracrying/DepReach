"""Local operator decisions for one independently verified temporary protection."""
from scripts import protection_proposal as proposal
from scripts.protection_checks import _authenticated
from scripts.temporary_protection import _require


def inspect(*, selected, request_sha256, packet):
    """The host supplies an immutable selection and two independent review pins."""
    params = {k: v for k, v in selected.items() if k != "results"}
    request = proposal.approval_request(**params)
    _require(type(request_sha256) is str and proposal._pin(request) == request_sha256)
    current = proposal.checked(**selected)["packet"]
    # JSON fingerprints distinguish project number 1 from true and 1.0.
    _require(proposal._pin(_authenticated(packet)) == proposal._pin(current))
    return dict(installation=current["installation"], advisory=current["advisory"],
                request_sha256=request_sha256, packet_sha256=packet[1], risk="open",
                review_by=current["review_by"], approved=False)


def summary(*, evaluated_at, current_request, include_diff=False, **review):
    """Use a host UTC clock and the current independently selected request digest."""
    from datetime import datetime, timezone
    from scripts.protection_followup import _packet, _pin
    from scripts.temporary_protection import _date

    _require(type(include_diff) is bool)
    base = dict(risk="open", approved=False)
    try:
        _require(type(evaluated_at) is datetime and evaluated_at.tzinfo is timezone.utc)
        packet = _packet(review["packet"])
        if _pin(current_request) != _pin(review["request_sha256"]):
            return dict(base, state="superseded", next_check="review_current_selection")
        if evaluated_at.date() > _date(packet["review_by"]):
            return dict(base, state="expired", next_check="renew_policy")
        view = inspect(**review)
        if include_diff:
            params = {k: v for k, v in review["selected"].items() if k != "results"}
            view["diff"] = proposal.candidate(**params, include_diff=True)["diff"]
        return dict(view, state="ready", next_check="independent_review")
    except Exception:
        return dict(base, state="pending", next_check="verify_current_evidence")


def compare(*, response, **review):
    """Compare a separate recorded suggestion without changing the approved inputs."""
    from scripts.protection_advice import _choice

    inspect(**review)
    selected = review["selected"]
    args = {k: v for k, v in selected.items() if k not in ("results", "recorded")}
    deterministic = proposal.candidate(**args, recorded=b'{"choice":"limit_bytes"}')
    try:
        choice = _choice(response)
    except Exception:
        reason = "rejected"
    else:
        if choice == "abstain":
            reason = "abstained"
        else:
            _require(proposal.candidate(**args, recorded=response) == deterministic)
            reason = "duplicates_host_rule"
    return dict(rule="limit_bytes", recorded=reason, changed=False, risk="open")


def decision(*, decline=None, **review):
    """The host authenticates the current reviewer's optional decline pair."""
    view = inspect(**review)
    if decline is None:
        return dict(view, decision="pending", next_check="independent_review")
    note = _authenticated(decline)
    _require(note.keys() == {"request_sha256", "packet_sha256", "reason"}
             and all(view[k] == note[k] for k in ("request_sha256", "packet_sha256"))
             and note["reason"] in ("scope_mismatch", "behavior_change", "insufficient_tests"))
    return dict(view, decision="declined", reason=note["reason"], next_check="revise_proposal")


def revisit(*, previous, **review):
    """Keep the authenticated historical decision separate from current evidence."""
    from scripts.protection_followup import _pin

    prior = _authenticated(previous)
    _require(prior["decision"] in ("pending", "declined") and prior["approved"] is False
             and prior["risk"] == "open")
    pins = ("request_sha256", "packet_sha256")
    for key in pins:
        _pin(prior[key])
    try:
        current = inspect(**review)
    except Exception:
        return dict(risk="open", approved=False, decision="pending", next_check="refresh_report_and_checks")
    if all(prior[k] == current[k] for k in pins):
        return dict(current, decision=prior["decision"],
                    next_check="revise_proposal" if prior["decision"] == "declined" else "independent_review")
    return dict(current, decision="pending", next_check="independent_review", supersedes=previous[1])


def cleanup(*, packet, follow, rescan, include_diff=False):
    """Use the archived forward packet and fresh inverse evidence after upgrade."""
    from scripts import protection_cleanup_preview, protection_followup

    _require(type(include_diff) is bool)
    retained = dict(guard="retain", risk="open", deployed=False, removal_authorized=False)
    try:
        _require(follow["evidence"]["packet"] == packet and "inverse" not in follow)
        view = protection_followup.follow_up(**follow)
        if view["next_check"] != "verify_inverse_and_regression":
            return dict(retained, next_check=view["next_check"], copies=view["copies"])
        inverse = rescan["review_inputs"]
        _require((inverse["forward_packet"], inverse["forward_sha256"]) == packet
                 and inverse["snapshot"] == rescan["advisories"])
        view = protection_followup.follow_up(**follow, inverse=inverse)
        _require(view["next_check"] == "request_removal_approval")
        local = protection_cleanup_preview.preview(**rescan)
        _require(local["approval"] == "outstanding")
        return dict(retained, copies=view["copies"], next_check=view["next_check"],
                    **({"diff": local["diff"]} if include_diff else {}))
    except Exception:
        return dict(retained, next_check="verify_cleanup_evidence")
