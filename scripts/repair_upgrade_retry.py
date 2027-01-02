"""Read-only comparison of one failed adaptation and a separate host-authorized retry."""
from scripts import repair_upgrade_planner as planner, repair_upgrade_review as review
from scripts.protection_checks import _authenticated
from scripts.temporary_protection import _require


def _attempt(job, options, selection, destination):
    row, args = planner._selected(job, options, selection)
    return planner._verify(row, args, destination)


def compare(first, failure, retry):
    """The host authenticates the failed outcome and independently authorizes the retry."""
    try:
        job, again = first["job"], retry["job"]
        _require(job["attempt_id"] != again["attempt_id"] and job["project_id"] == again["project_id"])
        old = _attempt(**first)
        new = _attempt(again, retry["options"], retry["selection"], retry["checks"]["destination"])
        _require(old["adapted_sha256"] != new["adapted_sha256"])
        for key in ("revision", "baseline_sha256", "failed_sha256", "source_sha256", "purl", "target_purl",
                    "summary_sha256", "proposal_sha256", "verification_sha256"):
            _require(old["evidence"][key] == new["evidence"][key])
        expected = dict(schema="depreach.upgrade-failed.v1", project_id=job["project_id"],
                        attempt_id=job["attempt_id"], selection_sha256=first["selection"][1],
                        candidate_sha256=old["adapted_sha256"], status="failed")
        _require(_authenticated(failure) == expected)
        current = review.compare(**retry)
        _require(current["candidate_sha256"] == new["adapted_sha256"])
        return dict(first="failed", retry=current, retries_remaining=0)
    except Exception:
        pass
    raise ValueError("Retry comparison withheld")


_ACTIONS = {
    "source_changed": "Capture a new source snapshot and repeat the dependency-only check.",
    "invalid_approval": "Ask the owner to verify the exact rule and catalog for this attempt.",
    "missing_evidence": "Obtain the missing authenticated runner or scan evidence.",
    "test_failed": "Review the failing test before requesting a separate retry from the host.",
}


def guidance(reason, retries_used):
    """The trusted host supplies the classified blocker and consumed retry count."""
    _require(type(reason) is str and reason in _ACTIONS)
    _require(type(retries_used) is int and retries_used in (0, 1))
    exhausted = retries_used == 1
    action = _ACTIONS[reason]
    if exhausted:
        action = "Escalate to manual review. The single retry is exhausted."
    return dict(reason=reason, next_action=action, retries_remaining=1 - retries_used,
                state="exhausted" if exhausted else "host_review" if reason == "test_failed" else "repair_inputs",
                risk="open")


def blocked(job, option, record):
    """Allow missing approvals or drift only with an authenticated host blocker."""
    import re
    from scripts.protection_checks import _digest
    from scripts.temporary_protection import _local, _read

    try:
        row = _authenticated(record)
        family = option["family"]
        _require(family in ("call", "keyword"))
        for key in ("project_id", "attempt_id"):
            _require(re.fullmatch("[a-zA-Z0-9_-]{1,128}", job[key]))
        _require(re.fullmatch("[0-9a-f]{40}(?:[0-9a-f]{24})?", job["revision"]) and job["revision"].strip("0"))
        failure = _authenticated((_read(_local(option["failure"]), 8192), option["failure_sha256"]))
        schema = "keyword" if family == "keyword" else "rename"
        _require(failure["schema"] == f"depreach.{schema}-failure.v1" and failure["revision"] == job["revision"]
                 and failure["diagnosis"] == "after_failed" and failure["rule_sha256"] == option["rule_sha256"])
        if family == "keyword":
            _require(all(failure[k] == job[k] for k in ("project_id", "attempt_id")))
        summary = _digest(_read(_local(job["run"]) / "summary.json", 8 << 20))
        _require(summary == failure["summary_sha256"])
        result = guidance(row["reason"], row["retries_used"])
        expected = dict(schema="depreach.upgrade-blocker.v1", project_id=job["project_id"],
                        attempt_id=job["attempt_id"], revision=job["revision"], family=family,
                        failure_sha256=option["failure_sha256"], summary_sha256=summary,
                        reason=row["reason"], retries_used=row["retries_used"])
        _require(row == expected)
        return dict(result, family=family, evidence=record[1][:16])
    except Exception:
        pass
    raise ValueError("Blocked review withheld")
