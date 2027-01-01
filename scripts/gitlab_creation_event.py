"""Correlate an authenticated GitLab open event with one trusted reservation audit."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import re

from scripts import gitlab_create, gitlab_lookup, gitlab_observe
from scripts.gitlab_ledger import CreationRecord


@dataclass(frozen=True, slots=True)
class ReservationAudit:
    """Independent host evidence linking a reserved attempt to the exact event bytes."""

    attempt_id: str
    approval: gitlab_create.DraftApproval
    actor_id: int
    iid: int
    event_sha256: str
    reserved_at: int
    expires_at: int


def _created(value):
    if type(value) is not str or len(value) > 40:
        return None
    if re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC", value):
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
    if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)", value):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    return None


def creation_record(*, instance: str, approved: gitlab_create.DraftApproval, actor_id: int,
                    attempt_id: str, now: int, event: bytes,
                    correlations: tuple[ReservationAudit, ...]) -> CreationRecord | None:
    """The host authenticates the event origin and complete audit set separately."""
    try:
        if type(correlations) is not tuple or len(correlations) != 1:
            return None
        audit, = correlations
        if (type(audit) is not ReservationAudit or type(audit.approval) is not gitlab_create.DraftApproval
                or type(attempt_id) is not str or not re.fullmatch("[A-Za-z0-9_-]{1,128}", attempt_id)
                or type(audit.attempt_id) is not str or audit.attempt_id != attempt_id
                or type(actor_id) is not int or not 0 < actor_id < 2**63
                or type(audit.actor_id) is not int or audit.actor_id != actor_id
                or any(type(t) is not int for t in (audit.reserved_at, now, audit.expires_at))
                or not 0 < audit.reserved_at <= now < audit.expires_at < 2**63):
            return None
        proof = audit.approval
        record = CreationRecord(proof.instance, proof.project_id, proof.identity,
                                proof.source_branch, proof.target_branch, audit.iid)
        if not gitlab_observe._bound(instance, approved, record):
            return None
        decoded = gitlab_lookup._decode_response((), event)
        if (decoded is None or type(audit.event_sha256) is not str
                or sha256(event).hexdigest() != audit.event_sha256):
            return None
        payload = decoded[1]
        attrs = payload["object_attributes"]
        created = _created(attrs["created_at"])
        if (payload["object_kind"] != "merge_request" or payload.get("event_type", "merge_request") != "merge_request"
                or attrs["action"] != "open" or attrs.get("work_in_progress", True) is not True
                or created is None or not audit.reserved_at <= created.timestamp() <= now
                or ("updated_at" in attrs and _created(attrs["updated_at"]) != created)):
            return None
        for actual, expected in ((payload["project"]["id"], proof.project_id),
                                 (payload["user"]["id"], actor_id), (attrs["author_id"], actor_id)):
            if type(actual) is not int or actual != expected:
                return None
        for side in ("source", "target"):
            if side in attrs:
                project = attrs[side]
                if (type(project) is not dict or type(project.get("id")) is not int
                        or project["id"] != proof.project_id):
                    return None
        # The webhook carries the candidate in last_commit, unlike the GET response.
        candidate = attrs["last_commit"]["id"]
        if "sha" in attrs and attrs["sha"] != candidate:
            return None
        if gitlab_create._iid(dict(attrs, sha=candidate), approved) == record.iid:
            return record
    except (KeyError, TypeError, ValueError, OverflowError, OSError, RecursionError):
        return None
    return None
