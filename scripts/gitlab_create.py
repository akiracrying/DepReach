"""Optional GitLab draft handoff. The trusted host supplies all observations and transport."""
from dataclasses import dataclass
import re
from typing import Callable

from scripts.gitlab_ledger import CreationRecord, DraftLedger
from scripts.gitlab_lookup import _decode_response, _valid_inputs, _valid_row


_REVIEW_INTRO = (
    "This draft proposes a dependency update to address a reported vulnerability. "
    "Human review is required.\n\n"
)
_DESCRIPTION = (
    _REVIEW_INTRO
    + "Compare baseline and candidate test results for regressions. Check parent constraints and "
    "verify the rescan covers every affected installation, including direct and transitive copies. "
    "Confirm compatibility and assess any remaining risk before approval."
)
_REVIEW_CHECKS = {
    "npm-lock": (
        "Verify installed copies for both direct and nested dependencies.",
        "Confirm parent constraints and lockfile scope are respected.",
    ),
    "python-pin": (
        "Check the exact pinned version and runtime compatibility.",
        "Check other installed copies for conflicts.",
    ),
    "python-hash-pin": (
        "Confirm the trusted wheel origin and approved SHA-256 hash.",
        "Check that the exact pinned version matches the approved pin.",
    ),
}


@dataclass(frozen=True, slots=True)
class DraftApproval:
    instance: str
    project_id: int
    source_branch: str
    target_branch: str
    identity: tuple[str, str, str]  # base, candidate, approved receipt


@dataclass(frozen=True, slots=True)
class CurrentRefs:
    approval: DraftApproval
    authorized: bool
    source_sha: str
    target_sha: str


def _branch(name):
    """Use a conservative subset of short branch names in the request body."""
    return (len(name) <= 255 and not name.startswith(("-", "refs/")) and ".." not in name
            and all(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9._-]*", part)
                    and not part.endswith((".", ".lock")) for part in name.split("/")))


def _matches(record, approved):
    # Reject bool/int aliases and non-string values before comparing host evidence.
    return (type(record.instance) is str and record.instance == approved.instance
            and type(record.project_id) is int and record.project_id == approved.project_id
            and type(record.source_branch) is str and record.source_branch == approved.source_branch
            and type(record.target_branch) is str and record.target_branch == approved.target_branch
            and type(record.identity) is tuple and len(record.identity) == 3
            and all(type(value) is str for value in record.identity) and record.identity == approved.identity)


def _current(state, approved):
    return (type(state) is CurrentRefs and state.authorized is True
            and type(state.approval) is DraftApproval and _matches(state.approval, approved)
            and type(state.source_sha) is str and state.source_sha == approved.identity[1]
            and type(state.target_sha) is str and state.target_sha == approved.identity[0])


def decode_creation(status: int, headers: list | tuple, body: bytes) -> tuple[int, dict] | None:
    """Decode one synthetic or host-authenticated reply. Only request_once can bind it to a reservation."""
    if type(status) is not int or status != 201:
        return None
    decoded = _decode_response(headers, body)
    if decoded is None:
        return None
    fields, row = decoded
    pagination = {"x-page", "x-next-page", "x-prev-page", "x-per-page", "x-total", "x-total-pages"}
    if type(row) is not dict or pagination.intersection(fields):
        return None
    scope = (row.get("source_project_id"), row.get("source_branch"), row.get("target_branch"), row.get("sha"))
    if not _valid_inputs(*scope) or _valid_row(row, *scope) is None:
        return None
    return status, row


def _iid(row, approved):
    if type(row) is not dict:
        return None
    if "project_id" in row and (type(row["project_id"]) is not int or row["project_id"] != approved.project_id):
        return None
    return _valid_row(row, approved.project_id, approved.source_branch, approved.target_branch, approved.identity[1])


def _confirmed(reply, approved, observe):
    if type(reply) is not tuple or len(reply) != 2 or type(reply[0]) is not int or reply[0] != 201:
        return False
    iid = _iid(reply[1], approved)
    if iid is None:
        return False
    # A response cannot authenticate itself. The host independently correlates this attempt.
    evidence = observe()
    if type(evidence) is not tuple or len(evidence) != 2:
        return False
    creation, row = evidence
    return (type(creation) is CreationRecord and _matches(creation, approved)
            and type(creation.iid) is int and creation.iid == iid and _iid(row, approved) == iid)


def request_once(identity, *, ledger: DraftLedger, instance: str, approved: DraftApproval,
                 current: Callable[[], CurrentRefs | None],
                 create: Callable[[str, str, dict[str, str]], tuple[int, dict] | None],
                 observe: Callable[[], tuple[CreationRecord, dict] | None],
                 include_description: bool = False, review_kind: str | None = None) -> bool | None:
    """Reserve one approved handoff. Only a trusted host can authenticate the callbacks.

    Bind this function as request_draft's request_once after a read-only lookup.
    The host must disable transport retries and use one protected ledger per instance.
    The optional fixed review instructions do not change the approval or reservation.
    """
    if type(include_description) is not bool:
        return None
    description = _DESCRIPTION if include_description else None
    if review_kind is not None:
        if not include_description or type(review_kind) is not str or review_kind not in _REVIEW_CHECKS:
            return None
        checks = (*_REVIEW_CHECKS[review_kind], "Compare baseline and candidate tests and rescan before approval.")
        description = _REVIEW_INTRO + "### Review this update\n" + "\n".join("- [ ] " + item for item in checks)
    if type(ledger) is not DraftLedger or type(approved) is not DraftApproval or type(instance) is not str:
        return None
    host = re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*(?::([1-9][0-9]{0,4}))?", instance)
    if (not host or int(host[1] or "0") > 65535 or type(approved.instance) is not str
            or instance != approved.instance or type(approved.project_id) is not int
            or ledger.project_id != approved.project_id):
        return None
    try:
        if ledger._key(identity) != ledger._key(approved.identity):
            return None
    except ValueError:
        return None
    source, target = approved.source_branch, approved.target_branch
    if (not _valid_inputs(approved.project_id, source, target, identity[1])
            or not _branch(source) or not _branch(target) or not all(map(callable, (current, create, observe)))):
        return None

    def deliver(key):
        if key != approved.identity or not _current(current(), approved):
            return None
        fields = {"source_branch": source, "target_branch": target, "title": "Draft: Update dependencies with DepReach"}
        if description is not None:
            fields["description"] = description
        try:
            reply = create(instance, f"/projects/{approved.project_id}/merge_requests", fields)
            confirmed = _confirmed(reply, approved, observe)
        finally:
            # Even a timeout can follow a write. Never retry or clear the reservation here.
            still_authorized = _current(current(), approved)
        return True if confirmed and still_authorized else None

    return ledger.request_once(identity, deliver)
