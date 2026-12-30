"""Offline read-only GitLab MR lookup. Has no authority to send or modify state."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_PER_PAGE = 100
_MAX_PAGES = 5


def _is_pos_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _is_nonempty_str(value: Any) -> bool:
    return type(value) is str and bool(value)


def _valid_inputs(
    project_id: Any,
    source_branch: Any,
    target_branch: Any,
    candidate_sha: Any,
) -> bool:
    return (
        _is_pos_int(project_id)
        and _is_nonempty_str(source_branch)
        and _is_nonempty_str(target_branch)
        and source_branch != target_branch
        and type(candidate_sha) is str
        and _SHA_RE.fullmatch(candidate_sha) is not None
        and candidate_sha != "0" * 40
    )


def _valid_row(
    row: Any,
    project_id: int,
    source_branch: str,
    target_branch: str,
    candidate_sha: str,
) -> int | None:
    if type(row) is not dict:
        return None
    if "project_id" in row and (not _is_pos_int(row["project_id"]) or row["project_id"] != project_id):
        return None
    iid = row.get("iid")
    src_pid = row.get("source_project_id")
    tgt_pid = row.get("target_project_id")
    if not (
        _is_pos_int(iid)
        and _is_pos_int(src_pid)
        and _is_pos_int(tgt_pid)
        and src_pid == project_id
        and tgt_pid == project_id
    ):
        return None
    if (
        type(row.get("source_branch")) is not str
        or row.get("source_branch") != source_branch
        or type(row.get("target_branch")) is not str
        or row.get("target_branch") != target_branch
        or type(row.get("sha")) is not str
        or row.get("sha") != candidate_sha
        or row.get("draft") is not True
        or type(row.get("state")) is not str
        or row.get("state") != "opened"
    ):
        return None
    return iid


def lookup_draft(
    get_page: Callable[[str, dict[str, Any]], Any],
    *,
    project_id: int,
    source_branch: str,
    target_branch: str,
    candidate_sha: str,
) -> int | bool | None:
    """Return unique Draft MR iid, False for verified empty, or None if uncertain.

    Read-only lookup; grants no authority to send or perform side effects.
    """
    if not _valid_inputs(project_id, source_branch, target_branch, candidate_sha):
        return None
    if not callable(get_page):
        return None
    path = f"/projects/{project_id}/merge_requests"
    seen_iids: set[int] = set()
    page = 1
    while page <= _MAX_PAGES:
        params = {
            "scope": "all",
            "state": "all",
            "source_branch": source_branch,
            "page": page,
            "per_page": _PER_PAGE,
        }
        try:
            result = get_page(path, params)
        except Exception:
            return None
        if type(result) is not tuple or len(result) != 3:
            return None
        status, rows, next_page = result
        if type(status) is not int or status != 200:
            return None
        if type(rows) is not list or len(rows) > _PER_PAGE:
            return None
        for row in rows:
            iid = _valid_row(row, project_id, source_branch, target_branch, candidate_sha)
            if iid is None or iid in seen_iids:
                return None
            seen_iids.add(iid)
        if type(next_page) is not str:
            return None
        if next_page == "":
            if not seen_iids:
                return False
            return next(iter(seen_iids)) if len(seen_iids) == 1 else None
        if page >= _MAX_PAGES or next_page != str(page + 1):
            return None
        page += 1
    return None


def lookup_for_request(
    identity: tuple[str, str, str],
    *,
    approved_identity: tuple[str, str, str],
    ledger,
    get_page: Callable[[str, dict[str, Any]], Any],
    project_id: int,
    source_branch: str,
    target_branch: str,
) -> bool | None:
    """Adapt a read-only MR lookup to request_draft for one approved host context.

    The host independently binds the instance, project, branch pair and identity.
    A matching list entry prevents creation but cannot confirm a reservation.
    """
    from scripts.gitlab_ledger import DraftLedger

    for key in (identity, approved_identity):
        if type(key) is not tuple or len(key) != 3 or not all(type(pin) is str for pin in key):
            return None
    if identity != approved_identity or not _valid_inputs(project_id, source_branch, target_branch, identity[1]):
        return None
    if type(ledger) is not DraftLedger or ledger.project_id != project_id:
        return None

    # The ledger validates all three pins. Never turn a pending reservation
    # or unavailable storage into permission to send after an empty page.
    history = ledger.lookup(identity)
    if history is not False:
        return history
    iid = lookup_draft(get_page, project_id=project_id, source_branch=source_branch,
                       target_branch=target_branch, candidate_sha=identity[1])
    if iid is False:
        return False
    return True if _is_pos_int(iid) else None
