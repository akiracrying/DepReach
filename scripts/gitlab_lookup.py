"""Offline read-only GitLab MR lookup. Has no authority to send or modify state."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_PER_PAGE = 100
_MAX_PAGES = 5
_MAX_BODY = 1 << 20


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


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _decode_response(headers, body):
    """Bound and decode a complete host response without collapsing ambiguous evidence."""
    if (type(body) is not bytes or not 0 < len(body) <= _MAX_BODY
            or type(headers) not in (list, tuple) or len(headers) > 64):
        return None
    fields = {}
    remaining = 16 * 1024
    for pair in headers:
        if type(pair) not in (list, tuple) or len(pair) != 2:
            return None
        name, value = pair
        if type(name) is not str or type(value) is not str:
            return None
        remaining -= len(name) + len(value)
        if (remaining < 0 or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                or not re.fullmatch(r"[ -~]*", value) or name.lower() in fields):
            return None
        fields[name.lower()] = value

    if (fields.get("content-length", str(len(body))) != str(len(body))
            or fields.get("content-encoding", "identity").lower() != "identity"
            or {"link", "content-range", "transfer-encoding", "x-next-cursor"} & fields.keys()):
        return None
    if "content-type" in fields and not re.fullmatch(
            r'application/json(?: *; *charset=(?:utf-8|"utf-8"))?', fields["content-type"].lower()):
        return None
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields)
        # Reject non-finite numbers and isolated surrogate escapes even in unused fields.
        json.dumps(data, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError, OverflowError):
        return None
    return fields, data


def decode_page(status: int, headers: list | tuple, body: bytes, *, page: int) -> tuple[int, list, str] | None:
    """Decode one complete, uncompressed host response for the requested page, or return None.

    Only an explicitly empty X-Next-Page ends a lookup. Keep the original
    header pairs intact. The host authenticates the request and response.
    """
    if type(status) is not int or status != 200 or not _is_pos_int(page) or page > _MAX_PAGES:
        return None
    decoded = _decode_response(headers, body)
    if decoded is None:
        return None
    fields, rows = decoded
    if type(rows) is not list or len(rows) > _PER_PAGE or any(type(row) is not dict for row in rows):
        return None
    next_page = fields.get("x-next-page")
    previous = "" if page == 1 else str(page - 1)
    if (fields.get("x-page") != str(page) or next_page not in ("", str(page + 1))
            or (next_page and page == _MAX_PAGES)
            or fields.get("x-per-page", str(_PER_PAGE)) != str(_PER_PAGE)
            or fields.get("x-prev-page", previous) != previous):
        return None
    if next_page and not rows:
        return None
    # Totals are optional. If supplied, they must agree with the requested
    # offset, the returned rows and whether another page was advertised.
    pages = fields.get("x-total-pages")
    if "x-total" in fields:
        total = fields["x-total"]
        if not re.fullmatch(r"0|[1-9][0-9]{0,2}", total):
            return None
        count = int(total)
        expected = max(1, (count + _PER_PAGE - 1) // _PER_PAGE)
        if len(rows) != min(_PER_PAGE, count - (page - 1) * _PER_PAGE):
            return None
        if pages is not None and pages != str(expected):
            return None
        pages = str(expected)
    if pages is not None and (not re.fullmatch(r"[1-9]", pages) or not page <= int(pages) <= _MAX_PAGES
                              or bool(next_page) != (page < int(pages))):
        return None
    return status, rows, next_page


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
