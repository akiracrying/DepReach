"""Independent, read-only observation of one authenticated GitLab creation record."""

from __future__ import annotations

import re
from contextlib import closing
from http.client import HTTPSConnection
from typing import Callable

from scripts import gitlab_create, gitlab_lookup, gitlab_read
from scripts.gitlab_ledger import CreationRecord


def _read_draft(stream):
    """Bound a single HTTP/1.1 object without collapsing duplicate header fields."""
    status = stream.readline(513)
    if len(status) > 512 or not re.fullmatch(rb"HTTP/1\.1 200 [ -~]*\r\n", status):
        return None
    headers = []
    remaining = 16 * 1024
    length = None
    while True:
        line = stream.readline(remaining + 1)
        remaining -= len(line)
        if remaining < 0 or not line.endswith(b"\r\n"):
            return None
        if line == b"\r\n":
            break
        name, sep, value = line[:-2].decode("ascii").partition(":")
        if not sep or len(headers) >= 64 or name.lower() in {"transfer-encoding", "trailer", "location"}:
            return None
        value = value.lstrip(" ")
        headers.append((name, value))
        if name.lower() == "content-length":
            if length is not None or not re.fullmatch("[1-9][0-9]{0,6}", value):
                return None
            length = int(value)
    if length is None or length > gitlab_lookup._MAX_BODY:
        return None
    body = stream.read(length)
    if type(body) is not bytes or len(body) != length or stream.read(1) != b"":
        return None
    decoded = gitlab_lookup._decode_response(headers, body)
    if decoded is None:
        return None
    fields, row = decoded
    if {"x-page", "x-next-page", "x-prev-page", "x-per-page", "x-total", "x-total-pages"} & fields.keys():
        return None
    return row


def _bound(instance, approved, creation):
    if (type(approved) is not gitlab_create.DraftApproval or type(creation) is not CreationRecord
            or type(instance) is not str or type(approved.instance) is not str or instance != approved.instance
            or type(creation.iid) is not int or not 0 < creation.iid < 2**63
            or not gitlab_create._matches(approved, approved) or not gitlab_create._matches(creation, approved)):
        return False
    base, candidate, receipt = approved.identity
    scope = gitlab_read.LookupScope(instance, approved.project_id, approved.source_branch,
                                   approved.target_branch, candidate)
    return (gitlab_read._valid(scope) and gitlab_create._branch(scope.source_branch)
            and gitlab_create._branch(scope.target_branch) and base != candidate
            and re.fullmatch("[0-9a-f]{40}", base) and base != "0" * 40
            and re.fullmatch("[0-9a-f]{64}", receipt) and receipt != "0" * 64)


def observe_draft(*, instance: str, approved: gitlab_create.DraftApproval, creation: CreationRecord,
                  current: Callable[[], gitlab_create.CurrentRefs | None],
                  connect: Callable[[], HTTPSConnection]) -> tuple[CreationRecord, dict] | None:
    """The host authenticates creation independently of both the POST and this GET."""
    try:
        if (not _bound(instance, approved, creation) or not callable(connect)
                or not gitlab_create._current(current(), approved)):
            return None
        path = f"/api/v4/projects/{approved.project_id}/merge_requests/{creation.iid}"
        with closing(connect()) as connection:
            if not gitlab_create._current(current(), approved):
                return None
            sock = gitlab_read._socket(connection, instance)
            if sock is None:
                return None
            connection.auto_open = False
            connection.request("GET", path, headers={
                "Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close",
            })
            if connection.sock is not sock:
                return None
            with sock.makefile("rb") as stream:
                row = _read_draft(stream)
        if (gitlab_create._iid(row, approved) != creation.iid
                or not gitlab_create._current(current(), approved)):
            return None
        # Drop arbitrary server text, links and unrelated metadata.
        keys = ("iid", "source_project_id", "target_project_id", "source_branch",
                "target_branch", "sha", "draft", "state")
        return creation, {key: row[key] for key in keys}
    except Exception:
        return None
