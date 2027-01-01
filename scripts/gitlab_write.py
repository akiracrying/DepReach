"""Single-attempt GitLab draft POST for a trusted host with independent evidence."""

from __future__ import annotations

import json
import re
from contextlib import closing
from http.client import HTTPSConnection
from typing import Callable

from scripts import gitlab_create, gitlab_lookup, gitlab_read
from scripts.gitlab_ledger import CreationRecord, DraftLedger


def _creation(stream):
    """Preserve raw header pairs and require an exact length followed by EOF."""
    status = stream.readline(513)
    if len(status) > 512 or not re.fullmatch(rb"HTTP/1\.1 201 [ -~]*\r\n", status):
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
    return gitlab_create.decode_creation(201, headers, body)


def request_once(identity: tuple[str, str, str], *, ledger: DraftLedger, instance: str,
                 approved: gitlab_create.DraftApproval,
                 current: Callable[[], gitlab_create.CurrentRefs | None],
                 connect: Callable[[], HTTPSConnection],
                 observe: Callable[[], tuple[CreationRecord, dict] | None],
                 include_description: bool = False, review_kind: str | None = None) -> bool | None:
    """Bind the existing reservation and confirmation protocol to one dedicated TLS connection."""
    try:
        if (type(approved) is not gitlab_create.DraftApproval or type(ledger) is not DraftLedger
                or type(instance) is not str or type(approved.instance) is not str or instance != approved.instance
                or type(ledger.project_id) is not int or ledger.project_id != approved.project_id
                or ledger._key(identity) != ledger._key(approved.identity)
                or not all(map(callable, (current, connect, observe)))):
            return None
        scope = gitlab_read.LookupScope(instance, approved.project_id, approved.source_branch,
                                       approved.target_branch, identity[1])
        if not gitlab_read._valid(scope) or not gitlab_create._current(current(), approved):
            return None

        def create(host, path, fields):
            if host != instance or path != f"/projects/{scope.project_id}/merge_requests":
                return None
            body = json.dumps(fields, separators=(",", ":")).encode("utf-8")
            headers = {"Accept": "application/json", "Content-Type": "application/json",
                       "Accept-Encoding": "identity", "Connection": "close"}
            with closing(connect()) as connection:
                sock = gitlab_read._socket(connection, instance)
                if sock is None:
                    return None
                connection.auto_open = False
                if (not gitlab_create._current(current(), approved) or ledger.project_id != scope.project_id
                        or gitlab_read._socket(connection, instance) is not sock):
                    return None
                connection.request("POST", "/api/v4" + path, body=body, headers=headers)
                if connection.sock is not sock:
                    return None
                with sock.makefile("rb") as stream:
                    return _creation(stream)

        return gitlab_create.request_once(
            identity, ledger=ledger, instance=instance, approved=approved, current=current,
            create=create, observe=observe, include_description=include_description, review_kind=review_kind,
        )
    except Exception:
        # Never surface host exceptions, headers or authentication material.
        return None
