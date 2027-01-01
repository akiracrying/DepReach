"""Opt-in, single-use HTTPS transport for an independently scoped GitLab draft lookup."""

from __future__ import annotations

import re
import ssl
from contextlib import closing
from http.client import HTTPSConnection
from typing import Callable, NamedTuple
from urllib.parse import quote, urlencode

from scripts import gitlab_create, gitlab_lookup
from scripts.gitlab_ledger import DraftLedger


class LookupScope(NamedTuple):
    """Trusted host pins. The instance is a lowercase DNS name with an optional port."""

    instance: str
    project_id: int
    source_branch: str
    target_branch: str
    candidate_sha: str


def _valid(scope):
    if (type(scope) is not LookupScope or type(scope.instance) is not str
            or not gitlab_lookup._valid_inputs(*scope[1:]) or scope.project_id >= 2**63):
        return False
    host, sep, port = scope.instance.partition(":")
    if len(host) > 253 or (sep and (not re.fullmatch("[1-9][0-9]{0,4}", port) or int(port) > 65535)):
        return False
    if not all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")):
        return False
    for name in (scope.source_branch, scope.target_branch):
        if (len(name) > 255 or len(name.encode("utf-8")) > 255 or not name.isprintable()
                or name.startswith(("-", "refs/")) or name == "@" or ".." in name or "@{" in name
                or any(c in name for c in " ~^:?*[\\")
                or any(not part or part.startswith(".") or part.endswith((".", ".lock")) for part in name.split("/"))):
            return False
    return True


def _confirmed(scope, current):
    actual = current()
    return _valid(actual) and actual == scope


def _socket(connection, instance):
    if not isinstance(connection, HTTPSConnection) or getattr(connection, "_tunnel_host", None):
        return None
    host, _, port = instance.partition(":")
    sock = connection.sock
    if (connection.host != host or connection.port != int(port or "443") or connection.debuglevel
            or not isinstance(sock, ssl.SSLSocket) or sock.server_hostname != host
            or not sock.context.check_hostname or sock.context.verify_mode != ssl.CERT_REQUIRED
            or sock.selected_alpn_protocol() not in (None, "http/1.1")
            or not 0 < sock.gettimeout() <= 60):
        return None
    return sock


def _page(stream):
    # Read a single HTTP/1.1 response with strict wire limits. High-level clients
    # can merge duplicate fields or hide trailing bytes beyond Content-Length.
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
    # Connection: close is deliberate. A JSON prefix alone is insufficient.
    body = stream.read(length)
    if type(body) is not bytes or len(body) != length or stream.read(1) != b"":
        return None
    return gitlab_lookup.decode_page(200, headers, body, page=1)


def lookup_draft(scope: LookupScope, *, connect: Callable[[], HTTPSConnection],
                 current: Callable[[], LookupScope | None]) -> int | bool | None:
    """Return one draft iid, False for a verified empty list, or None for any uncertainty.

    The host supplies a dedicated, authenticated, already connected HTTPS client
    and independently checks the authorized scope. See docs/GITLAB_READ.md.
    """
    try:
        if not _valid(scope) or not callable(connect) or not callable(current):
            return None
        path = f"/projects/{scope.project_id}/merge_requests"
        params = dict(scope="all", state="all", source_branch=scope.source_branch,
                      page=1, per_page=gitlab_lookup._PER_PAGE)

        def get_page(requested, query):
            if (requested != path or query != params or type(query["page"]) is not int
                    or type(query["per_page"]) is not int or not _confirmed(scope, current)):
                return None
            url = "/api/v4" + path + "?" + urlencode(params, quote_via=quote, safe="")
            with closing(connect()) as connection:
                if not _confirmed(scope, current):
                    return None
                sock = _socket(connection, scope.instance)
                if sock is None:
                    return None
                connection.auto_open = False
                connection.request("GET", url, headers={
                    "Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close",
                })
                if connection.sock is not sock:
                    return None
                with sock.makefile("rb") as stream:
                    result = _page(stream)
            # A non-final page cannot establish an empty or unique result.
            if result is None or result[2] != "" or not _confirmed(scope, current):
                return None
            return result

        return gitlab_lookup.lookup_draft(get_page, project_id=scope.project_id, source_branch=scope.source_branch,
                                          target_branch=scope.target_branch, candidate_sha=scope.candidate_sha)
    except Exception:
        # Host and transport exception text can carry authentication material.
        return None


def lookup_for_request(identity: tuple[str, str, str], *, ledger: DraftLedger, instance: str,
                       approved: gitlab_create.DraftApproval,
                       current: Callable[[], gitlab_create.CurrentRefs | None],
                       connect: Callable[[], HTTPSConnection]) -> bool | None:
    """Bind the host's approval and reservation history to request_draft's lookup."""
    try:
        if (type(approved) is not gitlab_create.DraftApproval or type(ledger) is not DraftLedger
                or type(instance) is not str or type(approved.instance) is not str or approved.instance != instance
                or type(ledger.project_id) is not int or type(approved.project_id) is not int
                or ledger.project_id != approved.project_id or not callable(connect) or not callable(current)
                or ledger._key(identity) != ledger._key(approved.identity)):
            return None
        scope = LookupScope(instance, approved.project_id, approved.source_branch, approved.target_branch, identity[1])

        def authorized_scope():
            return scope if gitlab_create._current(current(), approved) else None

        if not _valid(scope) or authorized_scope() is None:
            return None
        result = ledger.lookup(identity)
        if result is False:
            iid = lookup_draft(scope, connect=connect, current=authorized_scope)
            if iid is not False and not gitlab_lookup._is_pos_int(iid):
                return None
            # A concurrent attempt may have reserved this identity during the GET.
            result = ledger.lookup(identity)
            if result is False:
                result = iid is not False
        return result if authorized_scope() is not None else None
    except Exception:
        # Keep host failures opaque and never convert them to absence.
        return None
