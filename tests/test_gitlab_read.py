"""Exercise the standard library request encoder against in-memory streams only."""
import io
import json
import socket
import ssl
from dataclasses import replace
from functools import partial
from http.client import HTTPSConnection
from unittest.mock import Mock

import pytest

from scripts import gitlab_lookup, gitlab_read
from scripts.gitlab_create import CurrentRefs, DraftApproval
from scripts.gitlab_ledger import DraftLedger


SCOPE = gitlab_read.LookupScope("lab.example:8443", 42, "fix/a+b%&x=1", "main", "a" * 40)
ROW = dict(iid=1, source_project_id=42, target_project_id=42, source_branch=SCOPE.source_branch,
           target_branch="main", sha=SCOPE.candidate_sha, draft=True, state="opened")
FINAL = b"X-Page: 1\r\nX-Next-Page: \r\n"
SECRET = "PRIVATE_AUTH_VALUE"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network allowed")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)


def response(body=b"[]", *, status=b"200 OK", pages=FINAL, extra=b"", length=True):
    size = b"Content-Length: %d\r\n" % len(body) if length else b""
    return b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\n" + pages + size + extra + b"\r\n" + body


class Stream(io.BytesIO):
    def __init__(self, raw):
        super().__init__(raw)
        self.reads = []

    def readline(self, size=-1):
        assert 0 < size <= 16385
        return super().readline(size)

    def read(self, size=-1):
        assert 0 < size <= 1 << 20
        self.reads.append(size)
        return super().read(size)


class Host:
    def __init__(self, raw):
        self.stream = Stream(raw)
        self.socket = Mock(spec=ssl.SSLSocket)
        self.socket.server_hostname = "lab.example"
        self.socket.gettimeout.return_value = 5
        self.socket.selected_alpn_protocol.return_value = "http/1.1"
        self.socket.makefile.return_value = self.stream
        self.socket.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.client = HTTPSConnection("lab.example", 8443, context=self.socket.context)
        self.client.sock = self.socket
        self.connect = Mock(return_value=self.client)
        self.current = Mock(return_value=SCOPE)

    def run(self, scope=SCOPE):
        return gitlab_read.lookup_draft(scope, connect=self.connect, current=self.current)


def test_one_exact_get_and_unique_draft(monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", SECRET)
    host = Host(response(json.dumps([ROW]).encode(), extra=b"X-Total: 1\r\n"))
    result = host.run()
    assert type(result) is int and result == 1
    host.connect.assert_called_once_with()
    host.socket.sendall.assert_called_once()
    request, = host.socket.sendall.call_args.args
    assert request == (
        b"GET /api/v4/projects/42/merge_requests?scope=all&state=all&source_branch=fix%2Fa%2Bb%25%26x%3D1"
        b"&page=1&per_page=100 HTTP/1.1\r\nHost: lab.example:8443\r\n"
        b"Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )
    host.socket.close.assert_called_once()
    assert host.stream.closed


def test_empty_requires_complete_response_and_preserves_headers(monkeypatch):
    decode = Mock(wraps=gitlab_lookup.decode_page)
    monkeypatch.setattr(gitlab_lookup, "decode_page", decode)
    host = Host(response(extra=b"X-ID: a\r\nx-id: b\r\n"))
    assert host.run() is None
    assert decode.call_args.args[1][-2:] == [("X-ID", "a"), ("x-id", "b")]
    assert Host(response(extra=b"X-Total: 0\r\nX-Total-Pages: 1\r\n")).run() is False


@pytest.mark.parametrize("raw", [
    response(status=b"302 Found", extra=b"Location: https://other.example\r\n"),
    response(status=b"206 Partial Content"),
    response(status=b"401 Unauthorized"),
    response(extra=b"Transfer-Encoding: chunked\r\n"),
    response(extra=b"Content-Range: bytes 0-1/4\r\n"),
    response(extra=b"Content-Encoding: gzip\r\n"),
    response(extra=b"Content-Length: 2\r\n"),
    response(extra=b"Location: https://other.example\r\n"),
    response(extra=b"X-Foo: first\r\n second\r\n"),
    response(extra=b"Link: <next>\r\n"),
    response(extra=b"X-Total: 1\r\n"),
    response(extra=b"X-Next-Page: 2\r\n"),
    response(pages=b"X-Page: 1\r\n"),
    response(pages=b"X-Page: 2\r\nX-Next-Page:\r\n"),
    response(json.dumps([ROW]).encode(), pages=b"X-Page: 1\r\nX-Next-Page: 2\r\n"),
    response(length=False),
    response()[:-1],
    response() + b"hidden",
    response(b"[] ", length=False, extra=b"Content-Length: 4\r\n"),
    response(b'[{"iid":1,"iid":2}]'),
    response(json.dumps([ROW, ROW]).encode()),
    response(json.dumps([dict(ROW, target_branch="other")]).encode()),
    response(json.dumps([dict(ROW, sha="b" * 40)]).encode()),
    response(json.dumps([dict(ROW, source_project_id=99)]).encode()),
])
def test_ambiguous_or_incomplete_is_never_empty(raw):
    host = Host(raw)
    assert host.run() is None
    host.socket.sendall.assert_called_once()
    host.socket.close.assert_called_once()


@pytest.mark.parametrize("raw", [
    response(length=False, extra=b"Content-Length: 1048577\r\n"),
    response(extra=b"X-A: " + b"a" * 16384 + b"\r\n"),
    response(extra=b"X-A: b\r\n" * 65),
    response(status=b"200 " + b"a" * 512),
])
def test_reject_oversized_before_body_or_decode(raw, monkeypatch):
    host = Host(raw)
    decode = Mock()
    monkeypatch.setattr(gitlab_lookup, "decode_page", decode)
    assert host.run() is None and not host.stream.reads
    decode.assert_not_called()


@pytest.mark.parametrize("change", [
    dict(project_id=True), dict(project_id=99), dict(source_branch="fix/y"),
    dict(target_branch="next"), dict(candidate_sha="b" * 40), dict(instance="other.example"),
])
def test_changed_authority_before_or_during_lookup(change):
    altered = SCOPE._replace(**change)
    for count in range(3):
        host = Host(response())
        host.current.side_effect = [SCOPE] * count + [altered]
        assert host.run() is None
        assert host.connect.call_count == int(count > 0)
        assert host.socket.sendall.call_count == int(count == 2)


@pytest.mark.parametrize("change", [
    dict(project_id=0), dict(project_id=False), dict(project_id="42"), dict(candidate_sha="0" * 40),
    dict(instance="user@lab.example"), dict(instance="lab.example/path"), dict(instance="lab.example:65536"),
    dict(source_branch="main"), dict(source_branch="x\r\nHeader:value"), dict(target_branch="../bad"),
])
def test_bad_pins_never_open_connection(change):
    host = Host(response())
    scope = SCOPE._replace(**change)
    host.current.return_value = scope
    assert host.run(scope) is None
    host.connect.assert_not_called()


@pytest.mark.parametrize("fault", ["host", "port", "peer", "timeout", "alpn", "debug", "tls", "disconnected"])
def test_check_transport_identity_before_sending(fault):
    host = Host(response())
    if fault == "host":
        host.client.host = "other.example"
    elif fault == "port":
        host.client.port = 443
    elif fault == "peer":
        host.socket.server_hostname = "other.example"
    elif fault == "timeout":
        host.socket.gettimeout.return_value = None
    elif fault == "alpn":
        host.socket.selected_alpn_protocol.return_value = "h2"
    elif fault == "debug":
        host.client.set_debuglevel(1)
    elif fault == "tls":
        host.socket.context.check_hostname = False
    else:
        host.client.sock = None
    assert host.run() is None
    host.socket.sendall.assert_not_called()


@pytest.mark.parametrize("fault", ["factory", "scope", "send", "read", "close"])
def test_failure_never_retries_or_discloses_details(fault, capsys, caplog):
    host = Host(response())
    failure = TimeoutError(SECRET)
    if fault == "factory":
        host.connect.side_effect = failure
    elif fault == "scope":
        host.current.side_effect = failure
    elif fault == "send":
        host.socket.sendall.side_effect = failure
    elif fault == "read":
        host.stream.read = Mock(side_effect=failure)
    else:
        host.socket.close.side_effect = failure
    assert host.run() is None
    assert host.connect.call_count <= 1 and host.socket.sendall.call_count <= 1
    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err + caplog.text


def test_exact_body_limit_then_one_byte_eof_probe():
    host = Host(response(b"[]".ljust(1 << 20)))
    assert host.run() is False
    assert host.stream.reads == [1 << 20, 1]


@pytest.mark.parametrize("change", ["path", "target", "page", "scope", "state", "branch", "count"])
def test_changed_lookup_arguments_never_connect(monkeypatch, change):
    host = Host(response())

    def changed(callback, **kwargs):
        path = "/projects/42/merge_requests"
        params = dict(scope="all", state="all", source_branch=SCOPE.source_branch, page=1, per_page=100)
        if change == "path":
            path = "/projects/43/merge_requests"
        else:
            params.update({"target": {"target_branch": "main"}, "page": {"page": True},
                           "scope": {"scope": "created_by_me"}, "state": {"state": "opened"},
                           "branch": {"source_branch": "changed"}, "count": {"per_page": 100.0}}[change])
        return callback(path, params)

    monkeypatch.setattr(gitlab_lookup, "lookup_draft", changed)
    assert host.run() is None
    host.connect.assert_not_called()


def test_reject_tunneled_or_non_https_connection():
    host = Host(response())
    host.client._tunnel_host = "different.example"
    assert host.run() is None
    host.socket.sendall.assert_not_called()
    ordinary = Mock()
    host.connect.return_value = ordinary
    assert host.run() is None
    ordinary.request.assert_not_called()


IDENTITY = ("b" * 40, SCOPE.candidate_sha, "c" * 64)
APPROVED = DraftApproval(SCOPE.instance, SCOPE.project_id, "fix/demo", "main", IDENTITY)
REFS = CurrentRefs(APPROVED, True, IDENTITY[1], IDENTITY[0])
MATCH = dict(ROW, source_branch=APPROVED.source_branch)


@pytest.fixture
def ledger(tmp_path):
    path = tmp_path / "drafts.db"
    DraftLedger.initialize(path)
    return DraftLedger(path, APPROVED.project_id)


def bind(host, ledger):
    host.current.return_value = REFS
    return partial(gitlab_read.lookup_for_request, approved=APPROVED, instance=APPROVED.instance,
                   ledger=ledger, current=host.current, connect=host.connect)


@pytest.mark.parametrize("rows, expected", [
    ([], False), ([MATCH], True), ([dict(MATCH, iid=27)], True), ([dict(MATCH, iid=True)], None),
    ([MATCH, MATCH], None), ([dict(MATCH, sha="d" * 40)], None),
])
def test_request_lookup_reads_without_reserving(ledger, rows, expected):
    host = Host(response(json.dumps(rows).encode()))
    lookup = bind(host, ledger)
    assert lookup(IDENTITY) is expected
    host.socket.sendall.assert_called_once()
    assert host.socket.sendall.call_args.args[0].startswith(b"GET /api/v4/projects/42/merge_requests?")
    assert ledger.lookup(IDENTITY) is False


@pytest.mark.parametrize("state", [True, None])
def test_prior_reservation_never_connects(ledger, state):
    assert ledger.request_once(IDENTITY, lambda key: state) is state
    host = Host(response())
    lookup = bind(host, ledger)
    assert lookup(IDENTITY) is state
    host.current.side_effect = [REFS, replace(REFS, authorized=False)]
    assert lookup(IDENTITY) is None
    host.connect.assert_not_called()
    assert ledger.lookup(IDENTITY) is state


@pytest.mark.parametrize("changed", [
    replace(REFS, authorized=1), replace(REFS, source_sha="d" * 40), replace(REFS, target_sha="e" * 40),
    replace(REFS, approval=replace(APPROVED, target_branch="release")),
    replace(REFS, approval=replace(APPROVED, instance="other.example")),
])
def test_request_checks_refs_before_access_and_at_return(ledger, changed):
    host = Host(response())
    lookup = bind(host, ledger)
    host.current.return_value = changed
    assert lookup(IDENTITY) is None
    host.connect.assert_not_called()
    host.current.side_effect = lambda: changed if host.stream.closed else REFS
    assert lookup(IDENTITY) is None
    host.socket.sendall.assert_called_once()


def test_request_rejects_mismatched_host_or_identity_without_access(ledger):
    host = Host(response())
    lookup = bind(host, ledger)
    assert lookup((*IDENTITY[:2], "d" * 64)) is None
    assert lookup(IDENTITY, instance="other.example") is None
    assert lookup(IDENTITY, ledger=DraftLedger(ledger.path, 7)) is None
    host.current.assert_not_called()
    host.connect.assert_not_called()


def test_empty_page_cannot_override_concurrent_reservation(ledger):
    host = Host(response())
    lookup = bind(host, ledger)
    host.socket.sendall.side_effect = lambda data: ledger.request_once(IDENTITY, lambda key: None)
    assert lookup(IDENTITY) is None
    assert ledger.lookup(IDENTITY) is None
