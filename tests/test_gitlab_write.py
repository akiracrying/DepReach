"""Exercise the request encoder, durable reservation and raw response offline."""
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from scripts import gitlab_write
from scripts.gitlab_create import CurrentRefs, DraftApproval
from scripts.gitlab_ledger import CreationRecord, DraftLedger
from tests.test_gitlab_ledger import KEY, database
from tests.test_gitlab_lookup import PID, SRC, TGT, _row
from tests.test_gitlab_read import Host, SECRET, offline, response

pytestmark = pytest.mark.usefixtures("offline")
INSTANCE = "lab.example:8443"
APPROVAL = DraftApproval(INSTANCE, PID, SRC, TGT, KEY)
STATE = CurrentRefs(APPROVAL, True, KEY[1], KEY[0])
RECORD = CreationRecord(INSTANCE, PID, KEY, SRC, TGT, 7)


def reply(body=None, **options):
    if body is None:
        body = json.dumps(_row(sha=KEY[1])).encode()
    return response(body, pages=b"", status=options.pop("status", b"201 Created"), **options)


class Attempt:
    def __init__(self, path, raw=None):
        self.path = path
        self.host = Host(reply() if raw is None else raw)
        self.current = Mock(return_value=STATE)
        self.observe = Mock(return_value=(RECORD, _row(sha=KEY[1])))

    def run(self, **options):
        return gitlab_write.request_once(
            KEY, ledger=DraftLedger(self.path, PID), instance=INSTANCE, approved=APPROVAL,
            current=self.current, connect=self.host.connect, observe=self.observe, **options,
        )

    def pending(self):
        assert DraftLedger(self.path, PID).lookup(KEY) is None
        restarted = Attempt(self.path)
        assert restarted.run() is None
        restarted.host.connect.assert_not_called()


@pytest.mark.parametrize("description", [False, True])
def test_one_confirmed_draft(database, description, monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", SECRET)
    attempt = Attempt(database)
    assert attempt.run(include_description=description) is True
    attempt.observe.assert_called_once_with()
    attempt.host.connect.assert_called_once_with()
    sent = b"".join(call.args[0] for call in attempt.host.socket.sendall.call_args_list)
    head, body = sent.split(b"\r\n\r\n", 1)
    assert head.startswith(b"POST /api/v4/projects/42/merge_requests HTTP/1.1\r\nHost: lab.example:8443\r\n")
    assert b"Content-Type: application/json" in head and b"Connection: close" in head
    assert b"Content-Length: %d" % len(body) in head and SECRET.encode() not in sent
    fields = json.loads(body)
    if description:
        assert "Human review" in fields.pop("description")
    assert fields == dict(source_branch=SRC, target_branch=TGT, title="Draft: Update dependencies with DepReach")
    assert attempt.host.stream.closed
    attempt.host.socket.close.assert_called_once()
    restarted = Attempt(database)
    assert restarted.run() is True
    restarted.host.connect.assert_not_called()
    restarted.observe.assert_not_called()


@pytest.mark.parametrize("change", [
    dict(source_sha=KEY[0]), dict(target_sha=KEY[1]), dict(authorized=False),
    dict(approval=replace(APPROVAL, project_id=1)), dict(approval=replace(APPROVAL, source_branch="other")),
    dict(approval=replace(APPROVAL, identity=(*KEY[:2], "d" * 64))),
])
def test_recheck_after_connect(database, change):
    attempt = Attempt(database)

    def connect():
        assert DraftLedger(database, PID).lookup(KEY) is None
        attempt.current.return_value = replace(STATE, **change)
        return attempt.host.client

    attempt.host.connect.side_effect = connect
    assert attempt.run() is None
    attempt.host.connect.assert_called_once()
    attempt.host.socket.sendall.assert_not_called()
    attempt.host.socket.close.assert_called_once()
    attempt.pending()


def test_refuse_wrong_tls_endpoint(database):
    attempt = Attempt(database)
    attempt.host.socket.server_hostname = "other.example"
    assert attempt.run() is None
    attempt.host.socket.sendall.assert_not_called()
    attempt.pending()


@pytest.mark.parametrize("raw", [
    reply(status=b"302 Found"), reply(status=b"200 OK"), reply(extra=b"Location: /other\r\n"),
    reply(length=False), reply(extra=b"Content-Length: 1\r\n"), reply(extra=b"Transfer-Encoding: chunked\r\n"),
    reply(extra=b"X-Page: 1\r\n"), reply(extra=b"X: " + b"a" * 16384 + b"\r\n"),
    reply(length=False, extra=b"Content-Length: 1048577\r\n"), reply()[:-1], reply() + b"x",
    reply(b'{"iid":7,"iid":7}'), reply(json.dumps(_row(sha=KEY[0])).encode()),
])
def test_uncertain_reply_never_confirms_or_retries(database, raw):
    attempt = Attempt(database, raw)
    assert attempt.run() is None
    attempt.host.connect.assert_called_once()
    attempt.observe.assert_not_called()
    attempt.pending()


@pytest.mark.parametrize("evidence", [None, (replace(RECORD, iid=8), _row(sha=KEY[1]))])
def test_response_cannot_confirm_itself(database, evidence):
    attempt = Attempt(database)
    attempt.observe.return_value = evidence
    assert attempt.run() is None
    attempt.observe.assert_called_once_with()
    attempt.pending()


def test_timeout_after_send(database, capsys, caplog):
    attempt = Attempt(database)
    attempt.host.socket.makefile.side_effect = TimeoutError(SECRET)
    assert attempt.run() is None
    assert attempt.host.socket.sendall.called
    attempt.host.connect.assert_called_once()
    attempt.host.socket.close.assert_called_once()
    attempt.observe.assert_not_called()
    attempt.pending()
    assert SECRET not in str(capsys.readouterr()) + caplog.text
