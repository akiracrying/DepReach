"""Independent draft confirmation over authored TLS doubles and a temporary ledger."""
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from scripts.gitlab_ledger import DraftLedger
from scripts.gitlab_observe import observe_draft
from tests.test_gitlab_ledger import KEY, database
from tests.test_gitlab_lookup import PID, _row
from tests.test_gitlab_read import Host, SECRET, offline, response
from tests.test_gitlab_write import APPROVAL, INSTANCE, RECORD, STATE, Attempt

pytestmark = pytest.mark.usefixtures("offline")


def reply(body=None, **options):
    if body is None:
        body = json.dumps(_row(sha=KEY[1], description=SECRET)).encode()
    return response(body, pages=b"", **options)


def observe(host, creation=RECORD, current=lambda: STATE):
    return observe_draft(instance=INSTANCE, approved=APPROVAL, creation=creation,
                         current=current, connect=host.connect)


def test_scoped_get_returns_only_confirmation_fields():
    host = Host(reply())
    record, row = observe(host)
    assert record is RECORD
    assert row == _row(sha=KEY[1])
    host.connect.assert_called_once_with()
    host.socket.sendall.assert_called_once_with(
        b"GET /api/v4/projects/42/merge_requests/7 HTTP/1.1\r\nHost: lab.example:8443\r\n"
        b"Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )
    host.socket.close.assert_called_once()
    assert host.stream.closed


@pytest.mark.parametrize("record", [
    None, _row(), replace(RECORD, instance="other.example"), replace(RECORD, project_id=True),
    replace(RECORD, project_id=1), replace(RECORD, source_branch="other"),
    replace(RECORD, target_branch="other"), replace(RECORD, identity=(*KEY[:2], "d" * 64)),
    *(replace(RECORD, iid=value) for value in (True, 0, -1, 2**63, "7")),
])
def test_unbound_record_never_connects(record):
    host = Host(reply())
    assert observe(host, record) is None
    host.connect.assert_not_called()


@pytest.mark.parametrize("state", [
    replace(STATE, target_sha=KEY[1]), replace(STATE, source_sha=KEY[0]),
    replace(STATE, authorized=False), replace(STATE, approval=replace(APPROVAL, project_id=99)),
])
@pytest.mark.parametrize("stage", [0, 1, 2])
def test_live_scope_at_each_boundary(state, stage):
    host = Host(reply())
    current = Mock(side_effect=[STATE] * stage + [state])
    assert observe(host, current=current) is None
    assert current.call_count == stage + 1
    assert host.connect.call_count == int(stage > 0)
    assert host.socket.sendall.call_count == int(stage == 2)


@pytest.mark.parametrize("raw", [
    reply(status=b"201 Created"), reply(status=b"302 Found"), reply(length=False),
    reply(extra=b"Location: /other\r\n"), reply(extra=b"Content-Length: 1\r\n"),
    reply(extra=b"Trailer: X-ID\r\n"), reply(extra=b"X-Next-Page: 2\r\n"),
    reply(extra=b"X: " + b"a" * 16384 + b"\r\n"),
    reply(length=False, extra=b"Content-Length: 1048577\r\n"), reply()[:-1], reply() + b"x",
    reply(b'{"iid":7,"iid":7}'), reply(b"[]"),
    *(reply(json.dumps(_row(**({"sha": KEY[1]} | change))).encode()) for change in (
        dict(iid=8), dict(sha=KEY[0]), dict(source_project_id=99), dict(project_id=99),
        dict(target_branch="other"), dict(state="closed"), dict(draft=False),
    )),
])
def test_inconclusive_or_unrelated_reply(raw):
    host = Host(raw)
    assert observe(host) is None
    host.connect.assert_called_once_with()
    host.socket.close.assert_called_once()


def test_tls_mismatch_and_timeout_are_opaque(capsys, caplog):
    host = Host(reply())
    host.socket.server_hostname = "other.example"
    assert observe(host) is None
    host.socket.sendall.assert_not_called()
    host = Host(reply())
    host.socket.makefile.side_effect = TimeoutError(SECRET)
    assert observe(host) is None
    host.connect.assert_called_once_with()
    assert SECRET not in str(capsys.readouterr()) + caplog.text


@pytest.mark.parametrize("iid", [7, 8])
def test_sender_replay_requires_independent_matching_iid(database, iid):
    attempt = Attempt(database)
    independent = replace(RECORD, iid=iid)
    reader = Host(reply(json.dumps(_row(iid=iid, sha=KEY[1])).encode()))
    attempt.observe = Mock(side_effect=lambda: observe(reader, independent, attempt.current))
    expected = True if iid == 7 else None
    assert attempt.run() is expected
    assert DraftLedger(database, PID).lookup(KEY) is expected
    assert attempt.run() is expected
    attempt.host.connect.assert_called_once_with()
    attempt.observe.assert_called_once_with()
    reader.connect.assert_called_once_with()
    request, = reader.socket.sendall.call_args.args
    assert request.startswith(f"GET /api/v4/projects/42/merge_requests/{iid} ".encode())
