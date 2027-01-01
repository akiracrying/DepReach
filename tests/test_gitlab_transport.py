"""Real staged-pin validation and SQLite, with synthetic checker history and TLS streams."""
import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scripts import gitlab_sca
from scripts.gitlab_create import CurrentRefs, DraftApproval
from scripts.gitlab_ledger import CreationRecord, DraftLedger
from tests.test_gitlab_ledger import database
from tests.test_gitlab_lookup import PID, SRC, TGT, _row
from tests.test_gitlab_read import Host, response
from tests.test_gitlab_sca import _example_delta, hashed_pin_proof, no_network, offline, simulated_hashed_checks


@pytest.fixture
def staged(hashed_pin_proof, database):
    report, proof = hashed_pin_proof
    base, tip = proof["revision"], "b" * 40
    instance = "lab.example:8443"
    identity = base, tip, proof["approval"].receipt_sha256
    delivery = DraftApproval(instance, PID, SRC, TGT, identity)
    ledger = DraftLedger(database, PID)
    delta = _example_delta(proof["root"], proof["candidate"], base, tip)
    listing = Host(response())
    writer = Host(response(json.dumps(_row(sha=tip)).encode(), pages=b"", status=b"201 Created"))
    reader = Host(response(json.dumps(_row(sha=tip)).encode(), pages=b""))
    record = CreationRecord(instance, PID, identity, SRC, TGT, 7)
    host = SimpleNamespace(
        approval=proof["approval"], state=CurrentRefs(delivery, True, tip, base),
        record=Mock(return_value=record), identity=identity, ledger=ledger, candidate=proof["candidate"],
        listing=listing, writer=writer, reader=reader, read=Mock(side_effect=[listing.client, reader.client]),
    )

    def attempt(**changes):
        args = dict(proof, approval=lambda: host.approval, delivery=delivery, instance=instance,
                    candidate_revision=tip, delta=delta, current=lambda: host.state,
                    ledger=DraftLedger(database, PID), read_connect=host.read,
                    write_connect=writer.connect, authenticated_record=host.record)
        return gitlab_sca.request_hashed_pin_draft_https(report, **dict(args, **changes))

    host.attempt = attempt
    return host


def wire(host):
    return b"".join(call.args[0] for call in host.socket.sendall.call_args_list)


def test_one_complete_hashed_pin(staged):
    assert staged.attempt() == "confirmed"
    assert staged.ledger.lookup(staged.identity) is True
    assert staged.attempt() == "existing"
    assert wire(staged.listing).startswith(b"GET /api/v4/projects/42/merge_requests?scope=all&state=all&"
                                           b"source_branch=feat%2Fx&page=1&per_page=100 HTTP/1.1")
    head, body = wire(staged.writer).split(b"\r\n\r\n")
    assert head.startswith(b"POST /api/v4/projects/42/merge_requests HTTP/1.1")
    fields = json.loads(body)
    assert fields["title"] == "Draft: Update dependencies with DepReach"
    assert "Confirm the trusted wheel origin and approved SHA-256 hash." in fields["description"]
    assert fields["source_branch"] == SRC and fields["target_branch"] == TGT
    assert wire(staged.reader).startswith(b"GET /api/v4/projects/42/merge_requests/7 HTTP/1.1")
    staged.record.assert_called_once_with(staged.state.approval)
    assert staged.read.call_count == 2
    staged.writer.connect.assert_called_once_with()


@pytest.mark.parametrize("missing", ["approval", "delta", "record_source"])
def test_missing_prerequisite_before_lookup(staged, missing):
    args = {"approval": dict(approval=lambda: None), "delta": dict(delta=None),
            "record_source": dict(authenticated_record=None)}
    assert staged.attempt(**args[missing]) == "refused"
    staged.read.assert_not_called()
    staged.writer.connect.assert_not_called()
    assert staged.ledger.lookup(staged.identity) is False


@pytest.mark.parametrize("damage", ["source", "target", "access", "approval", "candidate"])
def test_displaced_after_reservation_before_post(staged, damage):
    def connect():
        assert staged.ledger.lookup(staged.identity) is None
        if damage == "candidate":
            (staged.candidate / "requirements.txt").write_bytes(b"demo==2\n")
        elif damage == "approval":
            staged.approval = None
        else:
            changes = {"source": dict(source_sha="d" * 40), "target": dict(target_sha="e" * 40),
                       "access": dict(authorized=False)}
            staged.state = replace(staged.state, **changes[damage])
        return staged.writer.client

    staged.writer.connect.side_effect = connect
    assert staged.attempt() == "unknown"
    staged.writer.connect.assert_called_once_with()
    staged.writer.socket.sendall.assert_not_called()
    staged.record.assert_not_called()
    assert staged.ledger.lookup(staged.identity) is None


@pytest.mark.parametrize("timeout", [True, False])
def test_unconfirmed_post_never_repeats(staged, timeout):
    if timeout:
        staged.writer.socket.makefile.side_effect = TimeoutError()
    else:
        staged.record.return_value = None
    assert staged.attempt() == "unknown"
    assert wire(staged.writer).startswith(b"POST ")
    assert staged.ledger.lookup(staged.identity) is None
    assert staged.attempt() == "unknown"
    staged.writer.connect.assert_called_once_with()
    assert staged.read.call_count == 1
    assert staged.record.call_count == int(not timeout)
