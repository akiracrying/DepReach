"""Synthetic authenticated webhook and independent reservation evidence."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest.mock import Mock

import pytest

from scripts.gitlab_creation_event import ReservationAudit, creation_record
from scripts.gitlab_ledger import DraftLedger
from tests.test_gitlab_ledger import KEY, database
from tests.test_gitlab_lookup import PID, SRC, TGT, _row
from tests.test_gitlab_observe import observe, reply
from tests.test_gitlab_read import Host, SECRET, offline
from tests.test_gitlab_write import APPROVAL, INSTANCE, RECORD, Attempt

pytestmark = pytest.mark.usefixtures("offline")


def opened():
    return dict(object_kind="merge_request", event_type="merge_request", project=dict(id=PID),
                user=dict(id=31), object_attributes=dict(
                    action="open", state="opened", draft=True, work_in_progress=True,
                    iid=7, author_id=31, source_project_id=PID, target_project_id=PID,
                    source_branch=SRC, target_branch=TGT, last_commit=dict(id=KEY[1]),
                    created_at="2025-01-01 00:00:00 UTC", updated_at="2025-01-01T00:00:00Z",
                    description=SECRET))


def inputs(event):
    body = event if type(event) is bytes else json.dumps(event).encode()
    audit = ReservationAudit("attempt-1", APPROVAL, 31, 7, sha256(body).hexdigest(),
                             1735689599, 1735689660)
    return dict(instance=INSTANCE, approved=APPROVAL, actor_id=31, attempt_id="attempt-1",
                now=1735689601, event=body, correlations=(audit,))


def test_exact_record_and_no_other_event_data(capsys, caplog):
    args = inputs(opened())
    assert creation_record(**args) == RECORD
    assert creation_record(**dict(args, event=args["event"] + b" ")) is None
    assert SECRET not in str(capsys.readouterr()) + caplog.text


@pytest.mark.parametrize("change", [
    dict(action="update"), dict(action="reopen"), dict(state="closed"), dict(draft=False),
    dict(work_in_progress=False), dict(last_commit=dict(id=KEY[0])), dict(last_commit={}),
    dict(iid=True), dict(iid=8), dict(author_id=32), dict(target_project_id=1),
    dict(source_project_id=1), dict(source_branch="other"), dict(target_branch="other"),
    dict(created_at="2024-12-01 00:00:00 UTC", updated_at="2024-12-01 00:00:00 UTC"),
    dict(created_at="2025-01-01T00:01:00Z", updated_at="2025-01-01T00:01:00Z"),
    dict(updated_at="2025-01-01 00:00:01 UTC"), dict(created_at=None),
])
def test_unrelated_event_even_with_matching_digest(change):
    event = opened()
    event["object_attributes"].update(change)
    assert creation_record(**inputs(event)) is None


@pytest.mark.parametrize("sides", [(), ("source",), ("target",), ("source", "target")])
def test_optional_branch_projects_must_agree(sides):
    event = opened()
    for side in sides:
        event["object_attributes"][side] = dict(id=PID, name="example")
    assert creation_record(**inputs(event)) == RECORD


@pytest.mark.parametrize("side", ["source", "target"])
@pytest.mark.parametrize("project", [None, [], 42, {}, {"id": None}, {"id": True}, {"id": "42"},
                                     {"id": 42.0}, {"id": 41}])
def test_invalid_nested_project_with_authenticated_digest(side, project):
    event = opened()
    event["object_attributes"][side] = project
    assert creation_record(**inputs(event)) is None


@pytest.mark.parametrize("side", ["source", "target"])
def test_conflicting_project_keeps_pending_without_get_or_post(database, side):
    event = opened()
    event["object_attributes"].update(source=dict(id=PID), target=dict(id=PID))
    event["object_attributes"][side]["id"] = 41
    reader = Host(reply())
    ledger = DraftLedger(database, PID)

    assert ledger.request_once(KEY, lambda _: None) is None
    record = creation_record(**inputs(event))
    assert record is None
    assert observe(reader, record) is None
    reader.connect.assert_not_called()
    assert ledger.lookup(KEY) is None
    retry = Attempt(database)
    assert retry.run() is None
    retry.host.connect.assert_not_called()
    retry.observe.assert_not_called()


def test_reject_ambiguous_malformed_or_unrelated_events():
    raw = json.dumps(opened()).encode()
    for event in (b'{"user":null,' + raw[1:], raw.ljust(1024 * 1024 + 1), b"[]", _row(sha=KEY[1]),
                  dict(opened(), project=dict(id=41)), dict(opened(), user=dict(id=True)),
                  dict(opened(), object_kind="push"), dict(opened(), event_type="note")):
        assert creation_record(**inputs(event)) is None


def test_only_current_unique_attempt_and_exact_audit_scope():
    args = inputs(opened())
    audit, = args["correlations"]
    for proof in (None, (), (audit, audit), (RECORD,), (audit, replace(audit, iid=8))):
        assert creation_record(**dict(args, correlations=proof)) is None
    for changes in (dict(attempt_id="previous"), dict(actor_id=32), dict(iid=True), dict(iid=8),
                    dict(reserved_at=args["now"]), dict(expires_at=args["now"]), dict(event_sha256=None)):
        assert creation_record(**dict(args, correlations=(replace(audit, **changes),))) is None
    for changes in (dict(instance="other.example"), dict(project_id=43), dict(source_branch="other"),
                    dict(target_branch="other"), dict(identity=("d" * 40, *KEY[1:])),
                    dict(identity=(KEY[0], "d" * 40, KEY[2])), dict(identity=(*KEY[:2], "d" * 64))):
        mismatch = replace(audit, approval=replace(APPROVAL, **changes))
        assert creation_record(**dict(args, correlations=(mismatch,))) is None


@pytest.mark.parametrize("authenticated", [True, False])
def test_reserved_attempt_through_observer(database, authenticated):
    attempt = Attempt(database)
    reader = Host(reply())
    args = inputs(opened())
    if not authenticated:
        args["correlations"] = ()

    def independent():
        record = creation_record(**args)
        return observe(reader, record, attempt.current)

    attempt.observe = Mock(side_effect=independent)
    assert attempt.run() is (True if authenticated else None)
    if authenticated:
        assert DraftLedger(database, PID).lookup(KEY) is True
        assert attempt.run() is True
        reader.connect.assert_called_once_with()
    else:
        attempt.pending()
        reader.connect.assert_not_called()
    attempt.host.connect.assert_called_once_with()
    attempt.observe.assert_called_once_with()
