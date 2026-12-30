"""Synthetic draft creation, with a real temporary reservation across retries."""
from dataclasses import replace
from functools import partial

import pytest

from scripts.gitlab_create import CurrentRefs, DraftApproval, request_once
from scripts.gitlab_ledger import CreationRecord, DraftLedger
from tests.test_gitlab_ledger import KEY, database
from tests.test_gitlab_lookup import PID, SRC, TGT, _row
from tests.test_gitlab_sca import _example_delta, no_network, offline, prepared_npm_example


pytestmark = pytest.mark.usefixtures("offline")
_INSTANCE = "gitlab.example.invalid"
_APPROVED = DraftApproval(_INSTANCE, PID, SRC, TGT, KEY)
_STATE = CurrentRefs(_APPROVED, True, KEY[1], KEY[0])


def _creation(identity=KEY):
    return CreationRecord(_INSTANCE, PID, identity, SRC, TGT, 1)


def _draft(**changes):
    return _row(**({"iid": 1, "sha": KEY[1], "project_id": PID} | changes))


def _attempt(database, *, before=_STATE, after=_STATE, reply=None, evidence=None, sent=True, confirmed=False):
    events = []
    calls = []
    states = iter((before, after))

    def current():
        events.append("check")
        state = next(states)
        if isinstance(state, Exception):
            raise state
        return state

    def create(instance, path, fields):
        events.append("write")
        calls.append((instance, path, fields, DraftLedger(database, PID).lookup(KEY)))
        if isinstance(reply, Exception):
            raise reply
        return reply

    def observe():
        events.append("observe")
        if isinstance(evidence, Exception):
            raise evidence
        return evidence

    def attempt():
        return request_once(KEY, ledger=DraftLedger(database, PID), instance=_INSTANCE, approved=_APPROVED,
                            current=current, create=create, observe=observe)

    expected = True if confirmed else None
    assert DraftLedger(database, PID).lookup(KEY) is False
    assert attempt() is expected
    assert DraftLedger(database, PID).lookup(KEY) is expected
    first = events.copy()
    assert attempt() is expected and events == first
    if sent:
        assert calls == [(_INSTANCE, f"/projects/{PID}/merge_requests", {
            "source_branch": SRC, "target_branch": TGT, "title": "Draft: Update dependencies with DepReach",
        }, None)]
        assert events in (["check", "write", "check"], ["check", "write", "observe", "check"])
    else:
        assert not calls and events == ["check"]
    return events


@pytest.mark.parametrize("include_description", [False, True])
@pytest.mark.parametrize("confirmed", [False, True])
def test_description_choice_cannot_reopen_delivery(database, include_description, confirmed):
    writes = []

    def create(instance, path, fields):
        writes.append((instance, path, fields))
        return 201, _draft(description="private-sentinel")

    def attempt(explain):
        return request_once(
            KEY, ledger=DraftLedger(database, PID), instance=_INSTANCE, approved=_APPROVED,
            current=lambda: _STATE, create=create, include_description=explain,
            observe=lambda: (_creation(), _draft()) if confirmed else None,
        )

    expected = True if confirmed else None
    assert attempt(include_description) is expected
    assert DraftLedger(database, PID).lookup(KEY) is expected
    saved = database.read_bytes()
    assert attempt(not include_description) is expected
    assert database.read_bytes() == saved
    fields = {"source_branch": SRC, "target_branch": TGT, "title": "Draft: Update dependencies with DepReach"}
    if include_description:
        fields["description"] = (
            "This draft proposes a dependency update to address a reported vulnerability. "
            "Human review is required.\n\n"
            "Compare baseline and candidate test results for regressions. Check parent constraints and "
            "verify the rescan covers every affected installation, including direct and transitive copies. "
            "Confirm compatibility and assess any remaining risk before approval."
        )
    assert writes == [(_INSTANCE, f"/projects/{PID}/merge_requests", fields)]


@pytest.mark.parametrize("invalid", [None, 0, 1, "true", "private-sentinel", {"description": "text"}, ["text"]])
def test_description_option_rejects_non_booleans_before_reservation(database, invalid):
    def forbidden(*args):
        pytest.fail("Invalid description options cannot reach host callbacks")

    ledger = DraftLedger(database, PID)
    assert request_once(KEY, ledger=ledger, instance=_INSTANCE, approved=_APPROVED, include_description=invalid,
                        current=forbidden, create=forbidden, observe=forbidden) is None
    assert ledger.lookup(KEY) is False


def test_confirm_only_authenticated_matching_creation(database):
    events = _attempt(database, reply=(201, _draft()), evidence=(_creation(), _draft()), confirmed=True)
    assert events == ["check", "write", "observe", "check"]


@pytest.mark.parametrize("reply", [
    TimeoutError("lost after write"), True, None, (200, _draft()), (201.0, _draft()), (201, [_draft()]),
    (201, _draft(), "extra"), (201, {"authenticated": True, "iid": 1}),
])
def test_lost_or_ambiguous_acknowledgement_stays_pending(database, reply):
    assert "observe" not in _attempt(database, reply=reply, evidence=(_creation(), _draft()))


@pytest.mark.parametrize("evidence", [
    None, True, TimeoutError(), (_creation(),), ({"authenticated": True}, _draft()),
    (replace(_creation(), iid=True), _draft()), (replace(_creation(), iid=2), _draft()),
    (replace(_creation(), instance="other"), _draft()), (replace(_creation(), project_id=PID + 1), _draft()),
    (replace(_creation(), source_branch="other"), _draft()), (replace(_creation(), target_branch="other"), _draft()),
    (replace(_creation(), identity=(*KEY[:2], "e" * 64)), _draft()),
    (replace(_creation(), identity=("e" * 40, *KEY[1:])), _draft()),
    (replace(_creation(), identity=(KEY[0], "e" * 40, KEY[2])), _draft()),
])
def test_forged_success_cannot_supply_its_own_confirmation(database, evidence):
    reply = (201, _draft(authenticated=True, creation=_creation(), title="private-sentinel"))
    assert "observe" in _attempt(database, reply=reply, evidence=evidence)


@pytest.mark.parametrize("change", [
    {"iid": True}, {"iid": 0}, {"iid": 2}, {"project_id": PID + 1},
    {"source_project_id": PID + 1}, {"target_project_id": PID + 1}, {"source_branch": "other"},
    {"target_branch": "other"}, {"sha": KEY[0]}, {"state": "closed"}, {"draft": 1}, {"draft": False},
])
@pytest.mark.parametrize("where", ["reply", "observation"])
def test_conflicting_draft_stays_pending(database, change, where):
    reply = (201, _draft(**change) if where == "reply" else _draft())
    observed = _draft(**change) if where == "observation" else _draft()
    _attempt(database, reply=reply, evidence=(_creation(), observed))


@pytest.mark.parametrize("state", [
    None, True, TimeoutError(), replace(_STATE, authorized=1), replace(_STATE, authorized=False),
    replace(_STATE, source_sha=KEY[0]), replace(_STATE, target_sha=KEY[1]),
    replace(_STATE, approval=replace(_APPROVED, instance="other")),
    replace(_STATE, approval=replace(_APPROVED, project_id=PID + 1)),
    replace(_STATE, approval=replace(_APPROVED, source_branch="other")),
    replace(_STATE, approval=replace(_APPROVED, target_branch="other")),
    replace(_STATE, approval=replace(_APPROVED, identity=(*KEY[:2], "d" * 64))),
])
@pytest.mark.parametrize("when", ["before", "after"])
def test_authority_and_both_refs_must_remain_current(database, state, when):
    _attempt(database, **{when: state}, sent=when == "after", reply=(201, _draft()), evidence=(_creation(), _draft()))


@pytest.mark.parametrize("changes", [
    {"instance": "other"}, {"project_id": PID + 1}, {"source_branch": TGT},
    {"target_branch": "../main"}, {"source_branch": "bad\nname"}, {"source_branch": "refs/heads/topic"},
    {"identity": list(KEY)}, {"identity": (*KEY[:2], "d" * 64)},
])
def test_wrong_approval_never_claims_another_identity(database, changes):
    def forbidden(*args):
        pytest.fail("No callback may run outside the approved scope")

    ledger = DraftLedger(database, PID)
    assert request_once(KEY, ledger=ledger, instance=_INSTANCE, approved=replace(_APPROVED, **changes),
                        current=forbidden, create=forbidden, observe=forbidden) is None
    assert ledger.lookup(KEY) is False


@pytest.mark.parametrize("instance", ["", "user@host", "gitlab.example/other", "host:65536", "host\n"])
def test_invalid_instance_never_reaches_transport(database, instance):
    def forbidden(*args):
        pytest.fail("No callbacks for an invalid instance")

    ledger = DraftLedger(database, PID)
    assert request_once(KEY, ledger=ledger, instance=instance, approved=replace(_APPROVED, instance=instance),
                        current=forbidden, create=forbidden, observe=forbidden) is None
    assert ledger.lookup(KEY) is False


def test_verified_npm_candidate_uses_the_adapter_once(database, prepared_npm_example):
    from scripts.gitlab_lookup import lookup_for_request
    from scripts.gitlab_sca import request_draft

    root, _, candidate, approval = prepared_npm_example
    parent = root.parent
    key = (approval[0], KEY[1], approval[1])
    approved = replace(_APPROVED, identity=key)
    writes = []

    def stage(proposal):
        name, before, after = proposal
        assert (root / name).read_bytes() == before and (candidate / name).read_bytes() == after
        return candidate, key[1], _example_delta(root, candidate, key[0], key[1])

    def create(instance, path, fields):
        writes.append((instance, path))
        return 201, _draft()

    def attempt(number):
        ledger = DraftLedger(database, PID)
        lookup = partial(lookup_for_request, approved_identity=key, ledger=ledger, project_id=PID,
                         source_branch=SRC, target_branch=TGT, get_page=lambda *_: (200, [], ""))
        once = partial(request_once, ledger=ledger, instance=_INSTANCE, approved=approved, create=create,
                       current=lambda: CurrentRefs(approved, True, key[1], key[0]),
                       observe=lambda: (_creation(key), _draft()))
        return request_draft(root=root, output=parent / f"request-{number}", revision=key[0],
                             approval=lambda: approval, profile="node:test", cache=parent / "archives",
                             advisories=parent / "advisories.json", releases=parent / "releases.json",
                             stage=stage, lookup=lookup, request_once=once)

    assert attempt(1) == "confirmed"
    assert attempt(2) == "existing"
    assert writes == [(_INSTANCE, f"/projects/{PID}/merge_requests")]
