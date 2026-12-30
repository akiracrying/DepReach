"""Synthetic draft creation, with a real temporary reservation across retries."""
from dataclasses import replace
from functools import partial
import json

import pytest

from scripts.gitlab_create import CurrentRefs, DraftApproval, decode_creation, request_once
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


def _check_description_retry(database, confirmed, initial, retry):
    writes = []

    def create(instance, path, fields):
        writes.append((instance, path, fields))
        return 201, _draft(description="private-sentinel")

    def attempt(options):
        return request_once(
            KEY, ledger=DraftLedger(database, PID), instance=_INSTANCE, approved=_APPROVED,
            current=lambda: _STATE, create=create, **options,
            observe=lambda: (_creation(), _draft()) if confirmed else None,
        )

    expected = True if confirmed else None
    assert attempt(initial) is expected
    assert DraftLedger(database, PID).lookup(KEY) is expected
    saved = database.read_bytes()
    assert attempt(retry) is expected
    assert database.read_bytes() == saved
    return writes


@pytest.mark.parametrize("include_description", [False, True])
@pytest.mark.parametrize("confirmed", [False, True])
def test_description_choice_cannot_reopen_delivery(database, include_description, confirmed):
    writes = _check_description_retry(database, confirmed, {"include_description": include_description},
                                      {"include_description": not include_description})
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


@pytest.mark.parametrize("kind,other,first,second", [
    ("npm-lock", "python-pin",
     "Verify installed copies for both direct and nested dependencies.",
     "Confirm parent constraints and lockfile scope are respected."),
    ("python-pin", "python-hash-pin",
     "Check the exact pinned version and runtime compatibility.",
     "Check other installed copies for conflicts."),
    ("python-hash-pin", "npm-lock",
     "Confirm the trusted wheel origin and approved SHA-256 hash.",
     "Check that the exact pinned version matches the approved pin."),
], ids=["npm-lock", "python-pin", "python-hash-pin"])
@pytest.mark.parametrize("confirmed", [False, True])
def test_review_checklist_cannot_reopen_delivery(database, kind, other, first, second, confirmed):
    writes = _check_description_retry(database, confirmed, {"include_description": True, "review_kind": kind},
                                      {"include_description": True, "review_kind": other})
    description = (
        "This draft proposes a dependency update to address a reported vulnerability. "
        "Human review is required.\n\n"
        "### Review this update\n"
        f"- [ ] {first}\n- [ ] {second}\n"
        "- [ ] Compare baseline and candidate tests and rescan before approval."
    )
    assert writes == [(_INSTANCE, f"/projects/{PID}/merge_requests", {
        "source_branch": SRC, "target_branch": TGT, "title": "Draft: Update dependencies with DepReach",
        "description": description,
    })]


class _ReviewString(str):
    pass


@pytest.mark.parametrize("flag,kind", [
    (True, ""), (True, "NPM-lock"), (True, "npm_lock"), (True, "npm-lock "),
    (True, "npm-lock\n@reviewer"), (True, "private-sentinel"), (True, _ReviewString("npm-lock")),
    (True, 1), (True, False), (True, b"npm-lock"), (True, ["npm-lock"]), (True, {"kind": "npm-lock"}),
    (False, "npm-lock"), (False, "python-pin"), (False, "python-hash-pin"),
    (1, "npm-lock"), ("true", "python-pin"), (None, "python-hash-pin"),
])
def test_invalid_review_options_refuse_before_reservation(database, flag, kind):
    def forbidden(*args):
        pytest.fail("Invalid review options cannot reach host callbacks")

    ledger = DraftLedger(database, PID)
    assert request_once(KEY, ledger=ledger, instance=_INSTANCE, approved=_APPROVED,
                        current=forbidden, create=forbidden, observe=forbidden,
                        include_description=flag, review_kind=kind) is None
    assert ledger.lookup(KEY) is False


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


@pytest.mark.parametrize("with_project_id", [False, True])
@pytest.mark.parametrize("observed", [False, True])
def test_decode_creation_still_requires_independent_observation(database, with_project_id, observed):
    row = _draft(title="Ren\u00e9", authenticated=True)
    if not with_project_id:
        del row["project_id"]
    body = json.dumps(row, ensure_ascii=False).encode()
    headers = [("Content-Type", "application/json; charset=utf-8"), ("content-length", str(len(body)))]
    reply = decode_creation(201, headers, body)
    assert reply == (201, row)
    events = _attempt(database, reply=reply, evidence=(_creation(), _draft()) if observed else None,
                      confirmed=observed)
    assert events == ["check", "write", "observe", "check"]


def test_decode_creation_cannot_select_another_project(database):
    other = _draft(source_project_id=99, target_project_id=99, project_id=99)
    reply = decode_creation(201, [], json.dumps(other).encode())
    assert reply == (201, other)
    assert "observe" not in _attempt(database, reply=reply, evidence=(_creation(), _draft()))


@pytest.mark.parametrize("invalid", [
    "truncated", "array", "two", "duplicate", "nested", "wrong_project", "invalid_project", "missing_iid",
    "closed", "utf8", "size", "header", "length", "pagination", "status", "float_status",
])
def test_decode_creation_uncertain_acknowledgement_recovers_read_only(database, invalid):
    from scripts.gitlab_lookup import decode_page

    raw = json.dumps(_draft()).encode()
    body = {
        "truncated": raw[:-1],
        "array": b"[" + raw + b"]",
        "two": raw + raw,
        "duplicate": br'{"project\u005fid": 99,' + raw[1:],
        "nested": b'{"detail":{"name":1,"name":2},' + raw[1:],
        "wrong_project": json.dumps(_draft(project_id=99)).encode(),
        "invalid_project": json.dumps(_draft(project_id=float(PID))).encode(),
        "missing_iid": b"{}",
        "closed": json.dumps(_draft(state="closed")).encode(),
        "utf8": raw + b"\xff",
    }.get(invalid, raw)
    if invalid == "size":
        body = raw.ljust((1 << 20) + 1)
    headers = {
        "header": [("Content-Type", "application/json"), ("content-type", "application/json")],
        "length": [("Content-Length", str(len(raw) + 1))],
        "pagination": [("X-Next-Page", "")],
    }.get(invalid, [])
    status = {"status": 200, "float_status": 201.0}.get(invalid, 201)
    writes = []

    def create(instance, path, fields):
        writes.append((instance, path))
        return decode_creation(status, headers, body)

    def attempt():
        return request_once(KEY, instance=_INSTANCE, ledger=DraftLedger(database, PID), approved=_APPROVED,
                            current=lambda: _STATE, create=create,
                            observe=lambda: pytest.fail("Ambiguous reply reached confirmation"))

    assert attempt() is None
    restarted = DraftLedger(database, PID)
    assert restarted.lookup(KEY) is None and attempt() is None
    assert writes == [(_INSTANCE, f"/projects/{PID}/merge_requests")]

    # Reconciliation needs independently authenticated creation evidence and a complete fresh read.
    def reconcile(project):
        def read_page(path, params):
            body = json.dumps([_draft(project_id=project)]).encode()
            return decode_page(200, [("X-Page", "1"), ("X-Next-Page", "")], body, page=params["page"])

        return restarted.reconcile(KEY, instance=_INSTANCE, source_branch=SRC, target_branch=TGT,
                                   creation=_creation(), get_page=read_page)

    assert reconcile(PID + 1) is None and restarted.lookup(KEY) is None
    assert reconcile(PID) is True and DraftLedger(database, PID).lookup(KEY) is True
    assert attempt() is True and len(writes) == 1
