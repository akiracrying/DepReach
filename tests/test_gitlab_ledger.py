"""Offline checks for a trusted host's GitLab draft reservations."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from scripts.gitlab_ledger import CreationRecord, DraftLedger
from tests.test_gitlab_sca import _example_delta, no_network, offline, prepared_npm_example

KEY = ("a" * 40, "b" * 40, "c" * 64)


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "drafts.sqlite"
    DraftLedger.initialize(path)
    return path


def test_restart_separates_projects_and_receipts(database):
    calls = []

    def send(identity):
        calls.append(identity)
        return True

    ledger = DraftLedger(database, 1)
    assert ledger.lookup(KEY) is False
    assert ledger.request_once(KEY, send) is True
    restarted = DraftLedger(database, 1)
    assert restarted.lookup(KEY) is True
    restarted.request_once(KEY, send)
    assert DraftLedger(database, 2).lookup(KEY) is False
    assert restarted.lookup((*KEY[:2], "d" * 64)) is False
    assert calls == [KEY]
    with pytest.raises(FileExistsError):
        DraftLedger.initialize(database)
    assert ledger.lookup(KEY) is True


@pytest.mark.parametrize("reply", [False, None, 1, "true", TimeoutError()])
def test_uncertain_delivery_survives_restart(database, reply):
    calls = []

    def send(identity):
        calls.append(identity)
        if isinstance(reply, Exception):
            raise reply
        return reply

    ledger = DraftLedger(database, 5)
    assert ledger.confirm(KEY) is None
    assert ledger.lookup(KEY) is False
    assert ledger.request_once(KEY, send) is None
    restarted = DraftLedger(database, 5)
    assert restarted.lookup(KEY) is None
    assert restarted.request_once(KEY, send) is None
    assert calls == [KEY]
    assert restarted.confirm(KEY) is True
    assert restarted.confirm(KEY) is True
    assert ledger.lookup(KEY) is True


def test_concurrent_retry_while_transport_is_in_flight(database):
    started, release = Event(), Event()
    calls = []

    def send(identity):
        calls.append(identity)
        started.set()
        return release.wait(10)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(DraftLedger(database, 1).request_once, KEY, send)
        try:
            assert started.wait(5)
            other = DraftLedger(database, 1)
            assert other.lookup(KEY) is None
            assert other.request_once(KEY, calls.append) is None
            assert DraftLedger(database, 2).request_once(KEY, lambda _: True) is True
        finally:
            release.set()
        assert future.result(timeout=5) is True
    assert calls == [KEY]


@pytest.mark.parametrize("key", [None, list(KEY), KEY[:2], (KEY[0], KEY[0], KEY[2]),
                                 ("0" * 40, *KEY[1:]), (*KEY[:2], "Z" * 64)])
def test_invalid_identity_never_delivers(database, key):
    ledger = DraftLedger(database, 1)
    assert ledger.lookup(key) is None
    assert ledger.request_once(key, lambda _: pytest.fail("unexpected write")) is None
    assert ledger.confirm(key) is None


def test_missing_or_unprovisioned_state_is_not_absence(tmp_path):
    path = tmp_path / "absent.sqlite"
    ledger = DraftLedger(path, 1)
    for create in (False, True):
        if create:
            path.touch()
        assert ledger.lookup(KEY) is None
        assert ledger.request_once(KEY, lambda _: pytest.fail("unexpected write")) is None
        assert path.exists() is create


@pytest.mark.parametrize("project", [True, 0, -1, "1", 2**63])
def test_invalid_project(database, project):
    with pytest.raises(ValueError):
        DraftLedger(database, project)


def test_gitlab_handoff_recovers_after_lost_response(database, prepared_npm_example):
    from scripts.gitlab_sca import request_draft

    root, _, candidate, approval = prepared_npm_example
    parent, pin = root.parent, "b" * 40
    deliveries = []

    def deliver(identity):
        deliveries.append(identity)
        raise TimeoutError

    def stage(proposal):
        name, before, after = proposal
        assert (root / name).read_bytes() == before and (candidate / name).read_bytes() == after
        return candidate, pin, _example_delta(root, candidate, approval[0], pin)

    def attempt(number):
        host = DraftLedger(database, 1)
        return request_draft(
            root=root, output=parent / f"attempt-{number}", revision=approval[0], approval=lambda: approval,
            profile="node:test", cache=parent / "archives", advisories=parent / "advisories.json",
            releases=parent / "releases.json", stage=stage, lookup=host.lookup,
            request_once=lambda key: host.request_once(key, deliver),
        )

    assert attempt(1) == "unknown"
    assert attempt(2) == "unknown"
    assert deliveries == [(approval[0], pin, approval[1])]
    assert DraftLedger(database, 1).confirm(deliveries[0]) is True
    assert attempt(3) == "existing"
    assert len(deliveries) == 1


def test_database_with_missing_unique_key_blocks_every_attempt(tmp_path):
    import sqlite3
    from contextlib import closing

    path = tmp_path / "incomplete.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE drafts (project_id, base_sha, candidate_sha, receipt_sha256, state)")
        db.execute("PRAGMA user_version = 1")
    deliveries = []
    for _ in range(2):
        ledger = DraftLedger(path, 1)
        assert ledger.lookup(KEY) is None
        assert ledger.request_once(KEY, deliveries.append) is None
        assert ledger.confirm(KEY) is None
    assert deliveries == []


SCOPE = dict(instance="gl", source_branch="topic", target_branch="main")


def _creation(**overrides):
    fields = dict(**SCOPE, project_id=1, identity=KEY, iid=1)
    return CreationRecord(**(fields | overrides))


def _page(**overrides):
    row = dict(iid=1, source_project_id=1, target_project_id=1,
               source_branch="topic", target_branch="main",
               sha=KEY[1], state="opened", draft=True)
    return 200, [row | overrides], ""


def test_reconcile_requires_existing_reservation_and_storage(database):
    ledger = DraftLedger(database, 1)
    args = dict(**SCOPE, creation=_creation(), get_page=lambda *_: _page())
    assert ledger.reconcile(KEY, **args) is None
    assert ledger.lookup(KEY) is False
    ledger.request_once(KEY, lambda _: None)
    database.unlink()
    assert ledger.reconcile(KEY, **args) is None
    assert not database.exists()


@pytest.mark.parametrize("bad", [
    {"iid": True}, {"iid": 0}, {"iid": "1"}, {"project_id": True},
    {"project_id": 2}, {"instance": "other"}, {"source_branch": "other"},
    {"target_branch": "other"}, {"identity": (KEY[0], KEY[1], "d" * 64)},
    {"identity": ("d" * 40, *KEY[1:])}, {"identity": list(KEY)},
])
def test_reconcile_rejects_bad_creation_before_lookup(database, bad):
    ledger = DraftLedger(database, 1)
    ledger.request_once(KEY, lambda _: None)
    for record in (None, bad, _creation(**bad)):
        assert ledger.reconcile(KEY, **SCOPE, creation=record,
                                get_page=lambda *_: pytest.fail("unexpected read")) is None
    assert ledger.lookup(KEY) is None


@pytest.mark.parametrize("reply", [
    _page(iid=2), _page(iid=True), _page(source_project_id=2), _page(sha="d" * 40),
    (200, [], ""), (500, [], ""), (200, _page()[1], "3"), TimeoutError(),
])
def test_reconcile_keeps_uncertain_reservation(database, reply):
    ledger = DraftLedger(database, 1)
    ledger.request_once(KEY, lambda _: None)

    def get_page(*_):
        if isinstance(reply, Exception):
            raise reply
        return reply

    assert ledger.reconcile(KEY, **SCOPE, creation=_creation(), get_page=get_page) is None
    assert ledger.lookup(KEY) is None
    assert ledger.request_once(KEY, lambda _: pytest.fail("second send")) is None


def test_concurrent_reconciliation_and_replay_write_once(database, monkeypatch):
    from contextlib import contextmanager

    ledger = DraftLedger(database, 1)
    ledger.request_once(KEY, lambda _: None)
    changes = []
    connect = ledger._connect

    @contextmanager
    def track(path):
        with connect(path) as db:
            yield db
            changes.append(db.total_changes)

    monkeypatch.setattr(ledger, "_connect", track)

    def reconcile(_):
        return ledger.reconcile(KEY, **SCOPE, creation=_creation(), get_page=lambda *_: _page())

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert all(result is True for result in list(pool.map(reconcile, range(4))))
    assert reconcile(None) is True
    assert ledger.confirm(KEY) is True
    assert sum(changes) == 1
    assert DraftLedger(database, 1).lookup(KEY) is True


@pytest.mark.parametrize("fields,expected", [
    ({}, True), ({"project_id": 1}, True), ({"project_id": 2}, None),
    ({"project_id": None}, None), ({"project_id": True}, None),
    ({"project_id": 1.0}, None), ({"project_id": "1"}, None),
])
def test_reconcile_checks_optional_project_id_before_confirmation(database, fields, expected):
    sends = []
    ledger = DraftLedger(database, 1)
    assert ledger.request_once(KEY, sends.append) is None
    assert ledger.lookup(KEY) is None
    assert ledger.reconcile(KEY, **SCOPE, creation=_creation(), get_page=lambda *_: _page(**fields)) is expected
    reopened = DraftLedger(database, 1)
    assert reopened.lookup(KEY) is expected
    assert reopened.request_once(KEY, sends.append) is expected
    assert sends == [KEY]
