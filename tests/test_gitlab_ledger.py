"""Offline checks for a trusted host's GitLab draft reservations."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from scripts.gitlab_ledger import DraftLedger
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
