"""Durable GitLab draft reservations for one trusted, single-host service."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import re
import sqlite3
import stat

from scripts.gitlab_lookup import lookup_draft


@dataclass(frozen=True, slots=True)
class CreationRecord:
    """Trusted host evidence from authenticated creation, never from list data."""

    instance: str
    project_id: int
    identity: tuple[str, str, str]
    source_branch: str
    target_branch: str
    iid: int


_SCHEMA = """
CREATE TABLE drafts (
    project_id INTEGER NOT NULL,
    base_sha TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'confirmed')),
    PRIMARY KEY (project_id, base_sha, candidate_sha, receipt_sha256)
) WITHOUT ROWID
"""
_WHERE = "WHERE project_id=? AND base_sha=? AND candidate_sha=? AND receipt_sha256=?"
_ERRORS = (OSError, sqlite3.Error, ValueError)


class DraftLedger:
    """One protected local database per GitLab instance, shared across retries."""

    def __init__(self, path: Path, project_id: int):
        if type(project_id) is not int or not 0 < project_id < 2**63:
            raise ValueError("Expected a positive numeric GitLab project ID")
        self.path = path.absolute()
        self.project_id = project_id

    @staticmethod
    @contextmanager
    def _connect(path, *, provisioning=False):
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("Expected a regular database file")
        # Never recreate a lost ledger on a retry.
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=2)) as db:
            db.execute("PRAGMA trusted_schema = OFF")
            db.execute("PRAGMA synchronous = FULL")
            if not provisioning:
                version = db.execute("PRAGMA user_version").fetchone()
                schema = db.execute(
                    "SELECT sql FROM sqlite_master WHERE tbl_name='drafts' AND type IN ('table', 'trigger')"
                ).fetchall()
                if version != (1,) or len(schema) != 1 or (schema[0][0] or "").strip() != _SCHEMA.strip():
                    raise ValueError("Unrecognized draft database")
            with db:
                yield db

    @classmethod
    def initialize(cls, path: Path):
        """Provision once in a trusted directory. Never reset an existing ledger."""
        path = path.absolute()
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
        with cls._connect(path, provisioning=True) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(_SCHEMA)
            db.execute("PRAGMA user_version = 1")

    def _key(self, identity):
        if type(identity) is not tuple or len(identity) != 3:
            raise ValueError("Expected a draft identity")
        for value, size in zip(identity, (40, 40, 64)):
            if (type(value) is not str or len(value) != size or value == "0" * size
                    or not re.fullmatch("[0-9a-f]+", value)):
                raise ValueError("Invalid draft identity")
        if identity[0] == identity[1]:
            raise ValueError("Expected a distinct candidate revision")
        return (self.project_id, *identity)

    def lookup(self, identity) -> bool | None:
        """Return historical delivery, absence or unresolved state."""
        try:
            key = self._key(identity)
            with self._connect(self.path) as db:
                row = db.execute("SELECT state FROM drafts " + _WHERE, key).fetchone()
            if row is None:
                return False
            return True if row == ("confirmed",) else None
        except _ERRORS:
            return None

    def request_once(self, identity, deliver) -> bool | None:
        """Reserve before sending. A lost response requires reconciliation."""
        if not callable(deliver):
            return None
        try:
            key = self._key(identity)
            with self._connect(self.path) as db:
                result = db.execute(
                    "INSERT INTO drafts VALUES (?, ?, ?, ?, 'pending') "
                    "ON CONFLICT(project_id, base_sha, candidate_sha, receipt_sha256) DO NOTHING", key)
                claimed = result.rowcount == 1
        except _ERRORS:
            return None
        if not claimed:
            return True if self.lookup(identity) is True else None
        # The reservation has committed. No SQL lock is held during transport.
        try:
            delivered = deliver(identity)
        except Exception:
            return None
        return self.confirm(identity) if delivered is True else None

    def confirm(self, identity) -> bool | None:
        """Record independent positive delivery evidence for a reserved identity."""
        try:
            key = self._key(identity)
            with self._connect(self.path) as db:
                updated = db.execute(
                    "UPDATE drafts SET state='confirmed' " + _WHERE + " AND state='pending'", key)
                if updated.rowcount == 1:
                    return True
                row = db.execute("SELECT state FROM drafts " + _WHERE, key).fetchone()
                return True if row == ("confirmed",) else None
        except _ERRORS:
            return None

    def reconcile(self, identity, *, instance, source_branch, target_branch,
                  creation: CreationRecord, get_page) -> bool | None:
        """Confirm historical delivery only for an independently bound draft.

        The trusted host supplies the ledger's instance, expected branches and
        authenticated creation record. This method does not authenticate inputs.
        An open draft alone never authorizes confirmation or a second delivery.
        """
        try:
            key = self._key(identity)
            if type(creation) is not CreationRecord or self._key(creation.identity) != key:
                return None
        except ValueError:
            return None
        for expected, recorded in ((instance, creation.instance),
                                   (source_branch, creation.source_branch),
                                   (target_branch, creation.target_branch)):
            if (type(expected) is not str or not expected.strip()
                    or type(recorded) is not str or recorded != expected):
                return None
        if (type(creation.project_id) is not int or creation.project_id != self.project_id
                or type(creation.iid) is not int or creation.iid <= 0):
            return None
        observed = lookup_draft(
            get_page, project_id=self.project_id, source_branch=source_branch,
            target_branch=target_branch, candidate_sha=identity[1],
        )
        if type(observed) is not int or observed != creation.iid:
            return None
        return self.confirm(identity)
