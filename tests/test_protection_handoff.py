"""Exercise pending review with disposable two-service reports."""
from datetime import datetime
import json

import pytest

from scripts import temporary_protection
from scripts.protection_handoff import handoff
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import measured, rehearsal
from tests.test_protection_cleanup import _reports
from tests.test_protection_cleanup_preview import clean
from tests.test_protection_cleanup_review import linked
from tests.test_protection_rescan import _attest, _scan, rescan


def refused(args):
    with pytest.raises(ValueError, match="^Cleanup handoff withheld$") as exc:
        handoff(**args)
    assert exc.value.__context__ is None


def test_pending_only(clean, tmp_path, monkeypatch):
    before = snapshot(tmp_path)
    packet = json.loads(clean["packet"])
    receipt = json.loads(clean["receipt"])
    result = handoff(**clean)
    assert result == dict(
        schema="depreach.protection-handoff.v1",
        forward_sha256=clean["review_inputs"]["forward_sha256"], cleanup_sha256=receipt["packet_sha256"],
        scope_sha256=packet["scope_sha256"], current_sha256=packet["current_sha256"],
        project_numbers=[1, 2], run_id=clean["run_id"], scanned_on=receipt["scanned_on"],
        summary_sha256=receipt["summary_sha256"], snapshot_sha256=receipt["snapshot_sha256"],
        review_by=packet["review_by"], owner_approval="pending", merge="pending",
    )
    refused(dict(clean, run_id="different"))
    refused(_attest(clean, packet_sha256="0" * 64))
    refused(dict(clean, review_inputs=dict(clean["review_inputs"], forward_sha256="0" * 64)))

    class Expired(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(9999, 1, 1, tzinfo=tz)

    monkeypatch.setattr(temporary_protection, "datetime", Expired)
    refused(clean)
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("variant", ["mixed", "replacement"])
def test_changed_service_even_with_fresh_receipt(rescan, tmp_path, variant):
    base = tmp_path / "changed"
    base.mkdir()
    other = _reports(base, variant)
    root = other["root"]
    (root / other["source"]).write_bytes((rescan["candidate_root"] / other["source"]).read_bytes())
    _scan(root, rescan["advisories"], rescan["report"], int(variant == "mixed"))
    refused(_attest(rescan))
