"""Rescan authored temporary copies with the offline CI command."""
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from subprocess import PIPE, Popen
import sys

import pytest

from scripts import ci, protection_cleanup_review, protection_rescan as api
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import _pair, measured, rehearsal
from tests.test_protection_cleanup_review import linked
from tests.test_protection_evidence import _digest, _read, _write
from tests.test_temporary_protection import PROTECTED


def _scan(root, advisories, report, expected=0):
    command = [sys.executable, "-B", "-m", "scripts.ci", str(root), "--offline",
               "--advisories", str(advisories), "--require-complete", "--fail-on", "any", "-o", str(report)]
    with Popen(command, cwd=Path(__file__).resolve().parents[1], stdout=PIPE, stderr=PIPE) as process:
        _, error = process.communicate(timeout=60)
    assert process.returncode == expected, error


def _attest(args, **changes):
    record = dict(run_id=args["run_id"], scanned_on=datetime.now(timezone.utc).date().isoformat(),
                  packet_sha256=api.checks._digest(args["packet"]),
                  snapshot_sha256=json.loads(args["review_inputs"]["after_suite"][0])["snapshot_sha256"],
                  summary_sha256=_digest(args["report"] / "summary.json"))
    raw, pin = _pair(record | changes)
    return dict(args, receipt=raw, receipt_sha256=pin)


@pytest.fixture
def rescan(tmp_path, linked):
    folder = shutil.copytree(linked["root"], tmp_path / "restored")
    (folder / linked["source"]).write_bytes((linked["candidate_dir"] / "candidate.py").read_bytes())
    packet, _ = _pair(protection_cleanup_review.owner_packet(**linked))
    return dict(review_inputs=linked, candidate_root=folder, packet=packet, advisories=linked["snapshot"],
                report=tmp_path / "fresh", run_id="offline-42")


def test_complete_rescan_checks_both_services_without_writes(rescan, tmp_path, monkeypatch):
    _scan(rescan["candidate_root"], rescan["advisories"], rescan["report"])
    args = _attest(rescan)
    assert _read(args["report"] / "summary.json")["projects_scanned"] == 2
    before = snapshot(tmp_path)
    monkeypatch.setattr(ci, "main", lambda *a: pytest.fail("No scan inside the reader"))
    assert api.eligible(**args) is True
    assert snapshot(tmp_path) == before
    assert not api.eligible(**dict(args, receipt_sha256="0" * 64))
    assert not api.eligible(**dict(args, run_id="new-run"))
    assert not api.eligible(**_attest(args, scanned_on="2000-01-01"))
    assert not api.eligible(**_attest(args, snapshot_sha256=json.loads(
        args["review_inputs"]["before_suite"][0])["snapshot_sha256"]))
    assert not api.eligible(**_attest(dict(args, report=args["review_inputs"]["current_report"])))
    assert not api.eligible(**_attest(dict(args, packet=_pair(dict(json.loads(args["packet"]), approval="yes"))[0])))
    (args["report"] / "summary.json").write_bytes(b"{}")
    assert not api.eligible(**args)


@pytest.mark.parametrize("case", ["protected", "drift", "partial", "replacement", "reappeared", "missing_advisory"])
def test_negative_rescan_even_with_new_report_pin(rescan, tmp_path, case):
    root, inputs = rescan["candidate_root"], rescan["review_inputs"]
    scan_root = root
    if case == "protected":
        (root / inputs["source"]).write_bytes(PROTECTED)
    elif case == "drift":
        (root / "worker/other.py").write_bytes(b"pass\n")
    elif case == "partial":
        scan_root = root / "web"
    elif case == "replacement":
        other = shutil.copytree(root, tmp_path / "other")
        for name in ("uv.lock", "pyproject.toml"):
            path = other / "worker" / name
            path.write_bytes(path.read_bytes().replace(b"demo-app", b"replacement"))
        scan_root = other
    else:
        rows = _read(inputs["snapshot"])
        if case == "reappeared":
            rows[0]["affected"][0]["ranges"][0]["events"][1]["fixed"] = "1.2.0"
        else:
            rows[0]["id"] = "OTHER"
        rescan["advisories"] = _write(tmp_path / "latest.json", rows)
    _scan(scan_root, rescan["advisories"], rescan["report"], int(case == "reappeared"))
    assert not api.eligible(**_attest(rescan))
