"""Verify an independently attested offline rescan of a restored candidate."""
from datetime import datetime, timezone
import json
import re

from scripts import isolated_tests as runner
from scripts import protection_checks as checks
from scripts import protection_cleanup as cleanup
from scripts import protection_cleanup_review as review
from scripts import protection_evidence as evidence
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _candidate(folder, inputs, packet, receipt):
    source = inputs["source"]
    restored = _read(folder / source, 16384)
    guarded = _read(_local(inputs["root"]) / source, 32768)
    _require(checks._digest(restored) == packet["candidate_sha256"]
             and checks._digest(guarded) == packet["original_sha256"])
    # Reverse the isolated substitution in memory to check the entire tree,
    # including paths and executable bits, against both tested copies.
    snapshots, excluded, _ = runner._snapshots(folder, [(folder / source, restored, guarded)], (None, None), set())
    after = checks._authenticated(inputs["after_suite"])
    before = checks._authenticated(inputs["before_suite"])
    _require(not excluded and snapshots == [after["snapshot_sha256"], before["snapshot_sha256"]]
             and snapshots[0] == receipt["snapshot_sha256"] and snapshots[0] != snapshots[1])


def _scan(folder, report, advisories, inputs, packet, receipt):
    raw = _read(advisories, 8 << 20)
    summary, read, files, index = cleanup._current(report, receipt["summary_sha256"], raw)
    _require(summary["errors"] == [] and summary["scope"] == "declarative_inventory"
             and summary["policy"]["fail_on"] == "any" and summary["policy"]["require_complete"] is True
             and summary["policy"]["new_only"] is False and summary["policy"]["triggered"] is False)
    upgraded = _local(inputs["current_report"])
    current, _ = read(upgraded / "summary.json")
    _require(files[upgraded / "summary.json"][1] == packet["current_sha256"])
    _require(all(summary[key] == current[key] for key in (
        "projects", "projects_scanned", "versions_checked", "python_version", "target_os", "target_cpu", "libc")))
    scope = _read(_local(inputs["scope"]), 65536)
    _require(checks._digest(scope) == packet["scope_sha256"])
    selections = evidence._json(scope)["installations"]
    owner, = [item for item in selections if review._number(item) == packet["project_number"]]
    evidence._inventory(folder, report, summary, read, owner, inputs["source"])
    prior = _local(inputs["prior_report"])
    for item in selections:
        path = item["project"] + "/sbom.json"
        old, _ = read(prior / path)
        new, _ = read(report / path)
        cleanup._transition(cleanup.Installation(**item), old, new, index, packet["advisory"])
    for path, (_, digest) in files.items():
        _require(checks._digest(_read(path, 8 << 20)) == digest)
    _require(_read(advisories, 8 << 20) == raw)


def eligible(*, review_inputs, packet, candidate_root, report, advisories, run_id, receipt, receipt_sha256):
    """Return only owner-review eligibility. The host authenticates the run and its unique ID."""
    try:
        attested = checks._authenticated((receipt, receipt_sha256))
        _require(attested.keys() == {"run_id", "scanned_on", "packet_sha256", "snapshot_sha256", "summary_sha256"})
        _require(type(run_id) is str and re.fullmatch("[a-zA-Z0-9_-]{1,128}", run_id)
                 and attested["run_id"] == run_id
                 and attested["scanned_on"] == datetime.now(timezone.utc).date().isoformat())
        pinned = checks._authenticated((packet, attested["packet_sha256"]))
        expected = review.owner_packet(**review_inputs)
        _require(json.dumps(pinned, sort_keys=True) == json.dumps(expected, sort_keys=True))
        folder, report = (_root(_local(p)) for p in (candidate_root, report))
        existing = [_root(_local(review_inputs[key])).resolve() for key in
                    ("root", "prior_report", "current_report", "candidate_dir")]
        for path in (folder.resolve(), report.resolve()):
            _require(all(not path.is_relative_to(p) and not p.is_relative_to(path) for p in existing))
            existing.append(path)
        advisories = _local(advisories)
        _read(advisories, 8 << 20)
        _require(all(not advisories.resolve().is_relative_to(p) for p in existing))
        _candidate(folder, review_inputs, expected, attested)
        _scan(folder, report, advisories, review_inputs, expected, attested)
        _candidate(folder, review_inputs, expected, attested)
        return True
    except Exception:
        return False
