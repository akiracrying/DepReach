"""Compare host-authenticated isolated checks for one forward byte-limit export."""
from hashlib import sha256
import json
import re

from scripts import isolated_tests as runner
from scripts import protection_evidence as evidence
from scripts import temporary_protection as protection
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _digest(data):
    return sha256(data).hexdigest()


def _artifacts(root, source, rule, report, scope, folder):
    review = protection.preview(root, source, rule, "limit_bytes", risk_report=report, risk_scope=scope)
    _require({entry.name for entry in folder.iterdir()} == {"candidate.py", "review.json"})
    candidate = _read(folder / "candidate.py", 32768)
    saved = _read(folder / "review.json", 65536)
    original = _read(root / source, 16384)
    _require(saved == (json.dumps(review, sort_keys=True) + "\n").encode()
             and _digest(original) == review["original_sha256"]
             and _digest(candidate) == review["candidate_sha256"])
    snapshots, excluded, _ = runner._snapshots(root, [(root / source, original, candidate)],
                                                (None, None), set())
    _require(excluded == 0)
    return dict(original_sha256=review["original_sha256"], candidate_sha256=review["candidate_sha256"],
                review_sha256=_digest(saved), scope_sha256=_digest(_read(scope, 8192))), snapshots


def compare(root, *, source, rule_path, risk_report, risk_scope, candidate_dir,
            receipt, receipt_sha256, revision, environment_sha256, suite_sha256, tests, regression_sha256):
    """Return only an owner-review recommendation or raise ValueError.

    The host independently authenticates all pins and the isolated runner's
    complete receipt. No evidence is executed or taken as approval.
    """
    try:
        _require(type(receipt) is bytes and 0 < len(receipt) <= 8192)
        for pin in (receipt_sha256, environment_sha256, suite_sha256, regression_sha256):
            _require(type(pin) is str and runner._HEX.fullmatch(pin) and pin != "0" * 64)
        _require(_digest(receipt) == receipt_sha256 and suite_sha256 != regression_sha256)
        _require(type(revision) is str and re.fullmatch("[0-9a-f]{40}", revision) and revision != "0" * 40)
        record = evidence._json(receipt)
        _require(type(record) is dict and runner._matching_suites(record))
        common = dict(revision=revision, environment_sha256=environment_sha256, tests=tests,
                      suite_sha256=suite_sha256, regression_sha256=regression_sha256,
                      status="passed", exit_code=0, skipped=0)
        _require(runner._valid_suite(common))
        before, after = (record[side]["snapshot_sha256"] for side in ("before", "after"))
        fields = ("original_sha256", "candidate_sha256", "review_sha256", "scope_sha256")
        artifacts = {key: record[key] for key in fields}
        expected = dict(
            schema="depreach.protection-checks.v1", **artifacts,
            before=dict(**common, snapshot_sha256=before, regression="failed", reason="oversize_forwarded"),
            after=dict(**common, snapshot_sha256=after, regression="passed", reason=None),
        )
        # JSON serialization distinguishes booleans and floats from integer counts.
        _require(json.dumps(record, sort_keys=True) == json.dumps(expected, sort_keys=True))
        root, report, folder = (_root(_local(p)) for p in (root, risk_report, candidate_dir))
        _require(all(not folder.resolve().is_relative_to(p.resolve()) for p in (root, report)))
        args = root, source, _local(rule_path), report, _local(risk_scope), folder
        # Check again after reading the tree to catch changes during comparison.
        for _ in range(2):
            _require(_artifacts(*args) == (artifacts, [before, after]))
        return "recommend_owner_review"
    except Exception:
        pass
    raise ValueError("Protection review withheld")
