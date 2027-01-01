"""Compare host-authenticated isolated results for a verified inverse export."""
import json
import re

from scripts import isolated_tests as runner
from scripts import protection_checks as checks
from scripts import protection_cleanup as cleanup
from scripts import protection_evidence as evidence
from scripts import temporary_protection as protection
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _read, _require


def _verify(root, source, rule, prior, current, snapshot, scope, folder, artifacts, snapshots):
    raw = _read(scope, 65536)
    _require(checks._digest(raw) == artifacts["scope_sha256"])
    pins = evidence._json(raw)
    _require(type(pins) is dict and pins.keys() == {
        "prior_sha256", "current_sha256", "rule_sha256", "scanned_on", "installations"})
    records = pins.pop("installations")
    _require(type(records) is list and 1 <= len(records) <= 16)
    restored = cleanup.propose(
        root, source=source, rule_path=rule, prior_report=prior, current_report=current,
        snapshot=snapshot, installations=tuple(cleanup.Installation(**item) for item in records), **pins)
    review = protection.preview(root, source, rule, "limit_bytes", inverse=True)
    protected = _read(root / source, 32768)
    _require({item.name for item in folder.iterdir()} == {"candidate.py", "review.json"})
    saved = _read(folder / "review.json", 65536)
    _require(saved == (json.dumps(review, sort_keys=True) + "\n").encode()
             and checks._digest(saved) == artifacts["review_sha256"]
             and _read(folder / "candidate.py", 16384) == restored
             and checks._digest(protected) == artifacts["original_sha256"] == review["original_sha256"]
             and checks._digest(restored) == artifacts["candidate_sha256"] == review["candidate_sha256"])
    actual, excluded, _ = runner._snapshots(root, [(root / source, protected, restored)], (None, None), set())
    _require(not excluded and actual == snapshots)


def compare_results(root, *, source, rule_path, prior_report, current_report, snapshot, scope, candidate_dir,
                    before_suite, before_regression, after_suite, after_regression,
                    revision, environment_sha256, suite_sha256, tests, regression_sha256):
    """Require the same passing safety test with and without the guard after upgrade.

    The host authenticates the cleanup scope, all pins and four result pairs.
    A recommendation never authorizes removal.
    """
    try:
        artifacts, before = checks._separate("before", before_suite, before_regression)
        other, after = checks._separate("after", after_suite, after_regression)
        _require(artifacts == other and runner._matching_suites(dict(before=before, after=after)))
        for pin in (environment_sha256, suite_sha256, regression_sha256):
            _require(type(pin) is str and runner._HEX.fullmatch(pin) and pin != "0" * 64)
        _require(type(revision) is str and re.fullmatch("[0-9a-f]{40}", revision) and revision != "0" * 40)
        _require(type(tests) is int and suite_sha256 != regression_sha256)
        snapshots = []
        for row in (before, after):
            _require(row["revision"] == revision and row["environment_sha256"] == environment_sha256
                     and row["suite_sha256"] == suite_sha256 and row["tests"] == tests
                     and row["status"] == "passed" and type(row["exit_code"]) is int and row["exit_code"] == 0
                     and type(row["skipped"]) is int and row["skipped"] == 0
                     and row["regression_sha256"] == regression_sha256
                     and row["regression"] == "passed" and row["reason"] is None)
            snapshots.append(row["snapshot_sha256"])

        root, prior, current, folder = (_root(_local(p)) for p in (root, prior_report, current_report, candidate_dir))
        scope, rule, snapshot = map(_local, (scope, rule_path, snapshot))
        _require(type(source) is str)
        _read(scope, 65536)
        for directory in (root, prior, current):
            _require(not folder.resolve().is_relative_to(directory.resolve())
                     and not scope.resolve().is_relative_to(directory.resolve()))
        for _ in range(2):
            _verify(root, source, rule, prior, current, snapshot, scope, folder, artifacts, snapshots)
        return "recommend_owner_review"
    except Exception:
        pass
    raise ValueError("Cleanup review withheld")
