"""Read independently authenticated suite and regression results for one rename."""
import re

from scripts import repair_adaptation as adaptation, repair_rank
from scripts.protection_checks import _authenticated, _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _require


def _passed(pair, expected):
    record = _authenticated(pair)
    _require(record.keys() == expected.keys())
    _require(all(type(record[k]) is type(v) and record[k] == v for k, v in expected.items()))


def compare_results(*, inputs, destination, attempt_id, environment_sha256, suite_sha256, tests,
                    original_build_sha256, adapted_build_sha256,
                    original_suite, original_regression, adapted_suite, adapted_regression):
    """Treat all expected identities and pins as trusted host inputs, never as project claims."""
    try:
        _require(type(attempt_id) is str and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", attempt_id))
        _require(type(tests) is int and 1 <= tests <= 10_000_000)
        for pin in (environment_sha256, suite_sha256, original_build_sha256, adapted_build_sha256):
            _require(type(pin) is str and pin != "0" * 64 and re.fullmatch(r"[a-f0-9]{64}", pin))
        _require(original_build_sha256 != adapted_build_sha256)
        directory = _root(_local(destination))
        for key in ("root", "run"):
            other = _root(_local(inputs[key])).resolve()
            _require(not directory.resolve().is_relative_to(other) and not other.is_relative_to(directory.resolve()))
        review = adaptation._verify(directory, inputs)
        _require(suite_sha256 != review["regression_sha256"])
        evidence = review["evidence"]
        reader = repair_rank._Reader(repair_rank._MAX_RUN)
        verification, pin = reader(_local(inputs["run"]) / "verification.json")
        _require(pin == evidence["verification_sha256"])
        before = verification["before"]
        if "tests" in before or "suite_sha256" in before:
            _require(type(before["tests"]) is int and before["tests"] == tests
                     and before["suite_sha256"] == suite_sha256)
        reader.confirm()
        for side, snapshot, build, suite, regression in (
            ("original", evidence["baseline_sha256"], original_build_sha256, original_suite, original_regression),
            ("adapted", review["adapted_sha256"], adapted_build_sha256, adapted_suite, adapted_regression),
        ):
            shared = dict(schema="depreach.rename-check.v1", attempt_id=attempt_id, side=side,
                          revision=evidence["revision"], review_sha256=_digest(adaptation._payload(review)),
                          environment_sha256=environment_sha256, snapshot_sha256=snapshot, build_sha256=build,
                          status="passed", exit_code=0, skipped=0)
            _passed(suite, dict(shared, suite_sha256=suite_sha256, tests=tests))
            _passed(regression, dict(shared, regression_sha256=review["regression_sha256"], tests=1))
        return "recommend_human_review_and_fresh_rescan"
    except Exception:
        pass
    raise ValueError("Adaptation review withheld")
