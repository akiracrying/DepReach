"""Only fixed terms and exact evidence fingerprints can leave the local review."""
import json

import pytest

from scripts import repair_adaptation_handoff as api
from tests.test_ci import repo
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import digest, failed
from tests.test_repair_adaptation_checks import results
from tests.test_repair_adaptation_rescan import attest, fresh


pytestmark = pytest.mark.usefixtures("offline")


def test_bounded_pending_review(fresh, tmp_path):
    inputs = attest(dict(fresh, run_id="private-sentinel"))
    before = snapshot(tmp_path)
    result = api.handoff(**inputs)
    checks = inputs["checks"]
    assert result == dict(
        schema="depreach.adaptation-handoff.v1", original_failure="after_failed",
        changed_classes=["dependency_manifest", "python_wrapper"], operator_approval="pending",
        merge="pending", original_risk="open", coverage="declared_pins_only", transitive_closure="unproven",
        isolated_checks={k: dict(status="passed", sha256=checks[k][1]) for k in (
            "original_suite", "original_regression", "adapted_suite", "adapted_regression")},
        failure_sha256=checks["inputs"]["failure_sha256"], review_sha256=digest(checks["destination"] / "review.json"),
        receipt_sha256=inputs["receipt_sha256"], rescan_sha256=digest(inputs["report"] / "summary.json"),
        adapted_sha256=json.loads(checks["adapted_suite"][0])["snapshot_sha256"],
        adapted_build_sha256=checks["adapted_build_sha256"])
    assert len(json.dumps(result)) < 1536
    assert snapshot(tmp_path) == before


def test_revalidate_each_handoff(fresh):
    checks = fresh["checks"]
    for path in (checks["inputs"]["run"] / "verification.json", checks["destination"] / "candidate/app.py",
                 fresh["report"] / "project-0001/sbom.json"):
        raw = path.read_bytes()
        path.write_bytes(b"private-sentinel")
        with pytest.raises(ValueError, match="^Adaptation handoff withheld$") as exc:
            api.handoff(**fresh)
        assert exc.value.__context__ is None
        path.write_bytes(raw)
    with pytest.raises(ValueError):
        api.handoff(**dict(fresh, checks=dict(checks, adapted_regression=None)))
