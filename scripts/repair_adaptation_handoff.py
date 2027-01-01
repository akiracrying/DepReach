"""Read-only operator review for an authenticated adaptation and offline rescan."""
from scripts import repair_adaptation_rescan as rescan
from scripts.protection_checks import _digest


_RESULTS = ("original_suite", "original_regression", "adapted_suite", "adapted_regression")


def handoff(**inputs):
    """Emit only fixed labels and fingerprints after replaying the complete chain."""
    try:
        host, review = rescan._replay(**inputs)
        checks = inputs["checks"]
        return dict(
            schema="depreach.adaptation-handoff.v1", original_failure="after_failed",
            changed_classes=["dependency_manifest", "python_wrapper"],
            original_risk="open", operator_approval="pending", merge="pending",
            coverage="declared_pins_only", transitive_closure="unproven",
            isolated_checks={key: dict(status="passed", sha256=_digest(checks[key][0])) for key in _RESULTS},
            failure_sha256=review["failure_sha256"], review_sha256=host["review_sha256"],
            receipt_sha256=_digest(inputs["receipt"]), rescan_sha256=host["summary_sha256"],
            adapted_sha256=host["snapshot_sha256"], adapted_build_sha256=host["build_sha256"],
        )
    except Exception:
        pass
    raise ValueError("Adaptation handoff withheld")
