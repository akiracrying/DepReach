"""Read-only, path-free handoff for a verified temporary protection removal."""
from scripts import protection_checks as checks
from scripts.protection_cleanup_preview import _verified


def handoff(**inputs):
    """Revalidate the local evidence and project only pending review metadata."""
    try:
        packet, _ = _verified(inputs)
        receipt = checks._authenticated((inputs["receipt"], inputs["receipt_sha256"]))
        return dict(
            schema="depreach.protection-handoff.v1",
            forward_sha256=packet["forward_sha256"], cleanup_sha256=receipt["packet_sha256"],
            scope_sha256=packet["scope_sha256"], current_sha256=packet["current_sha256"],
            project_numbers=[item["project_number"] for item in packet["installations"]],
            run_id=receipt["run_id"], scanned_on=receipt["scanned_on"],
            summary_sha256=receipt["summary_sha256"], snapshot_sha256=receipt["snapshot_sha256"],
            review_by=packet["review_by"], owner_approval="pending", merge="pending",
        )
    except Exception:
        pass
    raise ValueError("Cleanup handoff withheld")
