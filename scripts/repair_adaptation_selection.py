"""Local read-only diagnosis and selection of one approved Python call rename."""
from scripts import repair_adaptation as adaptation


def preview(**inputs):
    """Check the exact rename in memory without exposing any supplied text."""
    try:
        adaptation._plan(inputs)
    except Exception:
        return dict(diagnosis="unconfirmed", eligible=False, adaptation="withheld",
                    next_action="review_evidence", risk="open")
    return dict(diagnosis="after_failed", eligible=True, adaptation="single_python_call_rename",
                next_action="stage_for_isolated_checks", risk="open")
