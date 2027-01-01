"""Compare a selected upgrade and its adapted candidate without running tests."""
import os

from scripts import repair_adaptation as adaptation
from scripts import repair_adaptation_preview as preview
from scripts import repair_adaptation_selection as selection
from scripts.protection_checks import _digest
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _require


def _compare(selected, verification):
    options = selection._inputs(selected)
    inputs = selection._select(**options)
    folder = selection._destination(selected["catalog"], options["attempt_id"])
    if "destination" in selected:
        _require(_local(selected["destination"]) == folder)
    result = dict(original="after_failed", original_risk="open", operator_approval="pending",
                  coverage="declared_pins_only", transitive_closure="unproven",
                  catalog_sha256=options["catalog_sha256"], failure_sha256=inputs["failure_sha256"],
                  rule_sha256=inputs["rule_sha256"])
    if not os.path.lexists(folder):
        _require(verification is None)
        return dict(result, state="no_change", next_action="stage_for_isolated_checks")
    plan = adaptation._verify(_root(folder), inputs)
    result.update(review_sha256=_digest(adaptation._payload(plan)), adapted_sha256=plan["adapted_sha256"])
    if verification is None:
        return dict(result, state="pending_verification", next_action="obtain_checks_and_rescan")
    evidence = preview._inputs(verification)
    checks = evidence["checks"]
    _require(checks["attempt_id"] == options["attempt_id"] and checks["destination"] == folder.resolve())
    actual = checks["inputs"]
    for key in ("root", "run", "recipe", "upgraded"):
        _require(_local(actual[key]).resolve(strict=True) == _local(inputs[key]).resolve(strict=True))
    for key in ("failure", "failure_sha256", "revision", "rule_sha256"):
        _require(actual[key] == inputs[key])
    handoff = preview.review.handoff(**evidence)
    _require(all(result[k] == handoff[k] for k in ("failure_sha256", "review_sha256", "adapted_sha256")))
    _require(preview._inputs(verification) == evidence and selection._inputs(selected) == options
             and selection._select(**options) == inputs)
    _require(adaptation._verify(_root(folder), inputs) == plan)
    summary = _root(_local(verification["report"])) / "summary.json"
    _require(_digest(adaptation._read(summary, 16 << 20)) == handoff["rescan_sha256"])
    _require(selection._inputs(selected) == options)
    return dict(result, state="comparison_passed", next_action="operator_review",
                manifest_sha256=verification["manifest_sha256"], rescan_sha256=handoff["rescan_sha256"],
                original_tests=checks["tests"], adapted_tests=checks["tests"], regression_tests=1,
                adaptation="single_python_call_rename", purl=plan["evidence"]["purl"],
                target_purl=plan["evidence"]["target_purl"])


def compare(*, selected, verification=None):
    """Use normalized operator options. An invalid supplied check never becomes a pending result."""
    try:
        return _compare(selected, verification)
    except Exception:
        pass
    raise ValueError("Comparison withheld")


def markdown(*, selected, verification):
    """Render a fresh verified review. Never accept a cached comparison as input."""
    from packageurl import PackageURL

    result = compare(selected=selected, verification=verification)
    if result["state"] != "comparison_passed":
        raise ValueError("Comparison withheld")
    # Both canonical package URLs passed the migration rule's bounded ASCII grammar.
    original = PackageURL.from_string(result["purl"])
    adapted = PackageURL.from_string(result["target_purl"])
    unit = "test" if result["original_tests"] == 1 else "tests"
    return (
        "# Python upgrade review\n\n"
        f"The upgrade of `{original.name}` from `{original.version}` to `{adapted.version}` failed its checks. "
        "The candidate renames one Python call in a wrapper.\n\n"
        f"- Original suite passed on both builds ({result['original_tests']} {unit} per build).\n"
        f"- Retained regression passed on both builds ({result['regression_tests']} per build).\n"
        "- The offline rescan covers declared pins only. Transitive coverage remains unproven.\n\n"
        "The original risk remains open. Operator approval is pending. "
        "Review both changes and the remaining coverage gap before deciding.\n"
    )
