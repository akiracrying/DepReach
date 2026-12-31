"""Give advisory-only, offline review guidance for one saved CI repair run."""
import argparse
import json
from pathlib import Path

from scripts import repair_rank


_GUIDANCE = {
    "before_failed": (
        "Investigate the failing baseline in isolation.",
        "Establish a passing baseline before assessing the candidate.",
    ),
    "after_failed": (
        "Compare the failing candidate with the passing baseline in a private environment.",
        "Isolate the proposed changes and request a new paired check.",
    ),
    "incomplete": (
        "Check the local runner and test suite identity.",
        "Obtain comparable baseline and candidate results in isolation.",
    ),
    "passed": (
        "Review the proposed changes and remaining findings for every affected copy.",
        "Confirm remediation with a separate complete rescan.",
    ),
    "no_proposal": ("Obtain a saved preview containing a proposed repair.",),
    "invalid_evidence": ("Obtain the complete, unchanged export from a trusted scan.",),
}


_REVIEW_QUESTIONS = {
    "before_failed": "How can the baseline failure be investigated before testing the candidate?",
    "after_failed": "What evidence could explain why the candidate failed after the baseline passed?",
    "incomplete": "What evidence is missing for a reliable comparison of the baseline and candidate?",
    "passed": "After both checks pass, what should a rescan of every affected installation verify?",
}


def _comparison(before, after):
    if (before, after) == ("failed", "not_run"):
        return "before_failed"
    if (before, after) == ("passed", "failed"):
        return "after_failed"
    if (before, after) == ("passed", "passed"):
        return "passed"
    return "incomplete"


def diagnose(run):
    """Report one shared comparison without copying any free text from the run."""
    before = after = scan_exit_code = None
    try:
        # All proposals are validated together before the display limit is applied.
        codes, candidates, _, _ = repair_rank.collect([run], limit=1)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, RuntimeError, OverflowError):
        diagnosis = "invalid_evidence"
    else:
        scan_exit_code = codes[0]
        diagnosis = "no_proposal"
        if candidates:
            checks = candidates[0]["features"]
            before, after = checks["before"], checks["after"]
            diagnosis = _comparison(before, after)

    return {
        "format": "depreach.repair_diagnosis",
        "schema_version": 1,
        "advisory_only": True,
        "scan_exit_code": scan_exit_code,
        "before": before,
        "after": after,
        "diagnosis": diagnosis,
        "next_steps": list(_GUIDANCE[diagnosis]),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("run", type=Path, help="Local directory containing a saved DepReach CI preview")
    parser.add_argument("--review-brief", action="store_true",
                        help="Include a fixed question for optional AI review of a validated proposal")
    args = parser.parse_args(argv)
    result = diagnose(args.run)
    if args.review_brief and result["diagnosis"] in _REVIEW_QUESTIONS:
        result["review_brief"] = _REVIEW_QUESTIONS[result["diagnosis"]]
    print(json.dumps(result, indent=2))
    return 4 if result["diagnosis"] == "invalid_evidence" else 0


if __name__ == "__main__":
    raise SystemExit(main())
