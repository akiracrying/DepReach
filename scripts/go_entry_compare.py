"""Compare host-selected Go entries against one trusted CI finding."""
import argparse
import json
from pathlib import Path
import sys

from scripts import build_calls, go_entry_review
from scripts.build_calls import require


def selection(inputs, path, digest):
    data, actual = inputs.document(path, 64 * 1024)
    require(actual == digest and set(data) == {"schema_version", "fingerprint", "calls_sha256",
                                               "review_sha256", "entries"}
            and type(data["schema_version"]) is int and data["schema_version"] == 1)
    return data


def evaluate(args):
    inputs = build_calls.Inputs(args.inventory.parent, args.report)
    data = selection(inputs, args.selection, args.selection_sha256)
    project, finding = go_entry_review._report(inputs, args.report, args.fingerprint)
    require(data["fingerprint"] == args.fingerprint
            and data["calls_sha256"] == project["go_calls"]["calls_sha256"]
            and data["review_sha256"] == project["go_calls"]["review_sha256"])
    results = go_entry_review.compare(args.inventory, args.go_calls, args.go_reviewed_targets, args.report,
                                      project=project, finding=finding, entries=data["entries"])
    inputs.confirm()
    return {"schema_version": 1, "selection_sha256": args.selection_sha256, "results": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("inventory", type=Path)
    for option in ("report", "go-calls", "go-reviewed-targets", "selection"):
        parser.add_argument("--" + option, type=Path, required=True, action=go_entry_review._Once)
    for option in ("fingerprint", "selection-sha256"):
        parser.add_argument("--" + option, required=True, action=go_entry_review._Once)
    args = parser.parse_args(argv)
    try:
        result = evaluate(args)
    except (ValueError, KeyError, TypeError, OSError, RecursionError, OverflowError):
        print("Invalid Go entry comparison", file=sys.stderr)
        return 4
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
