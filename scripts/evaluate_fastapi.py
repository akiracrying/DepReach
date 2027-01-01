"""Evaluate the versioned synthetic FastAPI corpus offline without importing project code."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.fastapi_entries import discover


DEFAULT_CASES = Path(__file__).resolve().parents[1] / "tests" / "fastapi_corpus" / "cases.json"
DECISIONS = {"path_found", "no_path_found"}


def _run(case):
    selection = case["selection"]
    with TemporaryDirectory() as directory:
        root = Path(directory)
        # Fixture data never controls a file name or an import path.
        for filename, field in (("api.py", "source"), ("helper.py", "helper")):
            (root / filename).write_text(case[field], encoding="utf-8")
        evidence = discover(root, "api.py", "app", depends="provider" in selection, **selection)
    evidence.pop("limitations")
    return evidence


def evaluate(manifest):
    cases = manifest["cases"]
    if type(manifest["version"]) is not int or manifest["version"] != 1 or not isinstance(cases, list) or not cases:
        raise ValueError("Expected a nonempty FastAPI v1 corpus")
    counts = dict(denominator=len(cases), correct_decisions=0, incorrect_conclusions=0,
                  abstentions=0, expected_uncertainty=0, skips=0)
    results = []
    seen = set()
    for case in cases:
        name, selection, expected = case["id"], case["selection"], case["expected"]
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError("Expected unique case identifiers")
        seen.add(name)
        if (not isinstance(selection, dict)
                or set(selection) not in ({"handler", "target"}, {"handler", "target", "provider"})
                or not all(isinstance(value, str) and value for value in selection.values())):
            raise ValueError("Invalid review selection")
        key = "provider_path_review" if "provider" in selection else "path_review"
        expected_status = expected[key]["status"]
        if expected_status not in DECISIONS | {"unknown", "unsupported"}:
            raise ValueError("Invalid expected status")
        try:
            actual = _run(case)
        except OSError:
            outcome = "skips"
            actual = None
        else:
            if json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True):
                outcome = "correct_decisions" if expected_status in DECISIONS else "expected_uncertainty"
            elif expected_status in DECISIONS and actual[key]["status"] in {"unknown", "unsupported"}:
                outcome = "abstentions"
            else:
                outcome = "incorrect_conclusions"
        counts[outcome] += 1
        results.append(dict(id=name, outcome=outcome, expected=expected, actual=actual))
    return dict(version=manifest["version"], counts=counts, results=results)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    args = parser.parse_args(argv)
    try:
        report = evaluate(json.loads(args.cases.read_text(encoding="utf-8")))
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        parser.error("Cannot load a valid FastAPI corpus")
    print(json.dumps(report, sort_keys=True))
    return int(any(report["counts"][key] for key in ("incorrect_conclusions", "abstentions", "skips")))


if __name__ == "__main__":
    raise SystemExit(main())
