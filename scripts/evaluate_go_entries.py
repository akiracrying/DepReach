"""Evaluate the versioned Go entry comparison corpus without a Go toolchain."""
import argparse
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import ci, go_entry_review
from scripts.build_calls import require
from scripts.ci_data import _unique

DEFAULT_CASES = Path(__file__).resolve().parents[1] / "tests/go_entry_corpus/cases.json"


def _run(data, root):
    inventory = root / "inventory"
    inventory.mkdir()
    path = inventory / "go-deps.json"
    calls, catalog, db = root / "calls.json", root / "review.json", root / "osv.json"
    for file, field in ((path, "inventory"), (calls, "calls"), (catalog, "catalog"), (db, "advisories")):
        file.write_bytes(json.dumps(data[field]).encode())
    out = root / "report"
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        code = ci.main([str(inventory), "--offline", "--advisories", str(db), "--go-calls", str(calls),
                        "--go-reviewed-targets", str(catalog), "-o", str(out)])
    require(code == 0)
    project, = json.loads((out / "summary.json").read_bytes())["projects"]
    finding, = json.loads((out / "findings.json").read_bytes())
    require(finding["go_call_evidence"]["status"] == "no_path_found")
    return go_entry_review.compare(path, calls, catalog, out, project=project, finding=finding,
                                   entries=[case["entry"] for case in data["cases"]])


def _evidence(row):
    require(row["registration_proven"] is False and row["runtime_proven"] is False
            and row["is_reachable"] is None)
    ref = "go-import:" + row["target"]["package"]
    chain = []
    if row["witnesses"]:
        witness, = row["witnesses"]
        require(witness["component_ref"] == ref and witness["advisory"] == row["target"]["advisory"])
        chain = [step["symbol"] for step in witness["steps"]]
    return dict(entry=row["entry"], build=row["build"], target=row["target"], component_ref=ref,
                status=row["status"], reasons=row["reasons"], chain=chain)


def evaluate(data):
    cases = data["cases"]
    require(type(data["version"]) is int and data["version"] == 1 and type(cases) is list
            and 1 <= len(cases) <= go_entry_review.MAX_ENTRIES
            and len({case["id"] for case in cases}) == len(cases))
    counts = dict(denominator=len(cases), correct_decisions=0, expected_uncertainty=0,
                  abstentions=0, incorrect_conclusions=0, skips=0)
    results = []
    try:
        with TemporaryDirectory() as work:
            rows = _run(data, Path(work))
        require(len(rows) == len(cases))
    except OSError:
        rows = [None] * len(cases)
    except (ValueError, KeyError, TypeError):
        rows = [{} for _ in cases]
    for case, row in zip(cases, rows):
        expected = case["expected"]
        require(expected["status"] in {"path_found", "no_path_found", "unknown"})
        actual = None
        if row is None:
            outcome = "skips"
        else:
            try:
                actual = _evidence(row)
            except (ValueError, KeyError, TypeError):
                actual = {"status": "invalid_evidence"}
            if json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True):
                outcome = "expected_uncertainty" if actual["status"] == "unknown" else "correct_decisions"
            elif actual["status"] == "unknown" and expected["status"] != "unknown" and all(
                    actual[k] == expected[k] for k in ("entry", "build", "target", "component_ref")):
                outcome = "abstentions"
            else:
                outcome = "incorrect_conclusions"
        counts[outcome] += 1
        results.append(dict(id=case["id"], outcome=outcome, expected=expected, actual=actual))
    return dict(version=1, counts=counts, results=results)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)
    report = evaluate(json.loads(DEFAULT_CASES.read_bytes(), object_pairs_hook=_unique))
    print(json.dumps(report, sort_keys=True))
    return int(any(report["counts"][key] for key in ("incorrect_conclusions", "abstentions", "skips")))


if __name__ == "__main__":
    raise SystemExit(main())
