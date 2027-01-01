"""Evaluate authored JSON captures without .NET assemblies or an SDK."""
import argparse
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import ci, dotnet_entry_review
from scripts.build_calls import require
from scripts.ci_data import _unique

DEFAULT_CASES = Path(__file__).resolve().parents[1] / "tests/dotnet_entry_corpus/cases.json"


def _run(data, signature):
    with TemporaryDirectory() as work:
        root = Path(work)
        inventory = root / "inventory"
        inventory.mkdir()
        path = inventory / "project.assets.json"
        il, catalog, db = root / "il.json", root / "review.json", root / "db.json"
        for file, field in ((path, "assets"), (il, "il"), (catalog, "catalog"), (db, "db")):
            file.write_bytes(json.dumps(data[field]).encode())
        out = root / "report"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            require(ci.main([str(inventory), "--offline", "--advisories", str(db), "--dotnet-il", str(il),
                             "--dotnet-reviewed-targets", str(catalog), "-o", str(out)]) == 0)
        project, = json.loads((out / "summary.json").read_bytes())["projects"]
        findings = json.loads((out / "findings.json").read_bytes())
        require(project["dotnet_calls"]["counts"] == {"no_path_found": 1})
        args = dict(path=path, il=il, catalog=catalog, output=out, project=project, findings=findings,
                    finding_id=data["finding_id"], component_ref=data["component_ref"])
        # A refused overload counts only after its unmodified control succeeds.
        result = dotnet_entry_review.review(**args, pin=data["pin"])
        if signature != data["pin"]["signature"]:
            try:
                result = dotnet_entry_review.review(**args, pin=dict(data["pin"], signature=signature))
            except ValueError:
                return {"status": "unsupported"}
        return result


def _identity(step):
    return [step["owner"], step["name"], step["signature"]]


def _actual(row):
    if row == {"status": "unsupported"}:
        return row
    require(row["is_reachable"] is None and row["runtime_proven"] is False and row["registration_proven"] is False)
    chain = []
    if row["witnesses"]:
        witness, = row["witnesses"]
        require(witness["component_ref"] == row["component_ref"] and witness["target"] == row["target"]
                and witness["steps"][-1] == row["reviewed_method"])
        chain = [s["name"] for s in witness["steps"]]
    return dict(status=row["status"], target=row["target"], component_ref=row["component_ref"], purl=row["purl"],
                entry=_identity(row["entry"]), method=_identity(row["reviewed_method"]),
                chain=chain, reasons=row["reasons"])


def evaluate(data):
    cases = data["cases"]
    require(type(data["version"]) is int and data["version"] == 1 and type(cases) is list
            and 1 <= len(cases) <= 64 and len({c["id"] for c in cases}) == len(cases))
    counts = dict(denominator=len(cases), correct_decisions=0, expected_uncertainty=0,
                  errors=0, abstentions=0, unsupported=0, skips=0)
    results = []
    for case in cases:
        expected = case["expected"]
        require(expected["status"] in ("path_found", "unknown", "no_path_found", "unsupported"))
        actual = None
        try:
            actual = _actual(_run(data["inputs"][case["input"]], case["signature"]))
        except OSError:
            outcome = "skips"
        except (ValueError, KeyError, TypeError, IndexError):
            outcome = "errors"
        else:
            if actual == expected:
                outcome = {"unknown": "expected_uncertainty", "unsupported": "unsupported"}.get(
                    actual["status"], "correct_decisions")
            elif actual["status"] == "unknown" and expected["status"] in {"path_found", "no_path_found"} and all(
                    actual[k] == expected[k] for k in ("entry", "target", "component_ref", "purl", "method")):
                outcome = "abstentions"
            else:
                outcome = "errors"
        counts[outcome] += 1
        results.append(dict(id=case["id"], outcome=outcome, expected=expected, actual=actual))
    return dict(version=1, counts=counts, results=results)


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    report = evaluate(json.loads(DEFAULT_CASES.read_bytes(), object_pairs_hook=_unique))
    print(json.dumps(report, sort_keys=True))
    return int(any(report["counts"][key] for key in ("errors", "abstentions", "skips")))


if __name__ == "__main__":
    raise SystemExit(main())
