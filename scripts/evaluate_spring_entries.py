"""Replay authored Spring method bytes offline without compiling or loading them."""
import argparse
import base64
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import zipfile

from scripts import ci, jvm_review, spring_auto_review, spring_entry_review
from scripts.build_calls import require
from scripts.ci_data import _unique

DEFAULT_CASES = Path(__file__).resolve().parents[1] / "tests/spring_entry_corpus/cases.json"


def _compare(data, args):
    checks = data["comparison"]
    report = spring_auto_review.review(**args)
    items = {item["advisory"]: item for item in report["findings"]}
    require(len(items) == report["totals"]["total"] == 3 and not report["truncated"])
    outcomes = {}
    for advisory, chain in checks["targets"].items():
        item = items[advisory]
        manual = spring_entry_review.review(**args, finding_id=item["fingerprint"])
        handler, = (h for h in manual["handlers"] if h["owner"] == checks["handler"])
        witness, = handler["witnesses"]
        same = all(manual[k] == item.get(k) for k in ("component_ref", "target", "handlers", "purl", "advisory"))
        outcomes[advisory] = "correct_decisions" if same and [s["name"] for s in witness["steps"]] == chain else "errors"
    uncovered = items[checks["uncovered"]]
    outcomes["uncovered"] = ("expected_uncertainty" if uncovered.get("reason") == "no_reviewed_jvm_target"
                             and "handlers" not in uncovered else "errors")

    # Re-pin the altered application archive before checking the duplicate owner.
    jars, catalog = args["jars"], args["catalog"]
    app = jars / "app.jar"
    member = checks["conflict"]
    with zipfile.ZipFile(jars / "gateway.jar") as source, zipfile.ZipFile(app, "a") as dest:
        dest.writestr(member, source.read(member))
    doc = json.loads(catalog.read_bytes())
    doc["entry"]["sha256"] = hashlib.sha256(app.read_bytes()).hexdigest()
    catalog.write_bytes(json.dumps(doc).encode())
    args["project"]["jvm_calls"]["review_sha256"] = hashlib.sha256(catalog.read_bytes()).hexdigest()
    try:
        jvm_review.Review(args["path"], jars, catalog, args["output"])
    except ValueError:
        try:
            spring_auto_review.review(**args)
        except ValueError:
            outcomes["classpath_conflict"] = "correct_decisions"
        else:
            outcomes["classpath_conflict"] = "errors"
    else:
        outcomes["classpath_conflict"] = "errors"
    return outcomes


def _run(data):
    with TemporaryDirectory() as work:
        root = Path(work)
        inventory, jars, output = root / "inventory", root / "jars", root / "report"
        inventory.mkdir()
        jars.mkdir()
        path = inventory / "maven-deps.json"
        catalog, db = root / "catalog.json", root / "db.json"
        for file, field in ((path, "inventory"), (catalog, "catalog"), (db, "db")):
            file.write_bytes(data[field].encode())
        for name in ("app.jar", "gateway.jar", "codec.jar"):
            (jars / name).write_bytes(base64.b64decode(data["jars"][name], validate=True))
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            require(ci.main([str(inventory), "--offline", "--advisories", str(db), "--jvm-jars", str(jars),
                             "--jvm-reviewed-targets", str(catalog), "-o", str(output)]) == 0)
        project, = json.loads((output / "summary.json").read_bytes())["projects"]
        findings = json.loads((output / "findings.json").read_bytes())
        result = spring_entry_review.review(path, jars, catalog, output, project=project, findings=findings,
                                            finding_id=data["fingerprint"])
        require(not result["truncated"] and result["component_ref"] == data["component_ref"]
                and result["runtime_proven"] is False and result["registration_proven"] is False)
        with zipfile.ZipFile(jars / "app.jar") as archive:
            for case in data["cases"]:
                body = archive.read(case["owner"] + ".class")
                require(hashlib.sha256(body).hexdigest() == case["class_sha256"])
        comparison = _compare(data, dict(path=path, jars=jars, catalog=catalog, output=output,
                                         project=project, findings=findings))
        return result["handlers"], comparison


def _actual(handlers, case, ref):
    matches = [h for h in handlers if h["owner"] == case["owner"]]
    if not matches:
        return {"status": "unsupported"}
    handler, = matches
    require(handler["class_sha256"] == case["class_sha256"] and handler["is_reachable"] is None)
    chain = []
    if handler["witnesses"]:
        witness, = handler["witnesses"]
        require(witness["component_ref"] == ref and witness["steps"][0]["owner"] == case["owner"]
                and witness["steps"][-1]["descriptor"] == "(I)V")
        chain = [s["name"] for s in witness["steps"]]
    return dict(chain=chain, **{k: handler[k] for k in ("verb", "mapping", "name", "descriptor", "status", "reasons")})


def evaluate(data):
    cases = data["cases"]
    owners = {c["owner"] for c in cases}
    require(type(data["version"]) is int and data["version"] == 2 and 1 <= len(cases) <= 16
            and len(owners) == len(cases))
    counts = dict(denominator=len(cases), correct_decisions=0, expected_uncertainty=0, errors=0,
                  abstentions=0, unsupported=0, skips=0)
    results = []
    failure = None
    try:
        handlers, outcomes = _run(data)
        require(all(h["owner"] in owners for h in handlers))
    except OSError:
        failure = "skips"
    except (ValueError, KeyError, TypeError, IndexError, zipfile.BadZipFile):
        failure = "errors"
    for case in cases:
        expected = case["expected"]
        actual, outcome = None, failure
        if not failure:
            try:
                actual = _actual(handlers, case, data["component_ref"])
            except (ValueError, KeyError, TypeError, IndexError):
                outcome = "errors"
            else:
                if actual == expected:
                    outcome = {"unknown": "expected_uncertainty", "unsupported": "unsupported"}.get(
                        actual["status"], "correct_decisions")
                elif actual["status"] == "unknown" and expected["status"] in {"path_found", "no_path_found"} and all(
                        actual[k] == expected[k] for k in ("name", "descriptor", "mapping", "verb")):
                    outcome = "abstentions"
                else:
                    outcome = "errors"
        counts[outcome] += 1
        results.append(dict(owner=case["owner"], outcome=outcome, expected=expected, actual=actual))
    if failure:
        outcomes = dict.fromkeys([*data["comparison"]["targets"], "uncovered", "classpath_conflict"], failure)
    totals = dict.fromkeys(counts, 0)
    totals["denominator"] = len(outcomes)
    for outcome in outcomes.values():
        totals[outcome] += 1
    return dict(version=2, counts=counts, results=results, comparison=dict(counts=totals, outcomes=outcomes))


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    report = evaluate(json.loads(DEFAULT_CASES.read_bytes(), object_pairs_hook=_unique))
    print(json.dumps(report, sort_keys=True))
    return int(any(group["counts"][key] for group in (report, report["comparison"])
                   for key in ("errors", "abstentions", "skips")))


if __name__ == "__main__":
    raise SystemExit(main())
