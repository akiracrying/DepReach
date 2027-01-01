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

from scripts import ci, spring_entry_review
from scripts.build_calls import require
from scripts.ci_data import _unique

DEFAULT_CASES = Path(__file__).resolve().parents[1] / "tests/spring_entry_corpus/cases.json"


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
        return result["handlers"]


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
    require(type(data["version"]) is int and data["version"] == 1 and 1 <= len(cases) <= 16
            and len(owners) == len(cases))
    counts = dict(denominator=len(cases), correct_decisions=0, expected_uncertainty=0, errors=0,
                  abstentions=0, unsupported=0, skips=0)
    results = []
    failure = None
    try:
        handlers = _run(data)
        require(all(h["owner"] in owners for h in handlers))
    except OSError:
        failure = "skips"
    except (ValueError, KeyError, TypeError, zipfile.BadZipFile):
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
    return dict(version=1, counts=counts, results=results)


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    report = evaluate(json.loads(DEFAULT_CASES.read_bytes(), object_pairs_hook=_unique))
    print(json.dumps(report, sort_keys=True))
    return int(any(report["counts"][key] for key in ("errors", "abstentions", "skips")))


if __name__ == "__main__":
    raise SystemExit(main())
