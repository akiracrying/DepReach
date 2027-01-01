"""Replay authored Java archives through offline CI and selected-method review."""
import argparse
import base64
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import ci, jvm_entry_review
from scripts.build_calls import require
from scripts.ci_data import _unique

DEFAULT_CASES = Path(__file__).resolve().parents[1] / "tests/jvm_entry_corpus/cases.json"


def _run(case):
    with TemporaryDirectory() as work:
        root = Path(work)
        source, jars, output = root / "inventory", root / "jars", root / "report"
        source.mkdir()
        jars.mkdir()
        for name in ("app.jar", "gateway.jar", "codec.jar"):
            (jars / name).write_bytes(base64.b64decode(case["jars"][name], validate=True))

        def save(key, path):
            path.write_bytes(case["files"][key].encode())
            return path

        catalog = save("catalog", root / "catalog.json")
        db = save("osv", root / "osv.json")
        argv = [str(source), "--offline", "--advisories", str(db), "--jvm-jars", str(jars),
                "--jvm-reviewed-targets", str(catalog), "-o", str(output)]
        extra = {}
        if case["provider"] == "gradle":
            path = save("path", source / "gradle.lockfile")
            save("manifest", source / "build.gradle")
            graph = save("gradle_graph", root / "graph.json")
            receipt = save("gradle_build", root / "build.json")
            extra.update(gradle_graph=graph, gradle_build=receipt)
            argv.extend(["--gradle-graph", str(graph), "--gradle-build", str(receipt)])
        else:
            path = save("path", source / "maven-deps.json")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            require(ci.main(argv) == 0)
        project, = json.loads((output / "summary.json").read_bytes())["projects"]
        findings = json.loads((output / "findings.json").read_bytes())
        return jvm_entry_review.review(path, jars, catalog, output, project=project,
                                       findings=findings, pin=case["pin"], **extra)


def _identity(step):
    return [step["owner"], step["name"], step["descriptor"]]


def _actual(row):
    require(row["runtime_proven"] is False and row["registration_proven"] is False and row["is_reachable"] is None)
    if row["status"] == "path_found":
        witness, = row["witnesses"]
        first, last = witness["steps"]
        require(witness["component_ref"] == row["component_ref"] and last == row["target"]
                and _identity(first) == _identity(row["entry"]) and first["jar_sha256"] == row["entry"]["jar_sha256"])
    else:
        require(not row["witnesses"])
    return dict(status=row["status"], reasons=row["reasons"], component_ref=row["component_ref"],
                entry=_identity(row["entry"]) + [row["class_sha256"]], purl=row["purl"],
                target=_identity(row["target"]) + [row["target"]["jar_sha256"]],
                configuration=row.get("configuration"))


def evaluate(data):
    cases = data["cases"]
    require(type(data["version"]) is int and data["version"] == 1 and type(cases) is list
            and 1 <= len(cases) <= 64 and len({c["id"] for c in cases}) == len(cases))
    counts = dict(denominator=len(cases), correct_decisions=0, expected_uncertainty=0,
                  errors=0, abstentions=0, skips=0)
    results = []
    for case in cases:
        require(case["provider"] in ("maven", "gradle"))
        expected = case["expected"]
        require(expected["status"] in ("path_found", "unknown", "no_path_found"))
        actual = None
        try:
            actual = _actual(_run(case))
        except OSError:
            outcome = "skips"
        except (ValueError, KeyError, TypeError, IndexError):
            outcome = "errors"
        else:
            if actual == expected:
                outcome = "expected_uncertainty" if actual["status"] == "unknown" else "correct_decisions"
            elif actual["status"] == "unknown" and expected["status"] != "unknown" and all(
                    actual[k] == expected[k] for k in ("entry", "target", "component_ref", "purl", "configuration")):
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
