"""Run the synthetic CI corpus offline from a source checkout.

Each category scores one observation per applicable project. A matching
abstention is counted separately from a decisive correct answer. Any skipped
project or mismatch fails the run, including an unexpected abstention.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import ci


CORPUS = Path(__file__).resolve().parents[1] / "tests" / "ci_corpus"
_FILES = {"requirements.txt", "additional.txt", "uv.lock", "pyproject.toml", "package.json", "package-lock.json"}
_TARGET = {"python-version": "3.11.0", "node-version": "22.14.0", "target-os": "linux",
           "target-cpu": "x64", "libc": "glibc"}
_CATEGORIES = ("inventory", "advisories", "coverage", "paths", "reachability")


def _read(path):
    return json.loads(path.read_bytes())


def _inputs(root, files):
    if not files or not set(files) <= _FILES:
        raise ValueError("Invalid fixture files")
    for name, value in files.items():
        text = "\n".join(value) + "\n" if isinstance(value, list) else json.dumps(value, sort_keys=True)
        (root / name).write_bytes(text.encode("utf-8"))


def _paths(rows, bom, complete):
    """Validate instance association, endpoints and continuity before scoring a path."""
    inventory = {row["bom-ref"]: row["purl"] for row in bom["components"]}
    result = []
    for row in rows:
        npm = row["purl"].startswith("pkg:npm/")
        paths = row["installation_paths" if npm else "dependency_paths"]
        refs = sorted(ref for ref, purl in inventory.items() if purl == row["purl"])
        if sorted(row["component_refs"]) != refs or sorted(p["component_ref"] for p in paths) != refs:
            return ["invalid_instance_set"]
        for path in paths:
            steps = path["steps"]
            if path["status"] == "unknown" and not steps and len(path["reasons"]) == 1:
                result.append(path["reasons"][0])
                continue
            if path["status"] != "resolved" or not steps:
                return ["invalid_path_status"]
            if npm and path["tree_complete"] != complete:
                return ["incorrect_tree_coverage"]
            previous = "" if npm else bom["metadata"]["component"]["bom-ref"]
            for step in steps:
                ref = ("npm-instance:" if npm else "") + step["to"]
                if step["from"] != previous or inventory.get(ref) != step["purl"]:
                    return ["invalid_step"]
                previous = step["to"]
            if ref != path["component_ref"]:
                return ["incorrect_endpoint"]
            result.append([step["purl"] for step in steps])
    return sorted(result, key=str)


def _expected(case):
    reasons = sorted(case.get("inventory_reasons", []))
    gaps = sorted(case.get("lookup_issues", []))
    coverage = "partial" if reasons or gaps else "complete_for_inputs"
    expected = {
        "inventory": sorted(case["packages"]),
        "advisories": {"findings": sorted(case["findings"]), "issues": gaps, "checked": case["checked"]},
        "coverage": {"inventory": "partial" if reasons else "complete", "reasons": reasons,
                     "coverage": coverage, "exit_code": 0 if case["checked"] else 3},
    }
    if case["findings"]:
        expected["paths"] = sorted(case["paths"], key=str)
        expected["reachability"] = [["unsupported", None] for _ in case["findings"]]
    return expected


def _scan(files, output, advisories):
    with TemporaryDirectory(prefix="depreach-eval-") as directory:
        root = Path(directory)
        _inputs(root, files)
        options = [arg for key, value in _TARGET.items() for arg in ("--" + key, value)]
        code = ci.main([str(root), "--offline", "--advisories", str(advisories), "--output", str(output), *options])
    summary = _read(output / "summary.json")
    if summary["errors"] or summary["skipped"] or code != summary["exit_code"]:
        raise ValueError("Incomplete CI run")
    project, = summary["projects"]
    if project["status"] != "scanned" or project["artifacts"] != "project-0001":
        raise ValueError("Expected one scanned project")
    rows = _read(output / "findings.json")
    bom = _read(output / "project-0001" / "sbom.json")
    inventory = sorted(c["purl"] for c in bom["components"])
    if (len(inventory) != project["instances"] or sorted(set(inventory)) != project["packages"]
            or len(rows) != project["findings"] or len(rows) != summary["findings"]):
        raise ValueError("Inconsistent report counts")
    return {
        "inventory": inventory,
        "advisories": {"findings": sorted([r["purl"], r["cve"], sorted(r["aliases"])] for r in rows),
                       "issues": sorted(project["lookup_issues"]), "checked": project["versions_checked"]},
        "coverage": {"inventory": project["completeness"], "reasons": sorted(project["inventory_reasons"]),
                     "coverage": summary["coverage"], "exit_code": code},
        "paths": _paths(rows, bom, project["completeness"] == "complete"),
        "reachability": [[r["reachability"]["status"], r["reachability"]["is_reachable"]] for r in rows],
    }


def _abstains(category, value):
    if category == "advisories":
        return bool(value["issues"])
    if category == "paths":
        return any(isinstance(item, str) and item.startswith("no_") for item in value)
    if category == "reachability":
        return any(item[0] in ("unsupported", "unknown") for item in value)
    return False


def evaluate(output: Path) -> dict:
    projects, cases, advisories = (CORPUS / filename for filename in
                                  ("projects.json", "expectations.json", "advisories.json"))
    inputs, expected = _read(projects), _read(cases)
    if (not inputs or inputs.keys() != expected.keys()
            or any(not re.fullmatch(r"(?:py|npm)-[a-z-]+", key) for key in inputs)):
        raise ValueError("Missing or invalid corpus case")
    fingerprint = hashlib.sha256(json.dumps([inputs, expected, _read(advisories)], sort_keys=True).encode()).hexdigest()
    output.mkdir(parents=True, exist_ok=False)
    categories = {key: {"denominator": 0, "correct": 0, "incorrect": 0, "abstentions": 0, "skipped": 0}
                  for key in _CATEGORIES}
    summary = {"schema_version": 1, "corpus_sha256": fingerprint, "target": _TARGET,
               "projects": len(inputs), "incorrect_projects": 0, "skipped_projects": 0,
               "categories": categories, "results": []}
    for key in sorted(inputs):
        reference = _expected(expected[key])
        record = {"project": key, "categories": {}, "differences": {}}
        summary["results"].append(record)
        try:
            observed = _scan(inputs[key], output / "runs" / key, advisories)
        except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RuntimeError, SystemExit) as exc:
            observed = None
            record["scan_error"] = type(exc).__name__
            summary["skipped_projects"] += 1
        for category, wanted in reference.items():
            if observed is None:
                outcome = "skipped"
            elif observed[category] != wanted:
                outcome = "incorrect"
                record["differences"][category] = {"expected": wanted, "actual": observed[category]}
            else:
                outcome = "abstentions" if _abstains(category, wanted) else "correct"
            record["categories"][category] = outcome
            categories[category]["denominator"] += 1
            categories[category][outcome] += 1
        if record["differences"]:
            summary["incorrect_projects"] += 1
    summary["passed"] = not (summary["incorrect_projects"] or summary["skipped_projects"])
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output", type=Path, required=True, help="New evaluation directory")
    args = parser.parse_args(argv)
    try:
        report = evaluate(args.output)
    except (OSError, ValueError) as exc:
        parser.error(f"Cannot prepare evaluation ({type(exc).__name__})")
    print(json.dumps({key: value for key, value in report.items() if key != "results"}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
