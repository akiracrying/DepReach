"""Inspect discovered Spring MVC handlers against one exact JVM finding."""
import argparse
import json
from pathlib import Path
import sys
import zipfile

from packageurl import PackageURL

from scripts import build_calls, jvm_entry_review, spring_entries
from scripts.ci_data import _unique
from scripts.build_calls import require


def _matched_source(row, advisory):
    """A grouped alias does not identify which version-specific OSV record matched."""
    records = row.get("source_records")
    if row.get("source") != "osv" or not isinstance(records, list):
        return False
    matches = [r for r in records if isinstance(r, dict) and r.get("id") == advisory]
    return len(matches) == 1 and matches[0].get("matched") is True


def _handler(pin, data):
    return dict(pin, status="path_found" if data["witnesses"] else data["status"],
                witnesses=data["witnesses"], reasons=data["reasons"],
                runtime_proven=False, registration_proven=False, is_reachable=None)


def review(path, jars, catalog, output, *, project, findings, finding_id, gradle_graph=None, gradle_build=None):
    """Return conditional handler paths without changing the saved Main analysis."""
    try:
        capture, row, installations, key, target = jvm_entry_review._bind(
            path, jars, catalog, output, project, findings, finding_id, gradle_graph, gradle_build)
        require(_matched_source(row, key[1]))
        package = PackageURL.from_string(row["purl"])
        require(row["package"] == f"{package.namespace}:{package.name}"
                and row["installed_version"] == package.version)
        discovery = spring_entries._discover(capture)
        reasons = set(discovery["reasons"])
        handlers = []
        budget = 1024 * 1024
        for pin in discovery["candidates"]:
            entry = pin["owner"], pin["name"], pin["descriptor"]
            data = jvm_entry_review._walk(capture, row, installations, entry)
            result = _handler(pin, data)
            budget -= len(json.dumps(result))
            if budget < 0:
                reasons.add("handler_output_limit")
                break
            handlers.append(result)
            reasons.update(data["reasons"])
        capture.confirm()
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, zipfile.BadZipFile):
        raise ValueError("Invalid Spring entry review") from None
    return dict(scope="spring_mvc_conditional_v1", fingerprint=finding_id, purl=key[0], advisory=key[1],
                **({"configuration": capture.gradle.build["configuration"], "gradle_build_sha256": capture.build_sha256,
                    "classpath_sha256": project["jvm_calls"]["classpath_sha256"]} if capture.gradle else {}),
                component_ref=installations[key[0]], target=capture._step(target, None),
                input_sha256=capture.input_sha256, review_sha256=capture.catalog_sha256,
                entry_sha256=discovery["entry_sha256"], java=capture.java, handlers=handlers,
                status="incomplete" if reasons else "analyzed", reasons=sorted(reasons),
                truncated=discovery["truncated"] or "handler_output_limit" in reasons,
                runtime_proven=False, registration_proven=False, is_reachable=None)


def ci_entry(root, output, report, rows, args):
    """Keep automatic discovery separate from the completed CI decision."""
    try:
        require(not report["errors"] and not report["skipped"])
        project, = report["projects"]
        path = root / ("gradle.lockfile" if args.gradle_graph else "maven-deps.json")
        return review(path, args.jvm_jars, args.jvm_reviewed_targets, output,
                      project=project, findings=rows, finding_id=args.spring_entry[0],
                      gradle_graph=args.gradle_graph, gradle_build=args.gradle_build)
    except Exception:
        return {"status": "unknown", "reasons": ["spring_entry_review_unavailable"], "handlers": [],
                "registration_proven": False, "runtime_proven": False, "is_reachable": None}


def _selected(args, automatic):
    inputs = build_calls.Inputs(args.inventory.parent, args.report)
    summary, _ = inputs.document(args.report / "summary.json", inventory=True, allow_floats=True)
    raw, digest = inputs.capture(args.report / "findings.json", inventory=True)
    require(summary["findings_sha256"] == digest and summary["errors"] == [] and summary["skipped"] == [])
    findings = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=build_calls._invalid, parse_float=build_calls._finite)
    require(type(findings) is list and type(summary["projects"]) is list)
    project, = summary["projects"]
    require(project["input_sha256"] == args.input_sha256
            and project["jvm_calls"]["review_sha256"] == args.review_sha256)
    inspect = automatic or review
    result = inspect(args.inventory, args.jvm_jars, args.jvm_reviewed_targets, args.report,
                     project=project, findings=findings, gradle_graph=args.gradle_graph,
                     gradle_build=args.gradle_build, **({} if automatic else {"finding_id": args.fingerprint}))
    inputs.confirm()
    return result


def _cli(argv, *, automatic=None, render=None):
    description = "Review all eligible Spring findings offline." if automatic else __doc__
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("inventory", type=Path)
    for name in ("report", "jvm-jars", "jvm-reviewed-targets"):
        parser.add_argument("--" + name, action="append", type=Path, required=True)
    if render:
        parser.add_argument("--summary", action="store_true", help="Print compact English guidance instead of JSON")
    if not automatic:
        parser.add_argument("--fingerprint", action="append", required=True)
    for name in ("review-sha256", "input-sha256"):
        parser.add_argument("--" + name, action="append", required=True)
    parser.add_argument("--gradle-graph", type=Path, action="append")
    parser.add_argument("--gradle-build", type=Path, action="append")
    args = parser.parse_args(argv)
    if bool(args.gradle_graph) != bool(args.gradle_build):
        parser.error("Provide the approved Gradle graph and build together")
    for key, values in vars(args).items():
        if isinstance(values, list):
            if len(values) != 1:
                parser.error("Provide each option exactly once")
            setattr(args, key, values[0])
    try:
        result = _selected(args, automatic)
    except (ValueError, KeyError, TypeError, OSError, RecursionError, OverflowError, RuntimeError):
        print("Invalid Spring entry review", file=sys.stderr)
        return 4
    print(render(result) if render and args.summary else json.dumps(result, sort_keys=True))
    return 0


def main(argv=None):
    return _cli(argv)


if __name__ == "__main__":
    sys.exit(main())
