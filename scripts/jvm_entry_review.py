"""Review a conditional application method on a pinned JVM classpath."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import zipfile

from scripts import build_calls, jvm_review
from scripts.build_calls import require
from scripts.ci_data import _unique
from scripts.ci_diff import fingerprint
from scripts.discovery import declaration_bytes, load_inventory

_FIELDS = {"owner", "name", "descriptor", "class_sha256", "input_sha256", "review_sha256", "fingerprint"}


def _same(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def _entry(capture, pin):
    method = jvm_review._identity(pin)
    declared = capture._method(method)
    require(declared and method != capture.entry and not method[1].startswith("<")
            and not declared.access & (0x0400 | 0x0100) and capture.packages[method[0]] is None)
    # Read only the already validated application archive and check its bytes again.
    digest = capture.digests[method[0]]
    jar, = (p for p, value in capture.inputs.digests.items() if value == digest)
    raw = declaration_bytes(jar, 16 << 20)
    require(hashlib.sha256(raw).hexdigest() == digest)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        require(hashlib.sha256(archive.read(method[0] + ".class")).hexdigest() == pin["class_sha256"])
    return method


def _bind(path, jars, catalog, output, project, findings, finding_id, gradle_graph=None, gradle_build=None):
    """Validate one original finding and reproduce Main before any alternate traversal."""
    require(project["manifest"] == path.name and project["status"] == "scanned")
    gradle = None
    if path.name == "gradle.lockfile":
        from scripts.gradle_build import Selection
        require(gradle_graph is not None and gradle_build is not None)
        gradle = Selection(path, gradle_graph, gradle_build, output)
    else:
        require(path.name == "maven-deps.json" and gradle_graph is None and gradle_build is None)
    capture = jvm_review.Review(path, jars, catalog, output, gradle=gradle)
    require(project["input_sha256"] == capture.input_sha256)
    bom, inventory, paths, _ = load_inventory(path, include_dev=True, python_version=None)
    require(project["provider"] == inventory["provider"] and project["findings"] == len(findings))
    rows = [dict(row) for row in findings]
    row, = (r for r in rows if r["fingerprint"] == finding_id)
    require(row["manifest"] == path.name and fingerprint(row) == finding_id)
    refs = sorted(c["bom-ref"] for c in bom["components"] if c.get("purl") == row["purl"])
    require(refs == row["component_refs"] and _same(paths.for_finding(row), row["dependency_paths"]))
    if gradle:
        gradle.bind(bom, inventory)
    summary = capture.attach(inventory, rows, paths)
    if gradle:
        require(_same(gradle.attach(rows), project["gradle_build"]) and all(
            _same(r["gradle_build_evidence"], saved["gradle_build_evidence"])
            for r, saved in zip(rows, findings)))
    require(_same(project["jvm_calls"], summary) and all(
        _same(r["jvm_call_evidence"], saved["jvm_call_evidence"]) for r, saved in zip(rows, findings)))
    key = build_calls.match(row, capture.targets, set())
    require(key is not None)
    target, = capture.targets[key]
    installations = (capture._gradle_refs(inventory, paths) if gradle
                     else jvm_review._runtime_refs(paths, capture.selected.keys()))
    return capture, row, installations, key, target


def _walk(capture, row, installations, entry):
    capture.used.clear()
    capture.traverse(entry)
    return capture._assess(row, installations)


def review(path, jars, catalog, output, *, project, findings, pin, gradle_graph=None, gradle_build=None):
    """Rebuild the original main evidence before inspecting a separate entry."""
    try:
        require(type(pin) is dict and set(pin) == _FIELDS and all(type(v) is str for v in pin.values()))
        capture, row, installations, key, target = _bind(
            path, jars, catalog, output, project, findings, pin["fingerprint"], gradle_graph, gradle_build)
        require(capture.input_sha256 == pin["input_sha256"] and capture.catalog_sha256 == pin["review_sha256"])
        gradle, summary = capture.gradle, project["jvm_calls"]
        entry = _entry(capture, pin)
        data = _walk(capture, row, installations, entry)
        capture.confirm()
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, zipfile.BadZipFile):
        raise ValueError("Invalid JVM entry review") from None
    return {
        "scope": "jvm_selected_entry_static_v1", "entry": capture._step(entry, None),
        "class_sha256": pin["class_sha256"], "fingerprint": pin["fingerprint"],
        "input_sha256": capture.input_sha256, "review_sha256": capture.catalog_sha256,
        **({"configuration": gradle.build["configuration"], "gradle_build_sha256": capture.build_sha256,
            "classpath_sha256": summary["classpath_sha256"]} if gradle else {}),
        "java": capture.java, "target": capture._step(target, None), "purl": key[0],
        "advisory": key[1], "component_ref": installations[key[0]],
        "status": "path_found" if data["witnesses"] else data["status"],
        "witnesses": data["witnesses"], "reasons": data["reasons"],
        "runtime_proven": False, "registration_proven": False, "is_reachable": None,
    }


def selection(inputs, file, digest):
    doc, actual = inputs.document(Path(file), 16 * 1024)
    require(actual == digest and set(doc) == {"schema_version", "entry"}
            and type(doc["schema_version"]) is int and doc["schema_version"] == 1)
    return doc["entry"]


def ci_entry(root, output, report, rows, args):
    """Attach a separate conditional result only after the CI decision."""
    try:
        require(not report["errors"] and not report["skipped"])
        project, = report["projects"]
        path = root / ("gradle.lockfile" if args.gradle_graph else "maven-deps.json")
        inputs = build_calls.Inputs(root, output)
        file, digest = args.jvm_entry[0]
        pin = selection(inputs, file, digest)
        result = review(path, args.jvm_jars, args.jvm_reviewed_targets, output, project=project,
                        findings=rows, pin=pin, gradle_graph=args.gradle_graph, gradle_build=args.gradle_build)
        inputs.confirm()
        return dict(result, selection_sha256=digest)
    except Exception:
        return {"status": "unknown", "reasons": ["jvm_entry_review_unavailable"], "witnesses": [],
                "registration_proven": False, "runtime_proven": False, "is_reachable": None}


def _selected(args):
    inputs = build_calls.Inputs(args.inventory.parent, args.report)
    pin = selection(inputs, *args.jvm_entry[0])
    summary, _ = inputs.document(args.report / "summary.json", inventory=True, allow_floats=True)
    raw, digest = inputs.capture(args.report / "findings.json", inventory=True)
    require(summary["findings_sha256"] == digest and summary["errors"] == [] and summary["skipped"] == [])
    findings = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=build_calls._invalid, parse_float=build_calls._finite)
    require(type(findings) is list and type(summary["projects"]) is list)
    project, = summary["projects"]
    result = review(args.inventory, args.jvm_jars[0], args.jvm_reviewed_targets[0], args.report,
                    project=project, findings=findings, pin=pin,
                    gradle_graph=args.gradle_graph, gradle_build=args.gradle_build)
    inputs.confirm()
    return dict(result, selection_sha256=args.jvm_entry[0][1])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--report", type=Path, action="append", required=True)
    parser.add_argument("--jvm-jars", type=Path, action="append", required=True)
    parser.add_argument("--jvm-reviewed-targets", type=Path, action="append", required=True)
    parser.add_argument("--jvm-entry", nargs=2, metavar=("FILE", "SHA256"), action="append", required=True)
    parser.add_argument("--gradle-graph", type=Path, action="append")
    parser.add_argument("--gradle-build", type=Path, action="append")
    args = parser.parse_args(argv)
    if args.gradle_graph or args.gradle_build:
        if len(args.gradle_graph or []) != 1 or len(args.gradle_build or []) != 1:
            parser.error("Provide --gradle-graph and --gradle-build once together")
        args.gradle_graph, = args.gradle_graph
        args.gradle_build, = args.gradle_build
    if any(len(values) != 1 for values in (args.report, args.jvm_jars, args.jvm_reviewed_targets, args.jvm_entry)):
        parser.error("Provide each option exactly once")
    args.report, = args.report
    try:
        result = _selected(args)
    except (ValueError, KeyError, TypeError, OSError, RecursionError, OverflowError, RuntimeError):
        print("Invalid JVM entry review", file=sys.stderr)
        return 4
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
