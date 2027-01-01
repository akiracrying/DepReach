"""Conditional Go paths from an explicitly selected application function."""

import argparse
import json
from pathlib import Path
import sys

from packageurl import PackageURL

from scripts import build_calls, go_scope
from scripts.build_calls import require
from scripts.ci_data import _unique
from scripts.ci_diff import fingerprint
from scripts.discovery import load_inventory
from scripts.go_call_review import Review


def _bind(path, capture, project, finding):
    require(project["provider"] == "go-list" and project["status"] == "scanned"
            and project["completeness"] == "complete" and project["input_sha256"] == capture.input_sha256
            and finding["manifest"] == project["manifest"]
            and finding["manifest"].split("/")[-1] == path.name
            and finding["fingerprint"] == fingerprint(finding))
    summary = project["go_calls"]
    require(summary["scope"] == "go_main_static_v1"
            and summary["entry"] == capture.graph["entry"]
            and summary["build"] == capture.graph["build"] and summary["build"]["cgo"] is False
            and summary["calls_sha256"] == capture.calls_sha256
            and summary["review_sha256"] == capture.review_sha256)
    bom, inventory, paths, _ = load_inventory(path, include_dev=True, python_version=None)
    package = PackageURL.from_string(finding["purl"])
    require(finding["package"] == f"{package.namespace}/{package.name}"
            and finding["installed_version"] == package.version)
    refs = sorted(c["bom-ref"] for c in bom["components"] if c["purl"] == finding["purl"])
    require(refs and refs == finding["component_refs"]
            and paths.for_finding(finding) == finding["dependency_paths"])
    if "go_package_evidence" in finding:
        go_scope.previous_count(finding, paths, inventory_complete=True)
    # Reproduce main on a private row before changing the traversal root.
    row = dict(finding)
    capture.attach(inventory, [row], paths)
    require(finding["go_call_evidence"] == row["go_call_evidence"] and len(capture.used) == 1)
    targets = capture.targets[next(iter(capture.used))]
    require(len(targets) == 1)
    return targets[0]


def review(path, calls, catalog, output, *, project, finding, package, symbol, file, line, sha256):
    """Inspect one possible entry using a trusted CI project and its original finding."""
    entry = dict(package=package, symbol=symbol, file=file, line=line, sha256=sha256)
    return compare(path, calls, catalog, output, project=project, finding=finding, entries=[entry])[0]


MAX_ENTRIES = 16


def compare(path, calls, catalog, output, *, project, finding, entries):
    """Review up to sixteen distinct entries in request order against one validated graph."""
    try:
        require(path.name == "go-deps.json" and type(entries) is list and 1 <= len(entries) <= MAX_ENTRIES)
        seen = set()
        for pin in entries:
            require(type(pin) is dict and set(pin) == {"package", "symbol", "file", "line", "sha256"})
            require(pin["symbol"] not in seen)
            seen.add(pin["symbol"])
        capture = Review(path, calls, catalog, output)
        target = _bind(path, capture, project, finding)
        results = [_inspect(capture, target, finding, **pin) for pin in entries]
        capture.confirm()
        return results
    except (KeyError, TypeError, ValueError, AttributeError, OSError, IndexError):
        raise ValueError("Invalid Go entry review") from None


def _inspect(capture, target, finding, *, package, symbol, file, line, sha256):
    graph = capture.graph
    require(package == graph["entry"] and type(symbol) is str
            and symbol not in {"main", "_"} and "." not in symbol)
    entry = package, symbol
    node = graph["functions"][entry]
    require(type(line) is int and line == node["line"] and file == node["file"]
            and sha256 == graph["sources"][package, file])

    capture.used.clear()
    capture.previous, capture.gaps = build_calls.walk(entry, capture._outgoing)
    data = capture._assess(finding)
    return {
        "scope": "go_selected_entry_static_v1",
        "entry": {"package": package, "symbol": symbol, "file": file, "line": line, "sha256": sha256},
        "target": target, "fingerprint": finding["fingerprint"], "build": graph["build"],
        "input_sha256": capture.input_sha256, "calls_sha256": capture.calls_sha256,
        "review_sha256": capture.review_sha256,
        "status": "path_found" if data["witnesses"] else data["status"],
        "witnesses": data["witnesses"], "reasons": data["reasons"],
        "registration_proven": False, "runtime_proven": False, "is_reachable": None,
    }


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"Specify {option_string} only once")
        setattr(namespace, self.dest, values)


def _report(inputs, report, selected):
    summary, _ = inputs.document(report / "summary.json", inventory=True, allow_floats=True)
    raw, digest = inputs.capture(report / "findings.json", inventory=True)
    require(summary["findings_sha256"] == digest)
    rows = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                      parse_constant=build_calls._invalid, parse_float=build_calls._finite)
    require(type(rows) is list and type(summary["projects"]) is list)
    finding, = (row for row in rows if row["fingerprint"] == selected)
    project, = (item for item in summary["projects"] if item["manifest"] == finding["manifest"])
    return project, finding


def _selected(args):
    inputs = build_calls.Inputs(args.inventory.parent, args.report)
    project, finding = _report(inputs, args.report, args.fingerprint)
    result = review(args.inventory, args.go_calls, args.go_reviewed_targets, args.report,
                    project=project, finding=finding, package=args.package, symbol=args.symbol,
                    file=args.file, line=args.line, sha256=args.sha256)
    inputs.confirm()
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("inventory", type=Path, help="Original go-deps.json")
    for option in ("report", "go-calls", "go-reviewed-targets"):
        parser.add_argument("--" + option, type=Path, required=True, action=_Once)
    for option in ("fingerprint", "package", "symbol", "file", "sha256"):
        parser.add_argument("--" + option, required=True, action=_Once)
    parser.add_argument("--line", type=int, required=True, action=_Once)
    args = parser.parse_args(argv)
    try:
        result = _selected(args)
    except (ValueError, KeyError, TypeError, OSError, RecursionError, OverflowError):
        print("Invalid Go entry review", file=sys.stderr)
        return 4
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
