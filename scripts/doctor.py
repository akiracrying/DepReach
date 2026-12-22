"""Check local inputs for an offline CI scan without contacting package registries."""
import argparse
from collections import Counter
import json
from pathlib import Path
import platform
import re

from scripts.ci_data import Releases
from scripts.ci_profile import detect_profile
from scripts.discovery import check_path, discover, load_inventory
from scripts.doctor_sources import inspect_source


def _inventory(path, version, lookup):
    try:
        bom, coverage, _, _ = load_inventory(path, python_version=version, include_dev=True, pin_lookup=lookup)
        packages = {row["purl"] for row in bom["components"] if row.get("purl")}
        result = {"provider": coverage["provider"], "versions": len(packages),
                  "status": "ready" if packages else "empty", "completeness": coverage["completeness"],
                  "reasons": sorted(set(coverage["reasons"]))}
        if "pin_graph" in coverage:
            result["pin_graph"] = coverage["pin_graph"]
        if "go_imports" in coverage:
            result["go_imports"] = coverage["go_imports"]
        return result
    except Exception:
        # Never output exception text or an untrusted file name.
        return {"status": "invalid"}


def _preflight(args):
    source = inspect_source(advisories=args.advisories)
    root = args.root.absolute()
    result = {"schema_version": 1, "source": source, "python_version": args.python_version,
              "projects": [], "discovery": {"status": "invalid"}, "hints": []}
    hints = result["hints"]
    errors = source["status"] in {"unreadable", "invalid", "unavailable"}
    if source["status"] != "ready":
        if source["source"] == "vdb":
            hints.append("Refresh VDB in a trusted environment or supply a local OSV snapshot with --advisories.")
        else:
            hints.append("Use --advisories with a readable OSV snapshot containing active records.")
    registry = lookup = None
    if args.releases is not None:
        try:
            path = args.releases.absolute()
            check_path(path)
            registry = Releases(snapshot=path)
            lookup = registry.graph_lookup
            result["releases"] = {"status": "ready" if registry.info["records"] else "empty", **registry.info}
        except Exception:
            errors = True
            result["releases"] = {"status": "invalid"}
            hints.append("Check --releases for a single PyPI release document or an array of unique releases.")
    profile, reason = None, "unsafe_project"
    try:
        inputs, gaps = discover(root, skip={p.absolute() for p in (args.advisories, args.releases) if p})
    except (OSError, ValueError, RecursionError):
        errors = True
        hints.append("Use a readable project directory without linked ancestors.")
    else:
        status = "empty" if not inputs else "partial" if gaps else "ready"
        result["discovery"] = {"status": status, "inputs": len(inputs),
                               "skipped": dict(sorted(Counter(g["reason"] for g in gaps).items()))}
        if gaps or not inputs:
            hints.append("Provide a supported lockfile or exact pins. Check missing locks and skipped entries.")
        projects = result["projects"]
        for number, path in enumerate(inputs, 1):
            projects.append({"number": number, **_inventory(path, args.python_version, lookup)})
        if any(project["status"] == "invalid" for project in projects):
            errors = True
            hints.append("Check the unreadable or malformed dependency inputs before scanning.")
        if any(project["status"] == "empty" for project in projects):
            hints.append("At least one input has no exact package versions for the selected environment.")
        if any(project.get("provider") == "gomod" for project in projects):
            hints.append("Go module requirements are lower bounds. For import paths, scan a separate "
                         "go-deps.json from go list -deps -json in your trusted build.")
        if any("go_imports" in p and p["completeness"] != "complete" for p in projects):
            hints.append("Check Go export errors, missing imports and replacements in the build environment.")
        graph_states = {p["pin_graph"]["status"] for p in projects if "pin_graph" in p}
        if "not_requested" in graph_states and args.releases is None:
            hints.append("Supply --releases with trusted PyPI metadata to trace requirements.in to pinned versions.")
        if "incomplete" in graph_states:
            hints.append("Resolve missing metadata and unsatisfied Python constraints before preparing an update.")
        # Discovery already checked all original ancestors. Normalize a
        # legitimate sibling checkout such as ../app before profile selection.
        profile, reason = detect_profile(root.resolve())
        if profile in ("pytest", "unittest") and not re.fullmatch(r"3\.11(?:\.[0-9]{1,3})?", args.python_version):
            profile, reason = None, "unsupported_checker_python"
        if graph_states - {"resolved", "not_requested"}:
            profile, reason = None, "incomplete_pin_graph"
    if profile is None:
        if reason == "unsupported_python_path":
            hints.append('Check the pytest pythonpath. Only ["src"] with pinned pytest, regular Python '
                         'packages and unambiguous import names is supported.')
        hints.append("Use a read-only scan. Automatic selection needs one supported root project and tests.")
    else:
        hints.append("Use init --autofix with a reviewed Action SHA. Docker and the actual tests are checked at runtime.")
    result["autofix"] = {"profile": profile, "reason": reason, "checks": "not_run"}
    ready = (not errors and source["status"] == "ready" and result["discovery"]["status"] == "ready"
             and all(p["status"] == "ready" for p in result["projects"]))
    result["offline_scan_ready"] = ready
    result["exit_code"] = 4 if errors else 0 if ready and (profile or not args.require_autofix) else 3
    return result


def _display(report):
    source = report["source"]
    print(f"Offline scan   {'ready' if report['offline_scan_ready'] else 'check inputs'}")
    print(f"Advisories     {source['source']} · {source['status']}")
    discovery = report["discovery"]
    print(f"Discovery      {discovery['status']} · {len(report['projects'])} inputs")
    for item in report["projects"]:
        print(f"  {item['number']:>3}  {item.get('provider', 'unknown')} · {item['status']} · "
              f"{item.get('versions', 0)} versions · {item.get('completeness', 'unknown')} coverage")
        if "pin_graph" in item:
            graph = item["pin_graph"]
            print(f"       Python graph · {graph['status']} · {graph['reachable']} of {graph['pins']} pins linked")
        if imports := item.get("go_imports"):
            print(f"       Go imports · {imports['connected_packages']} of {imports['external_packages']} "
                  f"packages linked · {imports['missing_imports']} missing imports")
    check = report["autofix"]
    print(f"Draft profile  {check['profile'] or 'read-only'} · {check['reason']} · tests not run")
    for hint in report["hints"]:
        print("  " + hint)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach doctor", description=__doc__, allow_abbrev=False)
    parser.add_argument("root", nargs="?", type=Path, default=Path.cwd())
    parser.add_argument("--advisories", type=Path, help="Local OSV snapshot instead of VDB")
    parser.add_argument("--releases", type=Path, help="Local PyPI metadata for paired requirements")
    parser.add_argument("--python-version", default=platform.python_version())
    parser.add_argument("--require-autofix", action="store_true", help="Require a supported automatic checker profile")
    parser.add_argument("--json", action="store_true", help="Print a machine-readable readiness report")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[1-9]\.[0-9]{1,2}(?:\.[0-9]{1,3})?", args.python_version):
        parser.error("Expected a numeric Python version")
    report = _preflight(args)
    if args.json:
        print(json.dumps(report, sort_keys=True, ensure_ascii=True))
    else:
        _display(report)
    return report["exit_code"]
