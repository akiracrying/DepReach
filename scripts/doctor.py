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
        for key in ("pin_graph", "go_imports", "resolution_graph", "composer_graph"):
            if key in coverage:
                result[key] = coverage[key]
        return result
    except Exception:
        # Never output exception text or an untrusted file name.
        return {"status": "invalid"}


def _selection(root, inputs):
    # Match init --autofix without exposing directory names in either format.
    directory = root.resolve()
    profile, reason = detect_profile(directory)
    if profile and (len(inputs) != 1 or inputs[0].parent != root):
        return None, "unsupported_project", {}
    if (profile or reason not in {"multiple_projects", "unsupported_project"}
            or not inputs or any(path.parent == root for path in inputs)):
        return profile, reason, {}
    from scripts.ci_components import select_components
    drafts, scans, reason = select_components(directory)
    if not drafts:
        return None, reason, {}
    # Setup omits .github/workflows. Every discovered input must correspond
    # to exactly one service, even when some services can only be scanned.
    locations = {path.parent.relative_to(root).as_posix(): path.name for path in inputs}
    if (len(locations) != len(inputs) or len(drafts) + len(scans) != len(inputs)
            or (set(drafts) | set(scans)) != set(locations)
            or any(locations[path] != name for path, name in scans.items())):
        return None, "unsupported_project", {}
    details = {"profiles": dict(sorted(Counter(drafts.values()).items()))}
    if scans:
        details.update(drafts=len(drafts), read_only=len(scans))
    return "components", reason, details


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
    profile, reason, components = None, "unsafe_project", {}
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
        providers = {project.get("provider") for project in projects}
        if "maven" in providers and "maven-tree" not in providers:
            hints.append("Include maven-deps.json from the Maven dependency:tree JSON export in your trusted build.")
        if "nuget-xml" in providers and "nuget-assets" not in providers:
            hints.append("Scan project.assets.json from the matching NuGet restore to see resolved package paths.")
        if providers & {"maven-tree", "nuget-assets"}:
            hints.append("Build exports and declarations are independent inputs. Check the target and freshness "
                         "of each export in the trusted build.")
        if "gomod" in providers:
            hints.append("Go module requirements are lower bounds. For import paths, scan a separate "
                         "go-deps.json from go list -deps -json in your trusted build.")
        if "bun" in providers:
            hints.append("Keep bun.lock and package.json together. The lock describes registry versions. "
                         "The installed Bun tree and platform selection remain unverified.")
        if any("composer_root_requirements_unknown" in p.get("reasons", []) for p in projects):
            hints.append("Keep composer.json with its matching composer.lock. Check content-hash and "
                         "the supported version constraints before relying on dependency paths.")
        if any("go_imports" in p and p["completeness"] != "complete" for p in projects):
            hints.append("Check Go export errors, missing imports and replacements in the build environment.")
        graph_states = {p["pin_graph"]["status"] for p in projects if "pin_graph" in p}
        if "not_requested" in graph_states and args.releases is None:
            hints.append("Supply --releases with trusted PyPI metadata to trace requirements.in to pinned versions.")
        if "incomplete" in graph_states:
            hints.append("Resolve missing metadata and unsatisfied Python constraints before preparing an update.")
        # Discovery already checked all original ancestors. Normalize a
        # legitimate sibling checkout such as ../app before profile selection.
        profile, reason, components = _selection(root, inputs)
        if ({"pytest", "unittest"}.intersection({profile, *components.get("profiles", {})})
                and not re.fullmatch(r"3\.11(?:\.[0-9]{1,3})?", args.python_version)):
            profile, reason = None, "unsupported_checker_python"
        if graph_states - {"resolved", "not_requested"}:
            profile, reason = None, "incomplete_pin_graph"
    if profile is None:
        if reason == "unsupported_python_path":
            hints.append('Check the pytest pythonpath. Only ["src"] with pinned pytest, regular Python '
                         'packages and unambiguous import names is supported.')
        hints.append("Use a read-only scan. Automatic selection needs a supported root project or independent "
                     "services. Each draft job needs supported tests.")
    else:
        hints.append("Use init --autofix with a reviewed Action SHA. Docker, tests and draft delivery are unchecked.")
        if components.get("read_only"):
            hints.append("The fleet overview combines draft jobs and read-only scans. "
                         "Read-only services cannot receive automatic updates. "
                         "--require-autofix needs a draft profile for every service.")
            hints.append("Keep one dependency input per service. Scan any additional build exports separately.")
        if any(project.get("provider") == "pnpm" for project in result["projects"]):
            from scripts.checked_pnpm import CLI
            hints.append(f"The pnpm checker also needs a verified pnpm@{CLI.version} CLI archive alongside the "
                         "package tarballs. This check does not download or verify archives.")
    result["autofix"] = {"profile": profile, "reason": reason, "checks": "not_run"}
    if profile == "components":
        result["autofix"].update(components)
    ready = (not errors and source["status"] == "ready" and result["discovery"]["status"] == "ready"
             and all(p["status"] == "ready" for p in result["projects"]))
    result["offline_scan_ready"] = ready
    all_drafts = profile is not None and not components.get("read_only")
    result["exit_code"] = 4 if errors else 0 if ready and (all_drafts or not args.require_autofix) else 3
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
        if graph := item.get("composer_graph"):
            print(f"       Composer requirements · {graph['direct']} direct · {graph['transitive']} transitive · "
                  f"{graph['development']} development packages")
        if graph := item.get("resolution_graph"):
            print(f"       Build export · {graph['direct']} direct · {graph['transitive']} transitive · "
                  f"{graph['disconnected']} unlinked")
    check = report["autofix"]
    print(f"Draft profile  {check['profile'] or 'read-only'} · {check['reason']} · tests not run")
    if check.get("read_only"):
        print(f"  Draft jobs   {check['drafts']} · Read-only scans {check['read_only']}")
    if check.get("profiles"):
        print("  Services     " + " · ".join(f"{count} {name}" for name, count in check["profiles"].items()))
    for hint in report["hints"]:
        print("  " + hint)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach doctor", description=__doc__, allow_abbrev=False)
    parser.add_argument("root", nargs="?", type=Path, default=Path.cwd())
    parser.add_argument("--advisories", type=Path, help="Local OSV snapshot instead of VDB")
    parser.add_argument("--releases", type=Path, help="Local PyPI metadata for paired requirements")
    parser.add_argument("--python-version", default=platform.python_version())
    parser.add_argument("--require-autofix", action="store_true", help="Require a supported checker for every project")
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
