"""Discover projects, match advisories and prepare updates without running project code."""
import argparse
import hashlib
import os
import platform
import re
import stat
import sys
import uuid
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote

from scripts.ci_data import Advisories, Releases, NpmReleases, _document
from scripts.ci_diff import compare_runs, fingerprint
from scripts.ci_html import write_report
from scripts.ci_proposals import prepare
from scripts.discovery import EXCLUDED, check_path, discover, load_inventory
from scripts.osv import LEVELS
from scripts.reachability_result import result
from scripts.remediation import build_plan
from scripts.sarif_report import vulns_to_sarif
from scripts.scan_summary import atomic_output, write_json


def _matches(bom, paths, provider, manifest, *, inventory_paths=False):
    refs = defaultdict(list)
    issues, rows = set(), []
    for component in bom["components"]:
        if component.get("purl"):
            refs[component["purl"]].append(component["bom-ref"])
        else:
            issues.add("component_without_purl")
    checked = 0
    if hasattr(provider, "prefetch"):
        provider.prefetch(refs)
    for purl, locations in sorted(refs.items()):
        findings, gaps = provider.lookup(purl)
        issues.update(gaps)
        if findings or not gaps:
            checked += 1
        for finding in findings:
            row = {**finding, "component_refs": sorted(locations), "manifest": manifest,
                   "reachability": result("unsupported", reasons=["inventory_only"])}
            field = "installation_paths" if not inventory_paths and purl.startswith("pkg:npm/") and manifest.endswith(
                ("package-lock.json", "npm-shrinkwrap.json")) else "dependency_paths"
            row[field] = paths.for_finding(row)
            row["fingerprint"] = fingerprint(row)
            rows.append(row)
    if not refs:
        issues.add("no_versioned_components")
    return rows, checked, sorted(issues)


def _options(args):
    return dict(include_dev=not args.omit_dev, python_version=args.python_version,
                target_os=args.target_os, target_cpu=args.target_cpu, node_version=args.node_version, libc=args.libc)


def _scan(path, manifest, directory, args, provider, releases, policy):
    from scripts.mitigations import open_risks
    options = _options(args)
    bom, inventory, paths, data = load_inventory(path, **options)
    write_json(directory / "sbom.json", bom)
    write_json(directory / "inventory.json", inventory)
    rows, checked, gaps = _matches(bom, paths, provider, manifest)
    if provider.info.get("update") == "failed":
        gaps.append("database_refresh_failed")
    actionable = [r for r in rows if r["purl"].startswith(("pkg:pypi/", "pkg:npm/"))]
    plan = build_plan(actionable, data if isinstance(data, bytes) else None)
    risks = open_risks(rows, plan, policy=policy)
    write_json(directory / "findings.json", rows)
    write_json(directory / "plan.json", plan)
    write_json(directory / "open-risks.json", risks)
    try:
        status, proposal = prepare(path, directory, bom, inventory, data, plan, rows, gaps, options, provider, releases)
    except Exception as exc:
        # Preserve positive matches even if the release service or rescan failed.
        status, proposal = "error", None
        write_json(directory / "proposal.json", {"status": status, "kind": type(exc).__name__})
    summary = {"manifest": manifest, "artifacts": directory.name, "status": "scanned",
               "sbom_sha256": hashlib.sha256((directory / "sbom.json").read_bytes()).hexdigest(),
               "provider": inventory["provider"], "input_sha256": inventory["input_sha256"],
               "manifest_sha256": inventory.get("manifest_sha256"),
               "completeness": inventory["completeness"], "inventory_reasons": inventory["reasons"],
               "instances": len(bom["components"]), "versions_checked": checked,
               "packages": sorted({c["purl"] for c in bom["components"] if c.get("purl")}),
               "lookup_issues": sorted(gaps), "findings": len(rows), "update": status}
    return summary, rows, proposal


def _sarif(rows):
    sarif = vulns_to_sarif(rows)
    for row, item in zip(rows, sarif["runs"][0]["results"]):
        item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = quote(row["manifest"], safe="/")
        item["partialFingerprints"] = {"depreachFinding/v1": row["fingerprint"]}
        for field in ("dependency_paths", "aliases", "source"):
            if field in row:
                item["properties"][field] = row[field]
    return sarif


def _replace(path, before, after):
    check_path(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or path.read_bytes() != before:
        raise ValueError("Changed or linked input")
    with atomic_output(path) as tmp:
        tmp.write_bytes(after)
        tmp.chmod(stat.S_IMODE(info.st_mode) & 0o777)
        check_path(path)
        if path.read_bytes() != before:
            raise ValueError("Input changed while preparing update")


def apply_updates(proposals):
    """Apply to a disposable trusted checkout. Recheck bytes and roll back on failure."""
    applied = []
    try:
        for path, before, after in proposals:
            _replace(path, before, after)
            applied.append((path, before, after))
    except Exception:
        for path, before, after in reversed(applied):
            _replace(path, after, before)
        raise


def _check_inputs(root, skip, report, args):
    inputs, skipped = discover(root, skip=skip)
    if skipped != report["skipped"] or len(inputs) != len(report["projects"]):
        raise ValueError("Discovery scope changed")
    for path, project in zip(inputs, report["projects"]):
        if project["manifest"] != path.relative_to(root).as_posix():
            raise ValueError("Inventory moved")
        _, current, _, _ = load_inventory(path, **_options(args))
        if any(project.get(key) != current.get(key) for key in ("provider", "input_sha256", "manifest_sha256")):
            raise ValueError("Inventory changed")


def _matches_policy(rows, threshold):
    if threshold == "never":
        return False
    if threshold == "any":
        return bool(rows)
    for row in rows:
        level = str(row.get("severity") or "UNKNOWN").upper()
        if level in LEVELS and LEVELS.index(level) >= LEVELS.index(threshold.upper()):
            return True
    return False


def _summarize(report, rows, args, *, diff=None):
    scanned = [p for p in report["projects"] if p["status"] == "scanned"]
    gaps = (bool(report["skipped"]) or not scanned or
            any(p["lookup_issues"] or p["completeness"] != "complete" for p in scanned))
    chosen = diff["new"] + diff["added_instances"] if args.new_only and diff is not None else rows
    uncertain = False
    if diff is not None:
        report["comparison"] = {key: len(diff[key]) for key in
                                ("new", "resolved", "unchanged", "new_advisories", "uncertain", "coverage_regressions",
                                 "added_instances", "removed_instances")}
        report["comparison"]["comparable"] = diff["comparable"]
        uncertain = bool(diff["coverage_regressions"] or not diff["comparable"] or
                         any(row.get("diff_side") == "head" for row in diff["uncertain"]))
    report.update(projects_scanned=len(scanned), versions_checked=sum(p["versions_checked"] for p in scanned),
                  findings=len(rows), coverage="partial" if gaps else "complete_for_inputs",
                  policy={"fail_on": args.fail_on, "require_complete": args.require_complete,
                          "new_only": args.new_only, "triggered": _matches_policy(chosen, args.fail_on)})
    if report["errors"]:
        report.update(status="error", coverage="unknown", exit_code=4)
    elif (not report["versions_checked"] or (gaps and args.require_complete)
          or report.get("verification") in ("failed", "blocked")
          or (uncertain and (args.new_only or args.require_complete))):
        report.update(status="incomplete", exit_code=3)
    elif report["policy"]["triggered"]:
        report.update(status="policy_failed", exit_code=1)
    else:
        report.update(status="observed" if gaps or rows else "scanned", exit_code=0)


def _markdown(report):
    # No user-controlled Markdown, terminal sequences, advisory descriptions or URLs.
    lines = ["## DepReach", "", f"**{report['status']}** · {report['coverage'].replace('_', ' ')}",
             "", "| Projects scanned | Versions checked by project | Findings | Skipped | Errors |",
             "|---:|---:|---:|---:|---:|",
             f"| {report['projects_scanned']} | {report['versions_checked']} | {report['findings']} | "
             f"{len(report['skipped'])} | {len(report['errors'])} |", "",
             "The scan covers versioned inputs. Runtime reachability was not assessed.",
             "", f"Application checks · {report.get('verification', 'not_run')}",
             "", "View summary.json for paths, gaps and project artifacts."]
    if report["applied"]:
        lines += ["", f"Changed {len(report['applied'])} file(s) in the checkout. Findings refer to the original files."]
    if "delivery" in report:
        lines += ["", f"Draft delivery · {report['delivery']['status']}"]
    if "comparison" in report:
        diff = report["comparison"]
        lines += ["", f"Compared with base · {diff['new']} new · {diff['added_instances']} additional copies · "
                  f"{diff['resolved']} resolved · "
                  f"{diff['uncertain']} uncertain · {diff['coverage_regressions']} coverage regressions"]
    return "\n".join(lines) + "\n"


def _new_report(args):
    return {"format": "depreach.ci", "schema_version": 1, "projects": [], "skipped": [], "errors": [],
              "applied": [], "scope": "declarative_inventory", "excluded_directories": sorted(EXCLUDED),
              "target_os": args.target_os, "target_cpu": args.target_cpu, "node_version": args.node_version,
              "libc": args.libc,
              "python_version": args.python_version, "include_dev": not args.omit_dev}


def _scan_projects(args, root, output, report, inputs, provider, releases, policy):
    report["advisories"] = provider.info
    report["releases"] = {name: registry.info for name, registry in releases.items()}
    rows, proposals = [], []
    for number, path in enumerate(inputs, 1):
        manifest = path.relative_to(root).as_posix()
        directory = output / f"project-{number:04d}"
        try:
            project, findings, proposal = _scan(path, manifest, directory, args, provider, releases, policy)
            rows.extend(findings)
            if any(reason.startswith(("osv_batch_", "osv_detail_", "osv_modified_"))
                   for reason in project["lookup_issues"]):
                report["errors"].append({"stage": "advisories", "manifest": manifest,
                                         "kind": "incomplete_osv_response"})
            if project["update"] == "error":
                report["errors"].append({"stage": "proposal", "manifest": manifest, "kind": "verification_failed"})
            if proposal:
                proposals.append(proposal)
        except Exception as exc:
            # Exceptions may contain raw registry credentials and untrusted terminal control codes.
            report["errors"].append({"stage": "scan", "manifest": manifest, "kind": type(exc).__name__})
            project = {"manifest": manifest, "status": "failed"}
        report["projects"].append(project)
    return rows, proposals


def _run(args, root, output):
    report = _new_report(args)
    rows, proposals, diff = [], [], None
    stage = "discovery"
    try:
        skip = {p.absolute() for p in (output, args.advisories, args.releases, args.npm_releases, args.mitigations) if p}
        if args.base_root:
            check_path(args.base_root.absolute())
            skip.add(args.base_root.resolve())
        inputs, report["skipped"] = discover(root, skip=skip)
        if inputs or args.base_root:
            stage = "mitigations"
            from scripts.mitigations import validate_policy
            policy = _document(args.mitigations)[0] if args.mitigations else None
            if args.mitigations:
                validate_policy(policy)
            stage = "advisories"
            provider = Advisories(args.source, snapshot=args.advisories, offline=args.offline)
            stage = "releases"
            releases = {"pypi": Releases(snapshot=args.releases, network=args.allow_pypi),
                        "npm": NpmReleases(snapshot=args.npm_releases, network=args.allow_npm)}
            rows, proposals = _scan_projects(args, root, output, report, inputs, provider, releases, policy)
        stage = "export"
        write_json(output / "findings.json", rows)
        write_json(output / "results.sarif", _sarif(rows))
        if args.base_root:
            stage = "comparison"
            base = args.base_root.absolute()
            base_report = _new_report(args)
            paths, base_report["skipped"] = discover(base, skip=skip)
            base_rows, _ = _scan_projects(args, base, output / "base", base_report, paths,
                                          provider, {"pypi": Releases(), "npm": NpmReleases()}, policy)
            _summarize(base_report, base_rows, args)
            write_json(output / "base/summary.json", base_report)
            write_json(output / "base/findings.json", base_rows)
            if base_report["errors"]:
                report["errors"].append({"stage": stage, "kind": "base_scan_failed"})
            _summarize(report, rows, args)
            diff = compare_runs({"summary": base_report, "findings": base_rows},
                                {"summary": report, "findings": rows}, same_run=True)
            write_json(output / "diff.json", diff)
        _summarize(report, rows, args, diff=diff)
        if args.verify_image and proposals and report["exit_code"] == 0:
            stage = "verification"
            from scripts.isolated_tests import confirm, run_checks
            _check_inputs(root, skip, report, args)
            checks = dict(image=args.verify_image, timeout=args.verify_timeout, exclude=skip)
            expected = tuple(proposals)
            tests = run_checks(root, proposals, **checks)
            if tests.get("status") == "passed":
                verified = confirm(root, proposals, tests, **checks)
                if not verified or tuple(proposals) != expected:
                    tests = {"status": "blocked", "reasons": ["unconfirmed_verification_inputs"]}
                else:
                    report["verified_inputs"] = verified
            report["verification"] = tests["status"] if tests["status"] in ("failed", "passed") else "blocked"
            write_json(output / "verification.json", tests)
            _summarize(report, rows, args, diff=diff)
        if args.apply and proposals and report["exit_code"] == 0:
            stage = "apply"
            _check_inputs(root, skip, report, args)
            apply_updates(proposals)
            report["applied"] = [p.relative_to(root).as_posix() for p, _, _ in proposals]
        if args.github_draft and proposals and report["exit_code"] == 0:
            stage = "delivery"
            from scripts.github_pr import submit
            _check_inputs(root, skip, report, args)
            report["delivery"] = submit(root, proposals, report)
            write_json(output / "delivery.json", report["delivery"])
            if report["delivery"]["status"] == "blocked":
                report["errors"].append({"stage": stage, "kind": report["delivery"]["reason"]})
    except Exception as exc:
        report["errors"].append({"stage": stage, "kind": type(exc).__name__})
    _summarize(report, rows, args, diff=diff)
    try:
        write_report(output, report, rows)
    except Exception as exc:
        report["errors"].append({"stage": "html", "kind": type(exc).__name__})
        _summarize(report, rows, args, diff=diff)
    write_json(output / "summary.json", report)
    with atomic_output(output / "summary.md") as tmp:
        tmp.write_text(_markdown(report), encoding="utf-8")
    print(f"DepReach {report['status']} | {report['projects_scanned']} inputs | "
          f"{len(rows)} findings | {report['coverage']} | {len(report['errors'])} errors")
    print("Report " + ascii(str(output / "summary.json")))
    return report["exit_code"]


def main(argv=None):
    parser = argparse.ArgumentParser(prog="depreach ci", description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path, nargs="?", default=Path.cwd())
    parser.add_argument("-o", "--output", type=Path, help="New artifact directory. Defaults to .depreach-ci/RUN.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--source", choices=("vdb", "osv"), default="vdb",
                        help="VDB by default. OSV sends package names and versions to api.osv.dev.")
    source.add_argument("--advisories", type=Path, help="Use a local OSV JSON record, array or vulns envelope")
    parser.add_argument("--offline", action="store_true", help="Never refresh VDB or contact data providers")
    releases = parser.add_mutually_exclusive_group()
    releases.add_argument("--releases", type=Path, help="PyPI version JSON snapshot for plain pin proposals")
    releases.add_argument("--allow-pypi", action="store_true", help="Send Python package names and versions to PyPI")
    npm = parser.add_mutually_exclusive_group()
    npm.add_argument("--npm-releases", type=Path, help="Local npm version metadata for v3 leaf updates")
    npm.add_argument("--allow-npm", action="store_true", help="Send npm names and versions to registry.npmjs.org")
    delivery = parser.add_mutually_exclusive_group()
    delivery.add_argument("--apply", action="store_true", help="Write eligible updates in a disposable trusted checkout")
    delivery.add_argument("--github-draft", action="store_true",
                          help="Create or update a verified draft PR from a trusted scheduled or manual Actions run")
    parser.add_argument("--verify-image", help="Run before and after checks in a local Linux Docker image pinned by digest")
    parser.add_argument("--verify-timeout", type=int, default=300, help="Seconds per check, default 300")
    parser.add_argument("--mitigations", type=Path, help="Trusted mitigation records for open risks")
    parser.add_argument("--omit-dev", action="store_true")
    parser.add_argument("--python-version", default=platform.python_version())
    parser.add_argument("--target-os", help="npm operating system such as linux")
    parser.add_argument("--target-cpu", help="npm architecture such as x64")
    parser.add_argument("--node-version", help="Node version for engines constraints, e.g. 22.14.0")
    parser.add_argument("--libc", help="npm target C library such as glibc or musl")
    parser.add_argument("--fail-on", choices=("never", "any", "high", "critical"), default="never")
    parser.add_argument("--require-complete", action="store_true", help="Fail on coverage gaps")
    parser.add_argument("--base-root", type=Path, help="Compare another checkout using this run's advisory provider")
    parser.add_argument("--new-only", action="store_true", help="Gate new findings and fail on uncertain comparison")
    args = parser.parse_args(argv)
    if args.offline and (args.source == "osv" or args.allow_pypi or args.allow_npm):
        parser.error("--offline cannot contact OSV, npm or PyPI")
    if args.github_draft and (not args.verify_image or args.offline or args.omit_dev or args.base_root):
        parser.error("--github-draft requires --verify-image and a full online default-branch scan")
    if (args.apply or args.verify_image) and not (args.releases or args.allow_pypi or args.npm_releases or args.allow_npm):
        parser.error("Applying or testing proposals requires an explicitly enabled registry or release snapshot")
    if not 1 <= args.verify_timeout <= 3600:
        parser.error("Expected --verify-timeout between 1 and 3600")
    if args.new_only and not args.base_root:
        parser.error("--new-only requires --base-root")
    if args.base_root:
        base, head = args.base_root.resolve(), args.root.resolve()
        if head.is_relative_to(base):
            parser.error("The base checkout must not contain the scanned checkout")
    if not re.fullmatch(r"[1-9]\.\d{1,2}(?:\.\d{1,3})?", args.python_version):
        parser.error("Expected a numeric Python version")
    try:
        root = args.root.absolute()
        output = (args.output or (Path.cwd() / ".depreach-ci" / uuid.uuid4().hex)).absolute()
        check_path(output, allow_missing=True)
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        return _run(args, root, output)
    except (ValueError, OSError) as exc:
        print(f"DepReach could not write a new CI artifact directory ({type(exc).__name__})", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
