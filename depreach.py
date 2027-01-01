
import re
import sys
import argparse
import os
import time
import threading
import warnings
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from scripts.bom import generate_sbom_python
from scripts.dependency_sources import prepare_source_context
from scripts.analysis_session import AnalysisSession
from scripts.detect_type import detect_project_type
from scripts.reachability import check_reachability
from scripts.update_db import update_vdb
from scripts.composition_analysis import check_vulnerabilities_from_sbom, count_sbom_components
from scripts.cache import init_cache
from scripts.reachability_result import reachability_status, explain_result
from scripts.scan_summary import atomic_output, build_summary, save_summary, start_summary, summary_lines, write_json
from scripts.html_report import generate_html_report
from scripts.sarif_report import write_sarif

from rich.console import Console
from rich.table import Table
from rich import box
from rich.markup import escape

warnings.filterwarnings("ignore", category=DeprecationWarning)

logger = logging.getLogger(__name__)

console = Console()
MAX_REACHABILITY_WORKERS = 6


def _run_with_timed_status(msg_template: str, task_fn, spinner: str = "dots", done_msg: str = None):
    """Runs task_fn in a thread and shows status with elapsed seconds on the right.
    If done_msg is set, prints a permanent line when the task completes."""
    result = [None]
    exc = [None]

    def run():
        try:
            result[0] = task_fn()
        except Exception as e:
            exc[0] = e

    t = threading.Thread(target=run)
    t.start()
    start = time.time()
    with console.status("", spinner=spinner, spinner_style="dim") as status:
        while t.is_alive():
            elapsed = int(time.time() - start)
            status.update(f"{msg_template} [dim]({elapsed}s)[/dim]")
            time.sleep(0.5)
        t.join()
    elapsed = int(time.time() - start)
    if exc[0]:
        raise exc[0]
    if done_msg:
        console.print(f"[dim]{done_msg} in {elapsed}s[/dim]")
    return result[0]


def show_logo():
    logo_dep = r"""
______ ___________              
|  _  \  ___| ___ \             
| | | | |__ | |_/ /             
| | | |  __||  __/              
| |/ /| |___| |                 
|___/ \____/\_|  
  """.rstrip()
    logo_reach = r"""
______ _____  ___  _____  _   _ 
| ___ \  ___|/ _ \/  __ \| | | |
| |_/ / |__ / /_\ \ /  \/| |_| |
|    /|  __||  _  | |    |  _  |
| |\ \| |___| | | | \__/\| | | |
\_| \_\____/\_| |_/\____/\_| |_/
    """.rstrip()

    console.print(logo_dep + "  " + logo_reach)
    return True


def format_description(desc: str) -> str:
    if not desc:
        return ""
    try:
        desc = desc.encode().decode(r"unicode_escape")
    except Exception:
        pass
    clean = re.sub(r'`+', '', desc)
    clean = re.sub(r'\*+', '', clean)
    clean = re.sub(r'#+\s*', '', clean)
    clean = re.sub(r'\[.*?\]\(.*?\)', '', clean)
    clean = re.sub(r'\n{2,}', '\n', clean)
    first_line = clean.split('\n')[0].strip()
    return escape(first_line)

def print_vulns(vulns: list[dict]):
    console = Console()

    table = Table(title="Vulnerabilities Report", box=box.SQUARE, padding=(0, 1), show_lines=True)

    if not vulns:
        console.print("[bold yellow]No findings to display for this inventory and filter.[/bold yellow]")
        return

    from collections import Counter
    totals = Counter(reachability_status(v.get("reachability")) for v in vulns)
    console.print(f"Findings: {len(vulns)} | " + " | ".join(f"{k}: {v}" for k, v in sorted(totals.items())))
    columns = [
        ("package", "Package", None, False),
        ("installed_version", "Version", None, False),
        ("cve", "CVE / GHSA", None, False),
        ("severity", "Severity", None, False),
        ("reachable", "Call analysis", None, False),
        ("explanation", "Evidence / missing information", None, False),
    ]

    for key, header, width, nowrap in columns:
        table.add_column(
            header,
            style="bold",
            width=width,
            no_wrap=nowrap,
            overflow="ellipsis" if nowrap else "fold",
        )

    MAX_REFS_TO_SHOW = 3

    for vuln in vulns:
        row = []
        for key, *_ in columns:
            if key == "explanation":
                val = escape(explain_result(vuln.get("reachability") or {}))
            elif key == "description":
                val = format_description(vuln.get(key, ""))

            elif key == "references":
                refs = vuln.get(key, [])
                shown = refs[:MAX_REFS_TO_SHOW]
                rest = len(refs) - MAX_REFS_TO_SHOW
                val = "\n".join(f"[link={url}]{url}[/link]" for url in shown)
                if rest > 0:
                    val += f"\n...and {rest} more"

            elif key == "reachable":
                state = reachability_status(vuln.get("reachability"))
                val = {"reachable": "[red]reachable[/red]",
                       "no_path_found": "[yellow]no path found[/yellow]",
                       "unknown": "[dim]unknown[/dim]",
                       "unsupported": "[dim]unsupported[/dim]"}[state]

            else:
                val = str(vuln.get(key, ""))
            row.append(val)
        table.add_row(*row)

    console.print(table)

def dep_reach(args):

    src_dir = args.input
    output_file = args.output
    skip_update = args.skip_update

    logger.info(
        "DepReach run started: src_dir=%s, output=%s, skip_update=%s, cache=%s, jobs=%s",
        src_dir,
        output_file,
        skip_update,
        args.cache,
        args.jobs,
    )

    if not os.path.isdir(src_dir):
        raise ValueError(f"Input directory does not exist: {src_dir}")
    if args.jobs < 1:
        raise ValueError("jobs must be at least 1")
    dependency_sources = getattr(args, "dependency_source", []) or []
    package_sources = getattr(args, "package_sources", {}) or {}
    dependency_sources = list(dict.fromkeys([*dependency_sources, *package_sources.values()]))
    include_tests = getattr(args, "include_tests", False)
    entrypoints = tuple(getattr(args, "entrypoint", ()) or ())
    if any(not entry.strip() for entry in entrypoints):
        raise ValueError("An entry point must be a nonempty first-party symbol")
    bom_options = {}
    for option in ("target_environment", "requirements_file", "all_environments"):
        if getattr(args, option, None):
            bom_options[option] = getattr(args, option)
    for source in dependency_sources:
        if not os.path.isdir(source):
            raise ValueError(f"Dependency source directory does not exist: {source}")
    project_types = detect_project_type(src_dir)
    if not project_types:
        project_types = ["universal"]
    if "python" not in project_types:
        console.print(
            "[red]Docker/cdxgen is temporarily disabled.[/red] Only Python projects are supported.\n"
            "  → Use a directory with requirements.txt, pyproject.toml, poetry.lock, or Pipfile."
        )
        raise ValueError("Only Python projects are supported")

    project_name = os.path.basename(os.path.abspath(os.path.normpath(src_dir)))
    output_dir = os.path.join("reports", project_name)
    report_filename = os.path.basename(output_file) or "report.json"
    output_file = os.path.join(output_dir, report_filename)
    sbom_file = os.path.join(output_dir, f"{project_name}_sbom.json")
    manifest_path = os.path.join(output_dir, "dependency-sources.json")
    html_report_file = os.path.join(output_dir, "report.html")
    sarif_path = getattr(args, "sarif", None)
    outputs = [output_file, sbom_file, manifest_path, html_report_file]
    if sarif_path:
        outputs.append(sarif_path)
    if len({os.path.normcase(os.path.abspath(path)) for path in outputs}) != len(outputs):
        raise ValueError("Report, SBOM, source manifest, HTML and SARIF paths must be distinct")
    os.makedirs(output_dir, exist_ok=True)
    summary_path = start_summary(output_dir, reserved=outputs, report_path=output_file)

    if show_logo():
        console.print()
        update_status = "skipped"
        if not skip_update:
            update_status = _run_with_timed_status(
                "[bold]Updating Vulnerabilities Database[/bold]",
                lambda: update_vdb(silent=True),
            )
            if update_status == "failed":
                console.print("[yellow]VDB update failed. Checking whether the local database is usable.[/yellow]")
        logger.info("Generating SBOM (Python) for %s -> %s", src_dir, sbom_file)
        sbom_generated = _run_with_timed_status(
            "[bold]Generating SBOM…[/bold]",
            lambda: generate_sbom_python(src_dir, sbom_file, **bom_options),
            done_msg="SBOM generated",
        )
        logger.info("SBOM generation finished, checking file %s", sbom_file)
        if not sbom_generated or not os.path.exists(sbom_file):
            console.print(
                "[red]SBOM was not generated.[/red] Check that the project has requirements.txt, poetry.lock, or Pipfile."
            )
            raise RuntimeError("SBOM generation failed")
        logger.info("Starting vulnerability scan from SBOM %s", sbom_file)
        n_comp = count_sbom_components(sbom_file)
        est_lo = max(1, n_comp // 150)
        est_hi = max(2, n_comp // 60)
        est_str = f"~{est_lo}-{est_hi} min" if n_comp > 100 else ""
        scan_msg = f"[bold green]Scanning {n_comp:,} components…[/bold green]" + (f" [dim](est. {est_str})[/dim]" if est_str else "")
        vulns = _run_with_timed_status(
            scan_msg,
            lambda: check_vulnerabilities_from_sbom(src_dir, sbom_file),
            spinner="line",
            done_msg="Scanning completed",
        )

        matched = len(vulns)
        ignore_packages = {s.strip().lower() for s in (getattr(args, "ignore", "") or "").split(",") if s.strip()}
        if ignore_packages:
            vulns = [v for v in vulns if (v.get("package") or "").lower() not in ignore_packages]
            if matched != len(vulns):
                logger.info("Ignored %d vulns for packages: %s", matched - len(vulns), ignore_packages)

        use_cache = args.cache

        if use_cache:
            init_cache()

        source_context = None
        if vulns:
            source_context = _run_with_timed_status(
                "[bold]Resolving exact dependency sources...[/bold]",
                lambda: prepare_source_context(sbom_file, overrides=package_sources, jobs=args.jobs),
                done_msg="Dependency sources prepared",
            )
            source_context["manifest_path"] = os.path.abspath(manifest_path)
            write_json(manifest_path, source_context)
            resolved_packages = {item["purl"]: item["source"] for item in source_context["sources"]}
            dependency_sources = list(dict.fromkeys([*dependency_sources, *resolved_packages.values()]))
            package_sources = {**resolved_packages, **package_sources}
            session = AnalysisSession(freeze_sources=True)
            console.print(f"[dim]Sources: {len(resolved_packages)}; inventory/source gaps: {len(source_context['issues'])}[/dim]")
            to_analyze = list(enumerate(vulns))

            if to_analyze:
                def analyze_one(idx_vuln):
                    idx, vuln = idx_vuln
                    report = check_reachability(
                        vuln["references"], purl=vuln["purl"], project_dir=src_dir,
                        dependency_sources=dependency_sources, include_tests=include_tests,
                        use_cache=use_cache, cve=vuln["cve"],
                        library_source=package_sources.get(vuln["purl"]),
                        analysis_session=session, source_context=source_context,
                        **({"entrypoints": entrypoints} if entrypoints else {}),
                    )
                    return idx, report

                reach_start = time.time()
                with console.status("", spinner="line") as status:
                    done = 0
                    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
                        futures = {executor.submit(analyze_one, item): item for item in to_analyze}
                        for future in as_completed(futures):
                            idx, report = future.result()
                            vulns[idx]["reachability"] = report
                            done += 1
                            elapsed = int(time.time() - reach_start)
                            status.update(f"[bold green]Analyzing reachability ({done}/{len(to_analyze)})…[/bold green] [dim]({elapsed}s)[/dim]")
                reach_elapsed = int(time.time() - reach_start)
                console.print(f"[dim]Reachability analysis completed in {reach_elapsed}s[/dim]")
                metrics = session.metrics()
                console.print(f"[dim]Graph builds: {metrics['graph_builds']}; reused: {metrics['graph_hits']}[/dim]")
                console.print(f"[dim]Source captures: {metrics['source_captures']}; files read: {metrics['source_files']}; snapshot reuses: {metrics['source_snapshot_hits']}[/dim]")
                for finding in vulns:
                    finding["reachability"]["analysis_metrics"] = metrics

        write_json(output_file, vulns)
        summary = build_summary(sbom_file, output_file, matched=matched, reported=len(vulns),
                                update_status=update_status, source_context=source_context)
        for line in summary_lines(summary):
            console.print(line, markup=False)
        print_vulns(vulns)

        # HTML report next to JSON report
        try:
            with atomic_output(html_report_file) as temporary:
                generate_html_report(project_name, sbom_file, output_file, temporary, scan_summary=summary)
            console.print(f"[dim]HTML report saved to {html_report_file}[/dim]")
        except Exception as e:
            logger.exception("Failed to generate HTML report: %s", e)
            raise RuntimeError("HTML report generation failed") from e

        if sarif_path:
            try:
                with atomic_output(sarif_path) as temporary:
                    write_sarif(vulns, temporary, project_uri=os.path.abspath(src_dir))
                console.print(f"[dim]SARIF report saved to {sarif_path}[/dim]")
            except Exception as e:
                logger.exception("Failed to write SARIF: %s", e)
                raise RuntimeError("Requested SARIF export failed") from e

        save_summary(summary_path, summary)
        console.print(f"Scan summary saved to {summary_path}", markup=False)
        statuses = [reachability_status(v.get("reachability")) for v in vulns]
        has_reachable = "reachable" in statuses
        if not has_reachable and any(s in {"unknown", "unsupported"} for s in statuses):
            return (vulns, 3)
        if not vulns:
            return (vulns, 0)
        return (vulns, 2 if has_reachable else 1)
    return ([], 0)


def run(
    input_dir: str,
    output_file: str = "report.json",
    *,
    skip_update: bool = False,
    cache: bool = False,
    jobs: int = None,
    ignore: str = "",
    sarif_path: str = None,
    dependency_sources=(),
    package_sources=None,
    include_tests: bool = False,
    entrypoints=(),
    target_environment=None,
    all_environments: bool = False,
    requirements_file=None,
):
    """Run DepReach scan programmatically. Returns (vulns_list, exit_code).
    exit_code: 0 = no vulns, 1 = no modeled path, 2 = reachable, 3 = inconclusive."""
    if jobs is None:
        jobs = MAX_REACHABILITY_WORKERS
    ns = argparse.Namespace(
        input=input_dir,
        output=output_file,
        skip_update=skip_update,
        cache=cache,
        jobs=jobs,
        ignore=ignore or "",
        sarif=sarif_path or "",
        dependency_source=list(dependency_sources),
        package_sources=package_sources or {},
        include_tests=include_tests,
        entrypoint=[entrypoints] if isinstance(entrypoints, str) else list(entrypoints),
        target_environment=target_environment,
        all_environments=all_environments,
        requirements_file=requirements_file,
    )
    return dep_reach(ns)


def main():
    """CLI entry point for installed and module invocations."""
    if sys.argv[1:2] == ["routes"]:
        from scripts.routes import main as routes
        return routes(sys.argv[2:])
    if sys.argv[1:2] == ["next-step"]:
        from scripts.sca_brief import next_step_main
        return next_step_main(sys.argv[2:])
    if sys.argv[1:2] == ["capabilities"]:
        from scripts.capabilities import main as capabilities
        return capabilities(sys.argv[2:])
    if sys.argv[1:2] == ["rank"]:
        from scripts.shadow import main as rank
        return rank(sys.argv[2:])
    if sys.argv[1:2] == ["evidence"]:
        from scripts.review_provenance import main as evidence
        return evidence(sys.argv[2:])
    if sys.argv[1:2] == ["doctor"]:
        from scripts.doctor import main as doctor
        return doctor(sys.argv[2:])
    if sys.argv[1:2] == ["init"]:
        from scripts.ci_setup import main as configure
        return configure(sys.argv[2:])
    if sys.argv[1:2] == ["inventory"]:
        from scripts.export_inventory import main as inventory
        return inventory(sys.argv[2:])
    if sys.argv[1:2] == ["demo"]:
        from scripts.demo import main as demo
        return demo(sys.argv[2:])
    if sys.argv[1:2] == ["explain"]:
        from scripts.ci_explain import main as explain_updates
        return explain_updates(sys.argv[2:])
    if sys.argv[1:2] == ["fleet"]:
        from scripts.fleet import main as fleet
        return fleet(sys.argv[2:])
    if sys.argv[1:2] == ["watch"]:
        from scripts.watch import main as watch
        return watch(sys.argv[2:])
    if sys.argv[1:2] == ["ci"]:
        from scripts.ci import main as scan_ci
        return scan_ci(sys.argv[2:])
    if sys.argv[1:2] == ["fix"]:
        from scripts.remediation import main as preview_fix
        return preview_fix(sys.argv[2:])

    if sys.stdin.isatty():
        fd = os.open(os.devnull, os.O_RDONLY)
        os.dup2(fd, 0)
        os.close(fd)

    parser = argparse.ArgumentParser(
        description="DepReach Python dependency and static reachability analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Other commands (use --help with each command for options)
  depreach ci [ROOT]             Discover projects and check dependency versions
  depreach routes ROOT           Discover FastAPI routes and review local call paths
  depreach next-step             Suggest a review step from a local brief on stdin
  depreach capabilities [ID]     Compare adapter inputs, call reviews and repair support
  depreach evidence --help       Seal or verify reviewed inputs for an approved build
  depreach rank RUN --help       Compare review priorities for calls, targets and repairs
  depreach doctor [ROOT]         Check local scan inputs and the automatic test profile
  depreach init [ROOT]           Generate a pinned GitHub or GitLab pipeline
  depreach demo -o DIR          Try the offline update and monitoring example
  depreach watch RUN -o DIR     Recheck saved inventories without a checkout
  depreach fleet RUNS -o DIR    Group findings across saved service reports offline
  depreach inventory --help     Export installed Python metadata to CycloneDX
  depreach fix --dry-run        Preview updates for an existing findings report
  depreach explain RUN --help   Preview or request advisory AI explanations""")
    parser.add_argument("--input", "-i", required=True, help="Path to source code directory")
    parser.add_argument("--output", "-o", required=True, help="Path to output result file (JSON)")
    parser.add_argument("--skip-update", action="store_true", help="Skip updating the vulnerability database")
    parser.add_argument("--cache", action="store_true", help="Cache reachability results in local SQLite")
    parser.add_argument("--jobs", "-j", type=int, default=MAX_REACHABILITY_WORKERS, help="Parallel jobs for reachability analysis (default: %(default)s)")
    parser.add_argument("--ignore", type=str, default="", help="Comma-separated package names to ignore (e.g. flask,requests)")
    parser.add_argument("--sarif", type=str, default="", help="Write SARIF 2.1 file (reachability in result.properties) for ASPM/Code Scanning")

    parser.add_argument("--dependency-source", action="append", default=[], help="Additional dependency source root (repeatable; exact installed versions)")
    parser.add_argument("--include-tests", action="store_true", help="Include first-party tests in possible call roots")
    parser.add_argument("--entrypoint", action="append", default=[], metavar="SYMBOL",
                        help="Start at this first-party Python symbol, e.g. app.handler (repeatable)")
    parser.add_argument("--package-source", action="append", default=[], metavar="PURL=PATH", help="Use local source for an exact package version (repeatable)")
    parser.add_argument("--target-environment", help="JSON marker environment override for pinned requirements; defaults to scanner environment")
    parser.add_argument("--all-environments", action="store_true", help="Keep all requirement marker alternatives; not one resolved runtime")
    parser.add_argument("--requirements", dest="requirements_file", help="Explicit requirements file, relative to input directory or absolute (for example requirements/prod.txt)")
    args = parser.parse_args()
    logging.basicConfig(
        filename="depreach.log",
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    args.package_sources = {}
    for entry in args.package_source:
        purl, separator, path = entry.partition("=")
        if not separator or not purl.startswith("pkg:pypi/") or "@" not in purl or not path:
            parser.error("--package-source requires pkg:pypi/name@version=path")
        args.package_sources[purl] = path
    start_time = time.time()
    try:
        vulns, exit_code = dep_reach(args)
    except Exception as exc:
        logger.exception("Scan failed")
        console.print(f"[red]Scan failed: {escape(str(exc))}[/red]")
        return 4
    elapsed = time.time() - start_time
    console.print(f"[bold]Finished in {elapsed:.1f}s[/bold]")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
