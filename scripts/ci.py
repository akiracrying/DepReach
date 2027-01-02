"""Discover projects, match advisories and prepare updates without running project code."""
import argparse
import hashlib
import json
import os
import platform
import re
import stat
import sys
import uuid
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote

from scripts import risk
from scripts.ci_data import Advisories, CandidateSearch, Releases, NpmReleases, _document
from scripts.ci_diff import compare_runs, fingerprint, npm_gap_ids
from scripts.ci_html import jvm_method_summary, jvm_review_notes, wordpress_summary, write_report
from scripts.ci_proposals import prepare
from scripts.discovery import EXCLUDED, MAX_FILES, RepositoryEntryLimit, check_path, discover, load_inventory
from scripts.osv import LEVELS
from scripts.polyglot import INSTALLED_EXPORTS, LOCAL_CATALOGS, OS_EXPORTS, SNAPSHOTS, SNAPSHOT_FIELDS, snapshot_module
from scripts.reachability_result import inventory_result
from scripts.remediation import PLAN_PREFIXES, build_plan
from scripts.sarif_report import vulns_to_sarif
from scripts.scan_summary import atomic_output, write_json


_BUILD_REVIEWS = (
    ("go", "go_calls", "go-deps.json", "Go static call review"),
    ("dart", "dart_calls", "pubspec.lock", "Dart static call review"),
    ("swift", "swift_sil", "Package.resolved", "Swift static call review"),
    ("erlang", "erlang_beams", "rebar.lock", "Erlang static call review"),
    ("elixir", "elixir_beams", "mix.lock", "Elixir static call review"),
    ("deno", "deno_sources", "deno.lock", "Deno static call review"),
    ("lua", "lua_sources", "luarocks.lock", "Lua static call review"),
    ("gleam", "gleam_beams", "manifest.toml", "Gleam static call review"),
    ("r", "r_calls", "renv.lock", "R static call review"),
    ("julia", "julia_calls", "Manifest.toml", "Julia static call review"),
    ("haskell", "haskell_calls", "cabal-plan.json", "Haskell static call review"),
    ("ocaml", "ocaml_calls", "opam-switch.export", "OCaml static call review"),
    ("cpp", "cpp_objects", None, "C and C++ static call review"),
    ("jvm", "jvm_jars", "maven-deps.json", "JVM static call review"),
    ("dotnet", "dotnet_il", "project.assets.json", ".NET static call review"),
    ("php", "php_sources", "composer.lock", "PHP static call review"),
    ("ruby", "ruby_sources", "Gemfile.lock", "Ruby singleton call review"),
)
_STATIC_SUMMARIES = ("static_evidence", "rust_calls", *(name + "_calls" for name, *_ in _BUILD_REVIEWS))
_SARIF_FIELDS = ("dependency_paths", "aliases", "source", "risk", "test_evidence", "go_package_evidence",
                 "pub_build_evidence", "swift_build_evidence", "gradle_build_evidence",
                 "cargo_build_evidence", "rust_call_evidence", "purl_evidence",
                 *(name + "_call_evidence" for name, *_ in _BUILD_REVIEWS))


def _matches(bom, paths, provider, manifest, *, inventory_paths=False, inventory_complete=False):
    refs = defaultdict(list)
    issues, rows = set(), []
    for component in bom["components"]:
        if component.get("purl"):
            refs[component["purl"]].append(component["bom-ref"])
        else:
            issues.add("component_without_purl")
    checked = 0
    path_budget = 16 * 1024 * 1024
    if hasattr(provider, "prefetch"):
        provider.prefetch(refs)
    for purl, locations in sorted(refs.items()):
        findings, gaps = provider.lookup(purl)
        issues.update(gaps)
        if findings or not gaps:
            checked += 1
        shared = None
        if findings and findings[0].get("source") == "purl":
            shared = provider.paths(paths, sorted(locations), len(findings))
        elif findings and getattr(paths, "provider", None) in INSTALLED_EXPORTS:
            # A large inventory can expand into thousands of paths across findings.
            shared = []
            for ref in sorted(locations):
                path = paths.path(ref)
                path_budget -= len(findings) * len(json.dumps(path, separators=(",", ":")))
                if path_budget < 0:
                    raise ValueError("Installed dependency paths exceed the report budget")
                shared.append(path)
        for finding in findings:
            row = {**finding, "component_refs": sorted(locations), "manifest": manifest,
                   "reachability": inventory_result()}
            field = "installation_paths" if not inventory_paths and purl.startswith("pkg:npm/") and manifest.endswith(
                ("package-lock.json", "npm-shrinkwrap.json")) else "dependency_paths"
            row[field] = shared if shared is not None else paths.for_finding(row)
            # The cached lookup may be shared by go.mod and several builds.
            # Bind a fresh assessment only to paths derived from a Go export.
            scope = row.pop("go_import_scope", None)
            if scope is not None and paths.provider == "go-list" and purl.startswith("pkg:golang/"):
                from scripts.go_scope import compare
                row["go_package_evidence"] = compare(row, scope, inventory_complete=inventory_complete)
            row["fingerprint"] = fingerprint(row)
            rows.append(row)
    if not refs:
        issues.add("no_versioned_components")
    return rows, checked, sorted(issues)


def _options(args):
    options = dict(include_dev=not args.omit_dev, python_version=args.python_version,
                   target_os=args.target_os, target_cpu=args.target_cpu, node_version=args.node_version, libc=args.libc)
    if args.gem_releases:
        options["bind_gemfile"] = True
    if args.pub_releases:
        options["bind_pubspec"] = True
    return options


def _workspace_candidates(root, inputs, skipped):
    """Only offer discovered files to the closest lock. Do not follow YAML paths."""
    roots = {item.parent for item in inputs if item.name in ("pnpm-lock.yaml", "package-lock.json",
                                                              "npm-shrinkwrap.json", "yarn.lock", "bun.lock")}
    available = {item.parent: set() for item in inputs if item.name == "pnpm-lock.yaml"}
    if available:
        for gap in skipped:
            if gap["reason"] != "unsupported_or_missing_lock" or not gap["path"].endswith("/package.json"):
                continue
            item = root / gap["path"]
            parent = next((p for p in item.parents if p in roots), None)
            if parent in available:
                available[parent].add(item.relative_to(parent).as_posix())
    return available


def _uncovered_manifests(skipped, projects):
    """A workspace binding can close only the missing-lock gap for that exact file."""
    covered = set()
    for project in projects:
        if project.get("provider") == "pnpm" and "workspace_files" in project:
            parent = Path(project["manifest"]).parent
            covered.update((parent / member).as_posix() for member in project["workspace_files"]
                           if member.endswith("/package.json"))
    return [gap for gap in skipped if gap["reason"] != "unsupported_or_missing_lock" or gap["path"] not in covered]


def _scan(path, manifest, directory, args, provider, releases, policy, *, baseline=False, workspace_paths=None):
    from scripts.mitigations import open_risks
    options = _options(args)
    pypi = releases["pypi"]
    lookup = None if pypi.info["mode"] == "disabled" else pypi.graph_lookup
    if args.github_actions:
        bom, inventory, paths, data = args.actions_selection.scan(path)
    elif args.inventory_capture:
        bom, inventory, paths, data = args.inventory_capture.scan()
    elif args.maven_repo:
        bom, inventory, paths, data = args.paired_update.inventory(path)
    else:
        bom, inventory, paths, data = load_inventory(path, pin_lookup=lookup, capture_supply=bool(args.base_root),
                                                    workspace_paths=workspace_paths, **options)
    if args.scan_directory and args.omit_dev and inventory["provider"] == "composer":
        from scripts.ci_components import _SCANS
        if not bom["components"] or set(inventory["reasons"]) - _SCANS["composer.lock"][1]:
            raise ValueError("No consistent Composer inventory after filtering development packages")
    if args.scan_directory and inventory["provider"] == "bun":
        from scripts.ci_components import _SCANS
        if (not bom["components"] or set(inventory["reasons"]) != _SCANS["bun.lock"][1]
                or not all(row["bom-ref"] in paths.previous for row in bom["components"])):
            raise ValueError("No consistent Bun inventory for the selected scope")
    if args.selection:
        args.selection.bind(bom, inventory)
        if args.rust_reviewed_targets:
            from scripts.rust_review import Review
            rust = Review(args.selection, args.rust_reviewed_targets, args.rust_sources)
    write_json(directory / "sbom.json", bom)
    write_json(directory / "inventory.json", inventory)
    rows, checked, gaps = _matches(bom, paths, provider, manifest,
                                   inventory_complete=inventory["completeness"] == "complete")
    if args.signals is not None:
        args.signals.enrich(rows)
    if args.build_review:
        call_summary = args.build_review.attach(inventory, rows, paths)
    if args.selection:
        selection_summary = args.selection.attach(rows)
        if args.rust_reviewed_targets:
            rust_summary = rust.attach(rows)
    review = None
    test_evidence = None
    if inventory["provider"] == "npm" and args.npm_reviewed_targets:
        from scripts.node_evidence import review_ci
        review = review_ci(rows, data, args.reviewed_catalog, args.npm_entry_file,
                           args.npm_archive_cache, directory.parent, typescript=args.npm_typescript)
        if args.npm_coverage:
            from scripts.node_test_evidence import correlate
            test_evidence = correlate(rows, data, args.reviewed_catalog, args.v8, args.npm_coverage_root)
    if inventory["provider"] == "pinned_requirements" and args.python_reviewed_targets:
        review = args.python_review.attach(path, inventory, bom, data, rows)
    if getattr(args, "approved_evidence", None):
        from scripts.review_files import check_stable
        check_stable(args.review_input_identities)
    if provider.info.get("update") == "failed":
        gaps.append("database_refresh_failed")
    actionable = [r for r in rows if r["purl"].startswith(PLAN_PREFIXES)]
    plan = build_plan(actionable, data if isinstance(data, bytes) else None)
    risks = open_risks(rows, plan, policy=policy)
    selected_build = args.build_review or args.selection or args.inventory_capture
    if not selected_build and not args.github_actions:
        write_json(directory / "findings.json", rows)
    write_json(directory / "plan.json", plan)
    write_json(directory / "open-risks.json", risks)
    try:
        status, proposal = "not_requested", None
        if not baseline and args.paired_update:
            status, proposal = args.paired_update.prepare(
                directory, bom, inventory, plan, rows, gaps, options, provider)
        elif not baseline:
            status, proposal = prepare(
                path, directory, bom, inventory, data, plan, rows, gaps, options, provider,
                releases, candidates=args.candidate_search,
                uv_resolver=args.uv_resolver,
                require_checks=bool(args.verify_image or args.python_migration),
                python_checker=bool(args.verify_python and path == args.root.absolute() / "requirements.txt"))
    except Exception as exc:
        # Preserve positive matches even if the release service or rescan failed.
        status, proposal = "error", None
        write_json(directory / "proposal.json", {"status": status, "kind": type(exc).__name__})
    summary = {"manifest": manifest, "artifacts": directory.name, "status": "scanned",
               "sbom_sha256": hashlib.sha256((directory / "sbom.json").read_bytes()).hexdigest(),
               "open_risks_sha256": hashlib.sha256((directory / "open-risks.json").read_bytes()).hexdigest(),
               "provider": inventory["provider"], "input_sha256": inventory["input_sha256"],
               "manifest_sha256": inventory.get("manifest_sha256"),
               "completeness": inventory["completeness"], "inventory_reasons": inventory["reasons"],
               "instances": len(bom["components"]), "versions_checked": checked,
               "packages": sorted({c["purl"] for c in bom["components"] if c.get("purl")}),
               "lookup_issues": sorted(gaps), "findings": len(rows), "update": status}
    if (args.composer_releases or args.gem_releases or args.pub_releases or args.yarn_releases) and not baseline:
        summary["proposal_sha256"] = hashlib.sha256((directory / "proposal.json").read_bytes()).hexdigest()
        if args.yarn_releases and status == "proposed":
            from scripts.yarn_fix import resolution_digest
            summary["yarn_resolution_sha256"] = resolution_digest(args.paired_update.evidence)
    if inventory["provider"] == "npm" and inventory["reasons"]:
        summary["npm_gap_ids"] = npm_gap_ids(data["issues"])
    if args.build_review:
        summary[args.build_field] = call_summary
    if args.inventory_capture:
        key = "mix" if inventory["provider"] == "hex" else inventory["provider"]
        summary[key + "_build"] = args.inventory_capture.build
    if args.selection:
        summary[args.selection_field] = selection_summary
        if args.rust_reviewed_targets:
            summary["rust_calls"] = rust_summary
    if args.reachability_dir:
        summary["entrypoint_discovery"] = {"mode": "automatic", "count": len(
            args.python_entrypoint or args.npm_entry_file)}
    if inventory["provider"] == "bun":
        from scripts.bun_lock import graph_digest
        summary["installed_tree_verified"] = inventory["installed_tree_verified"]
        summary["bun_graph_sha256"] = graph_digest(bom, dict(summary, include_dev=inventory["include_dev"]))
    if inventory["provider"] == "pnpm" and args.verify_image and not baseline:
        summary["checker"] = "pnpm_node_test" if args.verify_node else "custom_image"
    if inventory["provider"] == "pinned_requirements":
        from scripts.hashed_fix import requested
        if requested(data):
            summary["hash_mode"] = "declared"
    if review is not None:
        summary["static_evidence"] = review
        if not baseline and inventory["provider"] == "pinned_requirements" and args.django_entries:
            from scripts import django_entries, flask_review
            summary["django_entries"] = flask_review.ci_evidence(
                path, summary, rows, args.python_review, django_entries.discover, args.django_entries[0])
        if not baseline and inventory["provider"] == "pinned_requirements" and args.flask_entries:
            from scripts import flask_entries, flask_review
            summary["flask_entries"] = flask_review.ci_evidence(
                path, summary, rows, args.python_review, flask_entries.discover, *args.flask_entries[0])
        if args.python_coverage:
            summary["test_evidence"] = args.python_review.test_evidence
        if test_evidence is not None:
            summary["test_evidence"] = test_evidence
    for key in ("pin_graph", "go_imports", "resolution_graph", "composer_graph", "workspace_files", "rebar_counts",
                "actions_inventory", *SNAPSHOT_FIELDS):
        if key in inventory:
            summary[key] = inventory[key]
    if workspace_paths and inventory["provider"] == "pnpm":
        declared = {item["path"] + "/package.json" for item in inventory["importers"]}
        unconfirmed = (workspace_paths & declared) - inventory.get("workspace_files", {}).keys()
        if unconfirmed:
            summary["unconfirmed_workspace_members"] = sorted(unconfirmed)
    if args.base_root and inventory["provider"] in ("npm", "pnpm"):
        args.supply_comparison.add(manifest, data, baseline=baseline)
    if selected_build:
        # A combined review confirms its selection too. Rust shares the Cargo input set.
        if args.build_review or args.selection:
            selected_build.confirm()
        else:
            selected_build.inputs.confirm()
        write_json(directory / "findings.json", rows)
    return summary, rows, proposal


def _sarif(rows, *, directory=None):
    if directory:
        rows = [dict(row, manifest=directory + "/" + row["manifest"]) for row in rows]
        for row in rows:
            row["fingerprint"] = fingerprint(row)
    sarif = vulns_to_sarif(rows)
    for row, item in zip(rows, sarif["runs"][0]["results"]):
        item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = quote(row["manifest"], safe="/")
        sites = sorted({path["github_action"]["line"] for path in row.get("dependency_paths", [])
                        if "github_action" in path})
        if sites:
            location = item["locations"][0]["physicalLocation"]["artifactLocation"]
            item["locations"] = [{"physicalLocation": {"artifactLocation": location, "region": {"startLine": line}}}
                                 for line in sites[:100]]
        item["partialFingerprints"] = {"depreachFinding/v1": row["fingerprint"]}
        for field in _SARIF_FIELDS:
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


def _confirm_component(args):
    if getattr(args, "scan_directory", None):
        from scripts.ci_components import select_components
        _, scans, _ = select_components(args.workspace, include_read_only=True)
        name = scans.get(args.scan_directory)
        if not name or name != getattr(args, "scan_manifest", name):
            raise ValueError("Selected read-only service changed")
        args.scan_manifest = name
        return
    from scripts.ci_components import detect_components
    active, _ = detect_components(args.workspace)
    if active.get(args.project_directory) != (args.verify_python or "node:test"):
        raise ValueError("Selected project or test profile changed")


def _confirm_profile(root, args, inputs, skipped):
    """Re-establish the profile and exact inventory before each privileged step."""
    from scripts.action_autofix import select
    expected = {"unittest": "requirements.txt", "pytest": "requirements.txt", "go": "go.mod",
                "npm": "package-lock.json", "pnpm": "pnpm-lock.yaml"}[args.autofix_profile]
    if skipped or inputs != [root / expected]:
        raise ValueError("Selected automatic profile changed")
    selected = select(root, go=True) if args.autofix_profile == "go" else select(root)
    if selected["profile"] != args.autofix_profile:
        raise ValueError("Selected automatic profile changed")


def _check_inputs(root, skip, report, args):
    if args.project_directory:
        _confirm_component(args)
    inputs, skipped = discover(root, skip=skip)
    if getattr(args, "autofix_profile", None):
        _confirm_profile(root, args, inputs, skipped)
    candidates = _workspace_candidates(root, inputs, skipped)
    if _uncovered_manifests(skipped, report["projects"]) != report["skipped"] or len(inputs) != len(report["projects"]):
        raise ValueError("Discovery scope changed")
    for path, project in zip(inputs, report["projects"]):
        if project["manifest"] != path.relative_to(root).as_posix():
            raise ValueError("Inventory moved")
        if project.get("provider") == "maven-repository":
            _, current, _, _ = args.paired_update.inventory(path, fresh=True)
        else:
            _, current, _, _ = load_inventory(path, workspace_paths=candidates.get(path.parent), **_options(args))
        if any(project.get(key) != current.get(key)
               for key in ("provider", "input_sha256", "manifest_sha256", "workspace_files")):
            raise ValueError("Inventory changed")
        if project.get("provider") == "pnpm" and project.get("update") == "proposed":
            from scripts.pnpm_ci import supported_layout
            if not supported_layout(path):
                raise ValueError("pnpm configuration changed")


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
            any(p["lookup_issues"] or p["completeness"] != "complete"
                or any(p.get(field, {}).get("status") == "incomplete" for field in _STATIC_SUMMARIES)
                for p in scanned))
    chosen = diff["new"] + diff["added_instances"] if args.new_only and diff is not None else rows
    risk_incomplete = kev_triggered = False
    if getattr(args, "signals", None) is not None:
        evidence = args.signals.summarize(rows, chosen, args.fail_on_kev)
        report["risk"] = evidence
        risk_incomplete = ((args.require_complete and evidence["coverage"] == "partial")
                           or (args.fail_on_kev and evidence["sources"]["kev"]["stale"]))
        kev_triggered = evidence["triggered"]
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
    supply = report.get("supply_chain", {})
    if report["errors"]:
        report.update(status="error", coverage="unknown", exit_code=4)
    elif (not report["versions_checked"] or (gaps and args.require_complete) or risk_incomplete
          or (supply.get("fail_on") and supply["coverage"] != "complete_for_inputs")
          or report.get("verification") in ("failed", "blocked")
          or report.get("migration", {}).get("status") == "blocked"
          or report.get("mitigation_control", {}).get("status") == "blocked"
          or any(p.get("provider") in ("gomod", "nuget", "maven-repository", "maven", "composer", "bundler", "pub",
                                         "yarn")
                 and p.get("update") == "blocked" for p in scanned)
          or (uncertain and (args.new_only or args.require_complete))):
        report.update(status="incomplete", exit_code=3)
    elif report["policy"]["triggered"] or kev_triggered or supply.get("triggered"):
        report.update(status="policy_failed", exit_code=1)
    else:
        report.update(status="observed" if gaps or rows else "scanned", exit_code=0)


def _express_package_summary(review):
    """Select fixed prose only. Detailed source and advisory evidence stays in JSON."""
    unknown = "The static call path is unknown."
    if not isinstance(review, dict):
        return unknown
    if review.get("status") == "unsupported":
        return "This static call review is unsupported."
    calls, path = review.get("calls"), review.get("path")
    fingerprint = review.get("finding_fingerprint")
    if (review.get("status") != "path_found" or review.get("runtime_proven") is not False
            or not isinstance(fingerprint, str) or not re.fullmatch("[0-9a-f]{64}", fingerprint)
            or not isinstance(calls, list) or len(calls) not in (1, 2)
            or not isinstance(path, list) or len(path) != len(calls) + 1):
        return unknown
    if len(calls) == 1:
        return "Found a direct static call to the reported npm installation."
    return "Found a static path through one local helper to the reported npm installation (2 calls)."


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
    for error in report["errors"]:
        if error["kind"] == "RepositoryEntryLimit":
            lines += ["", f"Repository walk exceeded {MAX_FILES:,} entries. Scan a clean checkout."]
    for project in report.get("projects", []):
        if actions := project.get("actions_inventory"):
            counts = actions["counts"]
            lines += ["", f"GitHub Actions · {len(actions['references'])} declarations · "
                      f"{counts['approved']} approved releases · {counts['unapproved']} unapproved commits · "
                      f"{counts['mutable']} mutable references. Execution unverified."]
        if counts := project.get("purl_counts"):
            lines += ["", f"Package URLs · {counts['approved']} of {counts['components']} components approved · "
                      f"{counts['roots']} roots · {counts['edges']} links · {counts['missing']} omitted links"]
        if counts := project.get("shards_counts"):
            lines += ["", f"Crystal · Shards · {counts['approved']} of {counts['locked']} entries approved · "
                      f"{counts['roots']} production roots · {counts['edges']} parent links · "
                      f"{counts['missing']} unresolved dependencies · {counts['development']} development roots excluded"]
        if counts := project.get("zig_counts"):
            lines += ["", f"Zig · {counts['approved']} approved source commits · {counts['roots']} roots · "
                      f"{counts['edges']} parent links · {counts['missing']} unresolved declarations · "
                      f"{counts['skipped_lazy']} lazy dependencies skipped"]
        if counts := project.get("luarocks_counts"):
            lines += ["", f"Lua · LuaRocks · {counts['approved']} of {counts['locked']} entries approved · "
                      f"{counts['runtime']} runtime · {counts['build']} build · {counts['test']} test · "
                      f"{counts['roots']} roots · {counts['edges']} reviewed edges · "
                      f"{counts['missing']} unresolved requirements · {counts['undeclared']} missing dependency lists"]
        if counts := project.get("carton_counts"):
            lines += ["", f"Perl · Carton · {counts['approved']} of {counts['distributions']} distributions approved · "
                      f"{counts['provided']} modules provided · {counts['requirements']} requirements · "
                      f"{counts['roots']} roots · {counts['edges']} links · {counts['missing']} unresolved requirements"]
        if counts := project.get("cocoapods_counts"):
            lines += ["", f"CocoaPods · {counts['approved']} of {counts['specs']} specs approved · "
                      f"{counts['subspecs']} subspecs · {counts['external']} external specs · "
                      f"{counts['roots']} roots · {counts['edges']} links · {counts['missing']} omitted links · "
                      f"{counts['unverified']} unverified constraints"]
        if project.get("provider") in LOCAL_CATALOGS and report["advisories"]["source"] == "purl":
            lines.append("Local advisory catalog · Exact matches only. Missing records leave coverage gaps.")
        adapter = project.get("provider")
        if adapter in OS_EXPORTS and (counts := project.get(adapter + "_counts")):
            release = project.get(adapter + "_build", {}).get("release", "unverified")
            installed = counts.get("installed", counts["records"])
            lines += ["", f"{OS_EXPORTS[adapter]} {release} · {counts['approved']} of {installed} installed binaries approved · "
                      f"{counts['roots']} roots · {counts['edges']} links · {counts['missing']} missing · "
                      f"{counts['ambiguous']} ambiguous · {counts['unrooted']} without a root path.",
                      "Source advisories alone cannot confirm affected binary contents or runtime use."]
        if counts := project.get("wordpress_counts"):
            lines += ["", wordpress_summary(counts),
                      "Activation status describes the inventory. It cannot establish runtime use."]
        if counts := project.get("gleam_counts"):
            lines += ["", f"Gleam · Hex · {counts['approved']} of {counts['entries']} packages approved · "
                      f"{counts['main_roots']} main roots · {counts['dev_roots']} development roots · "
                      f"{counts['edges']} links · {counts['missing_roots']} missing roots · "
                      f"{counts['missing_edges']} missing links · {counts['unrooted']} without a path"]
        if counts := project.get("deno_counts"):
            lines += ["", f"Deno · {counts['approved']} of {counts['npm']} npm instances approved · "
                      f"{counts['roots']} roots · {counts['edges']} required links · {counts['aliases']} aliases · "
                      f"{counts['missing']} unresolved · {counts['jsr']} JSR entries excluded"]
        if counts := project.get("opam_counts"):
            lines += ["", f"OCaml · opam · {counts['approved']} of {counts['installed']} installed entries approved · "
                      f"{counts['approved_roots']} switch roots · {counts['edges']} approved links · "
                      f"{counts['pinned']} pins excluded"]
        if counts := project.get("cabal_counts"):
            lines += ["", f"Cabal · {counts['approved']} Hackage units of {counts['units']} total · "
                      f"{counts['roots']} selected roots · {counts['setup']} setup links · "
                      f"{counts['tools']} executable links · {counts['missing_edges']} missing links"]
        if counts := project.get("julia_counts"):
            lines += ["", f"Julia · {counts['approved']} of {counts['entries']} entries approved from General · "
                      f"{counts['roots']} direct packages · {counts['edges']} required links · "
                      f"{counts['missing_roots']} missing roots · {counts['missing_edges']} missing links"]
        if counts := project.get("renv_counts"):
            roots = project.get("renv_build", {}).get("roots", [])
            bioc = project.get("renv_build", {}).get("bioconductor")
            sources = "CRAN"
            if bioc:
                sources = f"CRAN ({counts['public'] - bioc['packages']}) and Bioconductor {bioc['release']} ({bioc['packages']})"
            lines += ["", f"R · renv · {counts['public']} of {counts['packages']} records attributed to {sources} · "
                      f"{counts['edges']} required links · {len(roots)} approved roots"]
        if build := project.get("mix_build"):
            lines += ["", f"Mix production · {build['selected']} of {build['pins']} pins approved · "
                      f"{build['roots']} direct · {build['edges']} required package links"]
        if counts := project.get("rebar_counts"):
            selected = project.get("rebar_build", {}).get("selected", 0)
            lines += ["", f"Rebar3 · {counts['pins']} pins · {counts['packages']} package entries · "
                      f"{selected} approved public Hex instances"]
            if not selected:
                lines.append("Registry identity missing. No Rebar3 names were sent to public advisory services.")
        if build := project.get("vcpkg_build"):
            lines += ["", f"vcpkg · {build['selected']} of {build['installed']} installations approved · "
                      f"{build['direct']} direct · {build['missing_edges']} missing links"]
        if build := project.get("conan_build"):
            lines += ["", f"Conan selection · {build['host']} host packages · {build['build']} build packages"]
        if build := project.get("gradle_build"):
            lines += ["", f"Gradle runtimeClasspath · {build['status']} · {len(build['packages'])} modules · "
                      f"{len(build['edges'])} dependency edges · Full lockfile policy retained"]
        if build := project.get("swift_build"):
            lines += ["", f"SwiftPM selection · {len(build['packages'])} pinned revisions · "
                      f"{len(build['edges'])} package edges · Full lockfile policy retained"]
        if build := project.get("pub_build"):
            lines += ["", f"Dart pub selection · {len(build['packages'])} packages · "
                      f"{len(build['edges'])} dependency edges · Full lockfile policy retained"]
        if build := project.get("cargo_build"):
            lines += ["", f"Cargo selection · `{build['target']}` · {len(build['packages'])} packages · "
                      "Full lockfile policy retained"]
        if project.get("entrypoint_discovery"):
            lines += ["", "Automatic entry point discovery · 1 candidate"]
        for field, label in (("static_evidence", "Reviewed static evidence"), ("test_evidence", "Test evidence"),
                             ("rust_calls", "Rust static call review"),
                             *((name + "_calls", label) for name, _, _, label in _BUILD_REVIEWS)):
            if evidence := project.get(field):
                status = "analyzed" if evidence.get("status") == "analyzed" else "incomplete"
                lines += ["", f"{label} · **{status}**"]
                if evidence.get("typescript_profile") == "node24-strip":
                    lines += ["", f"Node 24 type stripping · {evidence['typescript_modules']} first-party modules"]
                if field == "jvm_calls" and (flags := jvm_method_summary(evidence)):
                    lines += ["", f"Visited JVM methods · {flags}"]
                    if "default_argument_helper" in evidence["method_flag_counts"]:
                        lines += ["", "Calls inside default argument helpers can depend on unevaluated argument masks."]
                if field == "jvm_calls":
                    for note in jvm_review_notes(evidence):
                        lines += ["", note]
    if report.get("project_directory"):
        lines += ["", f"This report covers only `{report['project_directory']}`. Other services were not tested."]
    if report.get("evidence_provenance"):
        lines += ["", "Approved evidence · **verified** · Build identity and input hashes match the approval."]
    if report.get("autofix_profile"):
        lines += ["", f"Automatic checker profile · {report['autofix_profile']}"]
    if supply := report.get("supply_chain"):
        state = "triggered" if supply["triggered"] else "enabled" if supply["fail_on"] else "off"
        from scripts.ci_supply import label
        lines += ["", f"Supply chain changes · {supply['events']} · {label(supply)} · {supply['coverage'].replace('_', ' ')}",
                  f"Change policy {state}. Review supply-chain.json separately from advisory findings."]
    if report["applied"]:
        lines += ["", f"Changed {len(report['applied'])} file(s) in the checkout. Findings refer to the original files."]
    if migration := report.get("migration"):
        lines += ["", f"Python API migration · {migration['status']} · {len(migration['edits'])} call edits",
                  "See migration.json for the version pair, source digests and edit coordinates."]
    if control := report.get("mitigation_control"):
        outcome = "No temporary control was applied." if control["status"] == "blocked" else "The advisory remains open."
        lines += ["", f"Temporary control · {control['status']} · project tests {control['project_tests']}",
                  outcome + " See mitigation-control.json for the decision."]
    if checks := report.get("python_checks") or report.get("node_checks") or report.get("go_checks"):
        lines += ["", f"Verified the same {checks['tests']} tests with {checks['profile']} in both copies."]
    if report.get("verification") in ("failed", "blocked"):
        lines += ["", "The update was withheld. See verification.json for test and dependency preparation details."]
        lines += [f"- `{reason}`" for reason in report.get("verification_reasons", [])
                  if re.fullmatch(r"[a-z][a-z0-9_]{0,79}", reason)]
    if "delivery" in report:
        lines += ["", f"Draft delivery · {report['delivery']['status']}"]
    if "comparison" in report:
        diff = report["comparison"]
        lines += ["", f"Compared with base · {diff['new']} new · {diff['added_instances']} additional copies · "
                  f"{diff['resolved']} resolved · "
                  f"{diff['uncertain']} uncertain · {diff['coverage_regressions']} coverage regressions"]
    if "express_package_review" in report:
        lines += ["", "### Express npm review", "", _express_package_summary(report["express_package_review"]),
                  "Runtime execution and exploitability remain unverified. "
                  "See `express_package_review` in `summary.json` for evidence and limitations."]
    return "\n".join(lines + risk.markdown(report)) + "\n"


def _new_report(args):
    return {"format": "depreach.ci", "schema_version": 1, "projects": [], "skipped": [], "errors": [],
              "applied": [], "scope": "declarative_inventory", "excluded_directories": sorted(EXCLUDED),
              "target_os": args.target_os, "target_cpu": args.target_cpu, "node_version": args.node_version,
              "libc": args.libc,
              "python_version": args.python_version, "include_dev": not args.omit_dev}


def _scan_projects(args, root, output, report, inputs, provider, releases, policy, *, baseline=False):
    report["advisories"] = provider.info
    report["releases"] = {name: registry.info for name, registry in releases.items()}
    rows, proposals = [], []
    candidates = _workspace_candidates(root, inputs, report["skipped"])
    for number, path in enumerate(inputs, 1):
        manifest = path.relative_to(root).as_posix()
        directory = output / f"project-{number:04d}"
        try:
            project, findings, proposal = _scan(path, manifest, directory, args, provider, releases, policy,
                                                 baseline=baseline, workspace_paths=candidates.get(path.parent))
            rows.extend(findings)
            if "pin_graph_lookup_failed" in project["inventory_reasons"]:
                report["errors"].append({"stage": "release_graph", "manifest": manifest,
                                         "kind": "pin_graph_lookup_failed"})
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
    report["skipped"] = _uncovered_manifests(report["skipped"], report["projects"])
    return rows, proposals


def _record_verification(report, output, root, proposals):
    """Keep per-file evidence consistent with the final verification gate."""
    projects = {p["manifest"]: p for p in report["projects"]}
    passed = report["verification"] == "passed"
    for path, before, after in proposals:
        if path.suffix == ".py" and report.get("migration", {}).get("file") == path.name and path.parent == root:
            continue
        project = projects[path.relative_to(root).as_posix()]
        artifact = output / project["artifacts"] / "proposal.json"
        data, _ = _document(artifact)
        if (data.get("before_sha256") != hashlib.sha256(before).hexdigest()
                or data.get("after_sha256") != hashlib.sha256(after).hexdigest()):
            raise ValueError("Proposal changed during verification")
        if project["update"] == "requires_wheel_validation":
            if passed and not report.get("python_checks"):
                raise ValueError("Missing Python wheel checks")
            if project.get("hash_mode"):
                data["declared_hashes_verified"] = project.get("declared_hashes_verified") is True
                data["status"] = "proposed" if passed else "incomplete_constraints"
            data["wheel_validation"] = "passed" if passed else "unconfirmed"
            project["update"] = "proposed" if passed else "incomplete_constraints"
        data["project_tests"] = report["verification"]
        if project["provider"] == "pnpm":
            data["required_check"] = project["checker"]
        if passed and report.get("python_checks"):
            data.update(verification="verified_wheels", transitive_resolution="offline_pip")
        if passed and report.get("node_checks"):
            pnpm = project["provider"] == "pnpm"
            data.update(verification="verified_tarballs", archive_verified=True,
                        transitive_resolution="pnpm_frozen_install" if pnpm else "checked_lock_tree")
        data["apply_eligible"] = passed and project["update"] == "proposed"
        write_json(artifact, data)


def _withdraw_eligibility(report, output):
    """Keep the original test result, but never offer an update after a failed final gate."""
    for project in report["projects"]:
        if project.get("update") != "proposed":
            continue
        artifact = output / project["artifacts"] / "proposal.json"
        try:
            data, _ = _document(artifact)
            if data.get("apply_eligible"):
                data["apply_eligible"] = False
                write_json(artifact, data)
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            report["errors"].append({"stage": "proposal", "kind": type(exc).__name__})


def _package_selection(parser, args):
    from scripts import express_paths

    allowed = {"root", "output", "advisories", "offline", "routes", "route_package", "route_via",
               "fail_on", "require_complete", "kev", "epss", "risk_max_age_days", "fail_on_kev"}
    if (len(args.route_package) != 1 or not args.routes or args.routes[0][0] != "express"
            or not args.offline or not args.advisories
            or any(name not in allowed and value != parser.get_default(name)
                   for name, value in vars(args).items())):
        parser.error("Use --route-package once with --routes express, --offline and --advisories in a read-only scan")
    handler, ref, catalog, digest, index, source_hash, inventory_hash, cache = args.route_package[0]
    _, source, app = args.routes[0]
    if (not all(express_paths._valid_name(value) for value in (handler, app))
            or not all(re.fullmatch("[0-9a-f]{64}", pin) for pin in (digest, source_hash, inventory_hash))
            or not re.fullmatch("auto|[1-9][0-9]{0,3}", index) or len(ref) > 2048
            or not ref.isprintable() or (ref != "auto" and not ref.startswith("npm-instance:node_modules/"))):
        parser.error("Expected an Express handler, npm reference or auto, three digests and a target index or auto")
    return dict(source=source, app=app, handler=handler, component_ref=ref, catalog_path=Path(catalog),
                catalog_sha256=digest, target_index=index if index == "auto" else int(index),
                source_sha256=source_hash,
                inventory_sha256=inventory_hash, archive_cache=Path(cache))


def _package_target_index(projects, rows, catalog, inventory_sha256):
    """Select before tracing. Import success must never break a catalog tie."""
    project, = [p for p in projects if p["manifest"] in {"package-lock.json", "npm-shrinkwrap.json"}]
    if (project["provider"] != "npm" or project["status"] != "scanned"
            or project["input_sha256"] != inventory_sha256 or project["completeness"] != "complete"
            or project["lookup_issues"]):
        raise ValueError
    matched = {(row["purl"], record["id"])
               for row in rows if row["manifest"] == project["manifest"] and row["source"] == "osv"
               for record in row["source_records"] if record["matched"] is True}
    index, = [i for i, target in enumerate(catalog.targets, 1)
              if (target.purl, target.advisory) in matched]
    return index


def _package_review(root, projects, rows, *, catalog_path, catalog_sha256, **selection):
    """Keep package evidence separate from the scanner verdict, including on failure."""
    from scripts import express_package_calls as package, node_reviewed
    from scripts.reach_entrypoints import _root

    try:
        if _root(catalog_path.parent).resolve().is_relative_to(root.resolve()):
            raise ValueError
        # A nested service can have identical lock bytes but a different installation tree.
        from scripts.node_entrypoints import validate_entry_files
        source = Path(validate_entry_files([selection["source"]])[0])
        check_path(root / source)
        for parent in source.parents:
            if parent != Path(".") and any((root / parent / name).exists()
                                           for name in ("package.json", "package-lock.json", "npm-shrinkwrap.json")):
                raise ValueError
        catalog = node_reviewed.load_reviewed(catalog_path)
        if catalog.sha256 != catalog_sha256:
            raise ValueError
        if selection["target_index"] == "auto":
            selection["target_index"] = _package_target_index(projects, rows, catalog, selection["inventory_sha256"])
        review = package.review(root, catalog=catalog, **selection)
        if review["status"] != "path_found":
            return review
        installation = review["installation"]
        manifest = installation["lockfile"]
        project, = [item for item in projects if item["manifest"] == manifest]
        if (project["provider"] != "npm" or project["status"] != "scanned"
                or project["completeness"] != "complete" or project["lookup_issues"]
                or project["input_sha256"] != selection["inventory_sha256"]
                or installation["input_sha256"] != project["input_sha256"]
                or installation["truncated"] or installation["reasons"]):
            raise ValueError
        target = review["target"]
        ref = review["component_ref"]
        if selection["component_ref"] not in ("auto", ref) or installation["component_ref"] != ref:
            raise ValueError
        row, = [item for item in rows if item["manifest"] == manifest and item["purl"] == target["purl"]
                and target["advisory"] in node_reviewed._advisory_ids(item)]
        path, = [p for p in row["installation_paths"] if p["component_ref"] == ref]
        record, = [r for r in row["source_records"] if r["id"] == target["advisory"]]
        if (record["matched"] is not True or row["source"] != "osv"
                or (row["package"], row["installed_version"]) != node_reviewed._package(target["purl"])
                or row["component_refs"].count(ref) != 1 or path != installation
                or row["fingerprint"] != fingerprint(row)):
            raise ValueError
        return dict(review, manifest=manifest, finding_fingerprint=row["fingerprint"])
    except Exception:
        return package._result("unknown", "unverified_scan_binding")


def _route_import(parser, args):
    from scripts import express_imports, express_paths

    if (len(args.route_import) != 1 or not args.routes or args.routes[0][0] != "express"
            or not args.route_target):
        parser.error("Use --route-import once with --routes express and --route-target")
    _, source, app = args.routes[0]
    handler, sibling, original, exported, offset = args.route_import[0]
    try:
        siblings = express_imports._siblings(source, sibling)
    except ValueError:
        siblings = False
    if not siblings or any(name.lower().endswith((".d.ts", ".d.mts")) for name in (source, sibling)):
        parser.error("Select distinct sibling Express files with the same supported extension")
    if not all(express_paths._valid_name(name) for name in (app, handler)):
        parser.error("Select an Express application and handler by name")
    if not all(re.fullmatch("[0-9a-f]{64}", digest) for digest in (original, exported)):
        parser.error("Supply both SHA-256 values as 64 lowercase hexadecimal digits")
    if not re.fullmatch("0|[1-9][0-9]{0,5}", offset) or int(offset) >= express_paths.MAX_BYTES:
        parser.error("Supply a zero-based decimal declaration byte offset within the file limit")
    return dict(source=source, app=app, handler=handler, target=args.route_target, target_source=sibling,
                source_sha256=original, target_sha256=exported, target_start_byte=int(offset))


def _route_discovery(root, selection, target=None):
    """Read fresh, local registration evidence without selecting reachability roots."""
    framework, source, app = selection
    try:
        if framework == "fastapi":
            from scripts.fastapi_entries import discover
            result = discover(root, source, app, target=target, all_handlers=target is not None)
        else:
            from scripts.express_entries import discover
            result = discover(root, source, app, target=target)
    except ImportError:
        result = dict(status="unknown", entries=[], reasons=["parser_unavailable"])
    except Exception:
        # Optional discovery must never replace a scan verdict or expose parser diagnostics.
        result = dict(status="unknown", entries=[], reasons=["discovery_failed"])
    if result["entries"]:
        result.update(source=source, app=app)
    if target is not None:
        result["target"] = target
        result.setdefault("handler_reviews", [])
        result.setdefault("limitations", []).append(
            "Static handler paths do not establish runtime execution or exploitability.")
    return dict(result, framework=framework, runtime_proven=False)


def _run(args, root, output, *, candidate_request=None):
    from scripts.isolated_tests import NODE_IMAGE

    report = _new_report(args)
    control, policy, supply = None, None, None
    rows, proposals, diff = [], [], None
    stage = "discovery"
    try:
        if args.project_directory:
            stage = "project_directory"
            report["project_directory"] = args.project_directory
            _confirm_component(args)
            stage = "discovery"
        skip = {p.absolute() for p in (output, args.advisories, args.releases, args.npm_releases, args.mitigations,
                                      args.kev, args.epss, args.cargo_releases) if p}
        if args.base_root:
            from scripts.ci_supply import Comparison
            args.supply_comparison = Comparison()
            check_path(args.base_root.absolute())
            skip.add(args.base_root.resolve())
        if args.github_actions:
            from scripts import actions_scan
            stage = "github_actions"
            args.actions_selection = actions_scan.Selection(root, output, args.actions_releases)
            inputs = args.actions_selection.paths
            report["skipped"] = args.actions_selection.skipped
            report["github_actions"] = args.actions_selection.receipt
            stage = "discovery"
        else:
            inputs, report["skipped"] = discover(root, skip=skip, conan=bool(args.conan_graph),
                                                vcpkg=bool(args.vcpkg_status))
        args.inventory_capture = None
        args.selection = None
        if args.conan_graph:
            from scripts.conan_build import Selection
            stage = "conan_build"
            if inputs != [root / "conan.lock"] or report["skipped"]:
                raise ValueError("Conan selection requires one root conan.lock")
            args.inventory_capture = Selection(inputs[0], args.conan_graph, args.conan_build, output)
            stage = "discovery"
        elif args.vcpkg_status:
            from scripts.vcpkg_build import Selection
            stage = "vcpkg_build"
            if inputs != [root / "vcpkg.json"] or report["skipped"]:
                raise ValueError("vcpkg approval requires one root vcpkg.json")
            args.inventory_capture = Selection(inputs[0], args.vcpkg_status, args.vcpkg_build, output)
            stage = "discovery"
        elif adapter := next((name for name in SNAPSHOTS if getattr(args, name + "_build")), None):
            stage = adapter + "_build"
            # Windows Path equality folds case. Julia and Gleam require distinct lock spellings.
            if (inputs != [root / SNAPSHOTS[adapter]] or inputs[0].name != SNAPSHOTS[adapter]
                    or report["skipped"]):
                raise ValueError("Approval requires one root " + SNAPSHOTS[adapter])
            extra = (args.zig_archives,) if adapter == "zig" else ()
            args.inventory_capture = snapshot_module(adapter).Selection(inputs[0], getattr(args, stage), output, *extra)
            stage = "discovery"
        elif args.mix_build:
            from scripts.mix_build import Selection
            stage = "mix_build"
            if inputs != [root / "mix.lock"] or report["skipped"]:
                raise ValueError("Mix approval requires one root mix.lock and its mix.exs")
            args.inventory_capture = Selection(inputs[0], args.mix_build, output)
            stage = "discovery"
        elif args.rebar_build:
            from scripts.rebar_build import Selection
            stage = "rebar_build"
            if inputs != [root / "rebar.lock"] or report["skipped"]:
                raise ValueError("Rebar3 approval requires one root rebar.lock")
            args.inventory_capture = Selection(inputs[0], args.rebar_build, output)
            stage = "discovery"
        elif args.gradle_graph:
            from scripts.gradle_build import Selection
            stage = args.selection_field = "gradle_build"
            if inputs != [root / "gradle.lockfile"] or report["skipped"]:
                raise ValueError("Gradle selection requires one root gradle.lockfile")
            args.selection = Selection(inputs[0], args.gradle_graph, args.gradle_build, output)
            stage = "discovery"
        elif args.swift_deps:
            from scripts.swift_build import Selection
            stage = args.selection_field = "swift_build"
            if inputs != [root / "Package.resolved"] or report["skipped"]:
                raise ValueError("SwiftPM selection requires one root Package.resolved")
            args.selection = Selection(inputs[0], args.swift_deps, args.swift_build, output)
            stage = "discovery"
        elif args.pub_deps:
            from scripts.pub_build import Selection
            stage = args.selection_field = "pub_build"
            if inputs != [root / "pubspec.lock"] or report["skipped"]:
                raise ValueError("Dart selection requires one root pubspec.lock")
            args.selection = Selection(inputs[0], args.pub_deps, args.pub_build, output)
            stage = "discovery"
        elif args.cargo_metadata:
            from scripts.cargo_build import Selection
            stage = args.selection_field = "cargo_build"
            if inputs != [root / "Cargo.lock"] or report["skipped"]:
                raise ValueError("Cargo selection requires one root Cargo.lock")
            args.selection = Selection(inputs[0], args.cargo_metadata, args.cargo_build, output)
            stage = "discovery"
        args.build_review = None
        for name, option, manifest, _ in _BUILD_REVIEWS:
            if not getattr(args, option):
                continue
            stage = args.build_field = name + "_calls"
            if name == "lua":
                from scripts.lua_review import Review
                args.build_review = Review(inputs[0], args.lua_sources, args.lua_reviewed_targets,
                                           output, rocks=args.inventory_capture)
                stage = "discovery"
                continue
            if name == "deno":
                from scripts.deno_review import Review
                args.build_review = Review(inputs[0], args.deno_sources, args.deno_reviewed_targets,
                                           output, deno=args.inventory_capture)
                stage = "discovery"
                continue
            if name == "cpp":
                from scripts.cpp_review import Review
                args.build_review = Review(args.inventory_capture, args.cpp_objects, args.cpp_reviewed_targets)
                stage = "discovery"
                continue
            if name == "ocaml":
                from scripts.ocaml_review import Review
                args.build_review = Review(inputs[0], args.ocaml_calls, args.ocaml_reviewed_targets,
                                           output, opam=args.inventory_capture)
                stage = "discovery"
                continue
            if name == "haskell":
                from scripts.haskell_review import Review
                args.build_review = Review(inputs[0], args.haskell_calls, args.haskell_reviewed_targets,
                                           output, cabal=args.inventory_capture)
                stage = "discovery"
                continue
            if name == "julia":
                from scripts.julia_review import Review
                args.build_review = Review(inputs[0], args.julia_sources, args.julia_calls,
                                           args.julia_reviewed_targets, output, julia=args.inventory_capture)
                stage = "discovery"
                continue
            if name == "r":
                from scripts.r_review import Review
                args.build_review = Review(inputs[0], args.r_sources, args.r_calls, args.r_reviewed_targets,
                                           output, renv=args.inventory_capture)
                stage = "discovery"
                continue
            if name in ("erlang", "elixir", "gleam"):
                from scripts.erlang_review import Review
                capture = {"erlang": "rebar", "elixir": "mix", "gleam": "gleam"}[name]
                args.build_review = Review(inputs[0], getattr(args, option), getattr(args, name + "_reviewed_targets"),
                                           output, **{capture: args.inventory_capture})
                stage = "discovery"
                continue
            if name == "swift":
                from scripts.swift_review import Review
                args.build_review = Review(inputs[0], args.swift_sil, args.swift_reviewed_targets,
                                           output, swift=args.selection)
                stage = "discovery"
                continue
            if name == "dart":
                from scripts.dart_review import Review
                args.build_review = Review(inputs[0], args.dart_calls, args.dart_reviewed_targets,
                                           args.dart_sources, output, pub=args.selection)
                stage = "discovery"
                continue
            if name == "jvm" and args.gradle_graph:
                from scripts.jvm_review import Review
                args.build_review = Review(inputs[0], args.jvm_jars, args.jvm_reviewed_targets,
                                           output, gradle=args.selection)
                stage = "discovery"
                continue
            if inputs != [root / manifest] or report["skipped"]:
                raise ValueError("Call review requires one matching build export at the root")
            if name == "go":
                from scripts.go_call_review import Review
            elif name == "jvm":
                from scripts.jvm_review import Review
            elif name == "php":
                from scripts.php_review import Review
            elif name == "ruby":
                from scripts.ruby_review import Review
            else:
                from scripts.dotnet_review import Review
            args.build_review = Review(inputs[0], getattr(args, option),
                                       getattr(args, name + "_reviewed_targets"), output)
            stage = "discovery"
        if args.autofix_profile:
            stage = "autofix_profile"
            _confirm_profile(root, args, inputs, report["skipped"])
            report["autofix_profile"] = args.autofix_profile
            stage = "discovery"
        if args.scan_directory and (inputs != [root / args.scan_manifest] or report["skipped"]):
            raise ValueError("Unexpected inventory in selected read-only service")
        if args.reviewed_evidence or args.reachability_dir or args.npm_typescript:
            stage = "reviewed_evidence"
            from scripts.discovery import NPM
            expected = NPM if args.npm_reviewed_targets else {"requirements.txt"}
            if (args.reachability_dir and args.python_reviewed_targets
                    and report["skipped"] == [{"path": "pyproject.toml", "reason": "unsupported_or_missing_lock"}]):
                from scripts.reach_entrypoints import script_only_project
                if script_only_project(root):
                    report["skipped"] = []
            if (len(inputs) != 1 or inputs[0].name not in expected or inputs[0].parent != root
                    or report["skipped"]):
                raise ValueError("Reviewed evidence requires a single matching root project")
            stage = "discovery"
        if args.npm_coverage:
            stage = "npm_coverage"
            from scripts.discovery import NPM
            from scripts.node_coverage import load_coverage as load_v8
            if len(inputs) != 1 or inputs[0].name not in NPM or inputs[0].parent != root or report["skipped"]:
                raise ValueError("Test evidence requires a single root npm project")
            args.v8 = load_v8(args.npm_coverage, args.npm_coverage_root, (root, output))
        coverage = None
        if args.python_coverage:
            stage = "python_coverage"
            from scripts.python_coverage import load_coverage
            if inputs != [root / "requirements.txt"] or report["skipped"]:
                raise ValueError("Test evidence requires a single requirements.txt at the root")
            coverage = load_coverage(args.python_coverage, args.python_coverage_root, (root, output))
        if args.uv_resolver and (inputs != [root / "uv.lock"] or report["skipped"]):
            raise ValueError("An explicit uv update requires one complete root project")
        args.paired_update = None
        if args.yarn_releases:
            from scripts.yarn_fix import Update
            stage = "yarn_inputs"
            if inputs != [root / "yarn.lock"] or report["skipped"]:
                raise ValueError("A Yarn Classic update requires a single root lock")
            args.paired_update = Update(args, root, output)
        if args.pub_releases:
            from scripts.pub_fix import Update
            stage = "pub_inputs"
            if inputs != [root / "pubspec.lock"] or report["skipped"]:
                raise ValueError("A Dart Pub update requires a single root lock")
            args.paired_update = Update(args, root, output)
        if args.gem_releases:
            from scripts.gem_fix import Update
            stage = "gem_inputs"
            if inputs != [root / "Gemfile.lock"] or report["skipped"]:
                raise ValueError("A Bundler update requires a single root lock")
            args.paired_update = Update(args, root, output)
        if args.composer_releases:
            from scripts.composer_fix import Update
            stage = "composer_inputs"
            if inputs != [root / "composer.lock"] or report["skipped"]:
                raise ValueError("A Composer update requires a single root lock")
            args.paired_update = Update(args, root, output)
        if args.maven_repo:
            from scripts.maven_fix import Update
            stage = "maven_inputs"
            if inputs != [root / "pom.xml"] or report["skipped"]:
                raise ValueError("A Maven update requires a single root project")
            args.paired_update = Update(args, root, output)
        if args.go_proxy or args.allow_go:
            from scripts.go_fix import Update
            stage = "go_inputs"
            if inputs != [root / "go.mod"] or report["skipped"]:
                raise ValueError("An explicit Go update requires a single root module")
            args.paired_update = Update(args, root, output)
        if args.nuget_feed:
            from scripts.nuget_fix import Update
            stage = "nuget_inputs"
            if inputs != [root / "packages.lock.json"] or report["skipped"]:
                raise ValueError("A NuGet update requires a single root lock")
            args.paired_update = Update(args, root, output)
        stage = "risk"
        args.signals = risk.load(args)
        if args.python_migration:
            stage = "migration_rule"
            from scripts import migration
            recipe = migration.load_rule(args.python_migration, (root, args.base_root))
        if inputs or args.base_root:
            if args.npm_reviewed_targets:
                stage = "reviewed_targets"
                from scripts.node_reviewed import load_reviewed
                args.reviewed_catalog = load_reviewed(args.npm_reviewed_targets.absolute())
            if args.python_reviewed_targets:
                stage = "python_reviewed_targets"
                from scripts.python_reviewed import Review
                args.python_review = Review(args.python_reviewed_targets, args.python_wheel_cache,
                                            args.python_entrypoint, (root, args.base_root), output, coverage=coverage)
            stage = "mitigations"
            from scripts.mitigations import validate_policy
            if args.mitigations:
                if args.mitigation_rule:
                    from scripts.flag_control import policy_digest
                    approved = policy_digest(args.mitigations, root)
                # Keep the optional Go policy in the same external, rechecked input set as the call review.
                load_policy = args.build_review.inputs.document if args.go_calls else _document
                policy, report["mitigations_sha256"] = load_policy(args.mitigations)
                if args.mitigation_rule and approved != report["mitigations_sha256"]:
                    raise ValueError("Mitigation policy changed before scan")
                validate_policy(policy)
            stage = "advisories"
            if args.purl_advisories:
                from scripts.purl_catalog import Index
                provider = Index(*args.inventory_capture.inputs.document(args.purl_advisories))
            elif args.github_actions and not args.advisories and args.source != "osv":
                provider = actions_scan.ReferenceOnly()
            else:
                provider = Advisories(args.source, snapshot=args.advisories, offline=args.offline)
            stage = "releases"
            releases = {"pypi": Releases(snapshot=args.releases, network=args.allow_pypi),
                        "npm": NpmReleases(snapshot=args.npm_releases, network=args.allow_npm)}
            if args.cargo_releases or args.allow_cargo:
                from scripts.cargo_registry import CargoReleases
                releases["cargo"] = CargoReleases(snapshot=args.cargo_releases, network=args.allow_cargo)
            if args.paired_update:
                releases[args.paired_update.ecosystem] = args.paired_update.releases
            if getattr(args, "approved_evidence", None):
                from tempfile import TemporaryDirectory
                from scripts.review_provenance import confirm

                # The single sealed project can produce findings, plans and other
                # artifacts before the final receipt check. Publish them together
                # only after the approved inputs have been rechecked.
                stage = "evidence_provenance"
                try:
                    with TemporaryDirectory(dir=output) as temp:
                        staging = Path(temp)
                        rows, proposals = _scan_projects(args, root, staging, report, inputs,
                                                         provider, releases, policy)
                        verified = confirm(args, root, output)
                        for directory in staging.iterdir():
                            directory.rename(output / directory.name)
                except (ValueError, OSError, RuntimeError):
                    rows.clear()
                    report["projects"].clear()
                    raise
                if not report["errors"]:
                    report["evidence_provenance"] = verified
            else:
                rows, proposals = _scan_projects(args, root, output, report, inputs, provider, releases, policy)
            if args.github_actions:
                stage = "github_actions"
                try:
                    args.actions_selection.confirm()
                    if not report["errors"]:
                        actions_scan.validate_run(report)
                except (ValueError, OSError):
                    rows.clear()
                    report["projects"].clear()
                    raise
                grouped = defaultdict(list)
                for row in rows:
                    grouped[row["manifest"]].append(row)
                for project in report["projects"]:
                    if project["status"] == "scanned":
                        write_json(output / project["artifacts"] / "findings.json", grouped[project["manifest"]])
            if args.paired_update:
                proposals.extend(args.paired_update.proposals)
        if args.scan_directory:
            stage = "project_directory"
            _check_inputs(root, skip, report, args)
        stage = "export"
        write_json(output / "findings.json", rows)
        report["findings_sha256"] = hashlib.sha256((output / "findings.json").read_bytes()).hexdigest()
        write_json(output / "results.sarif", _sarif(rows, directory=args.project_directory))
        if args.base_root:
            stage = "comparison"
            base = args.base_root.absolute()
            base_report = _new_report(args)
            paths, base_report["skipped"] = discover(base, skip=skip)
            base_rows, _ = _scan_projects(args, base, output / "base", base_report, paths,
                                          provider, {"pypi": releases["pypi"], "npm": NpmReleases()}, policy,
                                          baseline=True)
            _summarize(base_report, base_rows, args)
            write_json(output / "base/findings.json", base_rows)
            base_report["findings_sha256"] = hashlib.sha256((output / "base/findings.json").read_bytes()).hexdigest()
            if "mitigations_sha256" in report:
                base_report["mitigations_sha256"] = report["mitigations_sha256"]
            write_json(output / "base/summary.json", base_report)
            if args.signals is not None:
                # Bind the original comparison scope, including unchanged KEV findings.
                report["risk_base_sha256"] = hashlib.sha256((output / "base/summary.json").read_bytes()).hexdigest()
            if base_report["errors"]:
                report["errors"].append({"stage": stage, "kind": "base_scan_failed"})
            _summarize(report, rows, args)
            diff = compare_runs({"summary": base_report, "findings": base_rows},
                                {"summary": report, "findings": rows}, same_run=True)
            write_json(output / "diff.json", diff)
            stage = "supply_chain"
            supply = args.supply_comparison.finish(base_report, report, fail_on=args.fail_on_supply_chain)
            if supply:
                report["supply_chain"] = supply["summary"]
                write_json(output / "supply-chain.json", supply)
                report["supply_chain_sha256"] = hashlib.sha256((output / "supply-chain.json").read_bytes()).hexdigest()
                report["supply_base_sha256"] = hashlib.sha256((output / "base/summary.json").read_bytes()).hexdigest()
        regression = None
        if args.mitigation_rule:
            stage = "mitigation_rule"
            from scripts.flag_control import Control
            if proposals:
                raise ValueError("A control must be a separate change")
            control = Control(root, args, report, rows, policy)
            if control.proposal is not None:
                proposals.append(control.proposal)
        if args.python_migration:
            stage = "migration"
            regression = migration.prepare(root, output, report, proposals, recipe)
        _summarize(report, rows, args, diff=diff)
        # A reviewed feature switch changes only its own config file.
        hashed = [] if control else [p for p in report["projects"] if p.get("hash_mode") and p.get("findings")]
        pnpm = [] if control else [p for p in report["projects"] if p.get("provider") == "pnpm"
                                   and p.get("findings") and p.get("update") != "not_requested"]
        if (pnpm and (args.apply or args.verify_image) and report["exit_code"] == 0
                and (not args.verify_image or args.verify_python
                     or (args.github_draft and (not args.verify_node or args.verify_image != NODE_IMAGE))
                     or report["skipped"] or len(report["projects"]) != 1
                     or pnpm[0]["manifest"] != "pnpm-lock.yaml"
                     or pnpm[0]["update"] != "proposed" or len(proposals) != 1)):
            reason = ("pnpm_update_unverified" if pnpm[0]["update"] != "proposed"
                      else "requires_pnpm_project_checker")
            report.update(verification="blocked", verification_reasons=[reason])
            write_json(output / "verification.json", {"status": "blocked", "reasons": [reason]})
            _summarize(report, rows, args, diff=diff)
        if (hashed and (args.apply or args.verify_image) and report["exit_code"] == 0
                and (not args.verify_python or report["skipped"] or len(report["projects"]) != 1
                     or hashed[0]["manifest"] != "requirements.txt"
                     or hashed[0]["update"] != "requires_wheel_validation" or len(proposals) != 1)):
            reason = "requires_hashed_python_checker" if not args.verify_python else "hashed_update_unverified"
            report.update(verification="blocked", verification_reasons=[reason])
            write_json(output / "verification.json", {"status": "blocked", "reasons": [reason]})
            _summarize(report, rows, args, diff=diff)
        if args.verify_image and proposals and report["exit_code"] == 0:
            stage = "verification"
            from scripts.isolated_tests import confirm, run_checks
            _check_inputs(root, skip, report, args)
            checks = dict(image=args.verify_image, timeout=args.verify_timeout, exclude=skip)
            if regression is not None:
                checks.update(regression=regression)
            if args.verify_python:
                checks.update(python_profile=args.verify_python, lookup_release=releases["pypi"].lookup,
                              wheelhouse=args.wheelhouse, download=args.download_wheels)
            if args.verify_node:
                checks.update(node_profile=True, archive_cache=args.npm_archive_cache,
                              download=args.download_npm_archives)
                if pnpm:
                    checks["lookup_release"] = releases["npm"].cached
            if args.verify_go:
                checks.update(go_inputs=(args.go_proxy, args.go_releases, output))
            expected = tuple(proposals)
            tests = run_checks(root, proposals, **checks)
            if hashed:
                from scripts.checked_wheels import declared_wheels_match
                _, before, after = expected[0]
                hashed[0]["declared_hashes_verified"] = declared_wheels_match(
                    before, after, tests.get("wheel_preparation"))
            if tests.get("status") == "passed":
                verified = confirm(root, proposals, tests, **checks)
                bound = regression is None or all(
                    entry.get("regression_sha256") == report["migration"]["regression_sha256"]
                    for entry in (tests, tests.get("before", {}), tests.get("after", {})))
                if (not verified or tuple(proposals) != expected or not bound
                        or (hashed and not hashed[0]["declared_hashes_verified"])):
                    if hashed:
                        hashed[0]["declared_hashes_verified"] = False
                    tests = {"status": "blocked", "reasons": ["unconfirmed_verification_inputs"]}
                else:
                    report["verified_inputs"] = verified
                    if args.verify_python or args.verify_node or args.verify_go:
                        key = "python_checks" if args.verify_python else "go_checks" if args.verify_go else "node_checks"
                        report[key] = {"profile": args.verify_python or ("go test" if args.verify_go else "node:test"),
                                       "tests": tests["after"]["tests"],
                                       "suite_sha256": tests["after"]["suite_sha256"]}
                        if args.verify_go:
                            from scripts.isolated_tests import GO_VERSION
                            report[key].update(toolchain=GO_VERSION, checker_sha256=tests["checker_sha256"],
                                               input_sha256={s: tests["go_preparation"][s]["manifest_sha256"]
                                                             for s in ("before", "after")})
                        if pnpm:
                            staged = tests["module_preparation"]
                            _, before, after = expected[0]
                            report[key].update(
                                manager=staged["manager"], pnpm_checker_sha256=tests["pnpm_checker_sha256"],
                                registry_sha256={s: staged[s]["manifest_sha256"] for s in ("before", "after")},
                                lock_sha256={"before": hashlib.sha256(before).hexdigest(),
                                             "after": hashlib.sha256(after).hexdigest()})
            report["verification"] = tests["status"] if tests["status"] in ("failed", "passed") else "blocked"
            if report["verification"] != "passed":
                report["verification_reasons"] = sorted({
                    reason for field in (tests, tests.get("wheel_preparation", {}), tests.get("module_preparation", {}),
                                         tests.get("go_preparation", {}))
                    for reason in field.get("reasons", [])
                    if isinstance(reason, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,79}", reason)})[:8]
            write_json(output / "verification.json", tests)
            if args.python_migration:
                migration.record(output, report, tests)
            if control:
                control.record(report, expected)
            elif args.paired_update:
                args.paired_update.record(report, expected)
            else:
                _record_verification(report, output, root, expected)
            _summarize(report, rows, args, diff=diff)
        if (any(p.get("update") == "requires_wheel_validation"
                and (not p.get("hash_mode") or args.verify_image or args.apply) for p in report["projects"])
                and report["exit_code"] == 0):
            raise ValueError("Unverified wheel constraints")
        if (args.apply or args.github_draft) and proposals and report["exit_code"] == 0:
            stage = "apply" if args.apply else "delivery"
            _check_inputs(root, skip, report, args)
            if hashed and (hashed[0].get("declared_hashes_verified") is not True
                           or not report.get("verified_inputs")
                           or confirm(root, proposals, tests, **checks) != report["verified_inputs"]):
                raise ValueError("Unverified hashed update")
            if any(path.name == "pnpm-lock.yaml" for path, _, _ in proposals):
                if (not pnpm or (args.github_draft and not args.verify_node) or not report.get("verified_inputs")
                        or report.get("verification") != "passed"
                        or confirm(root, proposals, tests, **checks) != report["verified_inputs"]):
                    raise ValueError("Unverified pnpm update")
        if args.apply and proposals and report["exit_code"] == 0:
            if args.uv_resolver and report.get("verification") != "passed":
                raise ValueError("Unverified uv update")
            if args.python_migration and report["migration"]["status"] != "verified":
                raise ValueError("Unverified migration")
            pair = args.paired_update
            if pair and (report.get("verification") != "passed" or not pair.evidence["apply_eligible"]
                         or not pair.confirm(report, proposals)
                         or confirm(root, proposals, tests, **checks) != report["verified_inputs"]):
                pair.block(pair.prefix + "_inputs_changed")
                pair.save(report)
            elif control and (control.evidence["status"] != "verified" or not control.confirm(report, proposals)):
                control.evidence.update(status="blocked", reason="control_inputs_changed")
            else:
                apply_updates(proposals)
                report["applied"] = [p.relative_to(root).as_posix() for p, _, _ in proposals]
                if control:
                    control.evidence["status"] = "applied"
        if args.github_draft and proposals and report["exit_code"] == 0:
            stage = "delivery"
            from scripts.github_pr import submit
            if args.paired_update:
                pair = args.paired_update
                if (args.autofix_profile != "go" or not args.verify_go or not args.allow_go
                        or report.get("verification") != "passed" or not pair.evidence["apply_eligible"]
                        or not pair.confirm(report, proposals)
                        or confirm(root, proposals, tests, **checks) != report["verified_inputs"]):
                    raise ValueError("Unverified Go delivery")
                report["delivery"] = submit(root, proposals, report, go_proof=(tests, checks))
            elif pnpm:
                report["delivery"] = submit(root, proposals, report, pnpm_proof=(tests, checks))
            else:
                report["delivery"] = submit(root, proposals, report)
            write_json(output / "delivery.json", report["delivery"])
            if report["delivery"]["status"] == "blocked":
                report["errors"].append({"stage": stage, "kind": report["delivery"]["reason"]})
                if args.paired_update:
                    args.paired_update.block("go_delivery_blocked")
                    args.paired_update.save(report)
    except Exception as exc:
        report["errors"].append({"stage": stage, "kind": type(exc).__name__})
        if isinstance(exc, RepositoryEntryLimit):
            report["errors"][-1]["limit"] = MAX_FILES
        if control and stage in {"verification", "apply"}:
            control.evidence.update(status="blocked", reason="control_" + stage + "_failed")
        if stage in {"verification", "apply", "delivery"} and args.paired_update:
            args.paired_update.block(args.paired_update.prefix + "_" + stage + "_failed")
            try:
                args.paired_update.save(report)
            except OSError as write_error:
                report["errors"].append({"stage": "proposal", "kind": type(write_error).__name__})
    if report["errors"] and stage in {"verification", "apply", "delivery"} and not (control or args.paired_update):
        _withdraw_eligibility(report, output)
    _summarize(report, rows, args, diff=diff)
    if control:
        write_json(output / "mitigation-control.json", control.evidence)
    try:
        sections = {k: v for k, v in (("supply", supply), ("diff", diff)) if v}
        write_report(output, report, rows, **sections)
    except Exception as exc:
        report["errors"].append({"stage": "html", "kind": type(exc).__name__})
        _summarize(report, rows, args, diff=diff)
    if args.routes:
        target = None if args.route_import else args.route_target
        report["route_discovery"] = _route_discovery(root, args.routes[0], target)
        if args.route_package:
            report["express_package_review"] = _package_review(root, report["projects"], rows, **args.route_package)
        if args.route_import:
            from scripts import express_imports
            try:
                report["express_import_review"] = express_imports.review(root, **args.route_import)
            except Exception:
                report["express_import_review"] = express_imports._unknown("review_failed")
    if any(p.get("update") == "proposed" for p in report["projects"]):
        from scripts.repair_rank import record
        record(output, report)
    if args.dotnet_entry:
        from scripts.dotnet_entry_review import ci_entry
        report["dotnet_entry_review"] = ci_entry(root, output, report, rows, args)
    if args.spring_auto:
        from scripts.spring_auto_review import ci_review
        report["spring_auto_review"] = ci_review(root, output, report, rows, args)
    if args.spring_entry:
        from scripts.spring_entry_review import ci_entry as spring_review
        report["spring_entry_review"] = spring_review(root, output, report, rows, args)
    if args.jvm_entry:
        from scripts.jvm_entry_review import ci_entry
        report["jvm_entry_review"] = ci_entry(root, output, report, rows, args)
    if args.go_http:
        from scripts.go_http_batch import ci_review
        report["go_http_review"] = ci_review(root, output, report, rows, args)
    if args.go_entry:
        from scripts.go_entry_compare import ci_entry
        report["go_entry_review"] = ci_entry(root, output, report, rows, args)
    write_json(output / "summary.json", report)
    with atomic_output(output / "summary.md") as tmp:
        tmp.write_text(_markdown(report), encoding="utf-8")
    if candidate_request is not None:
        from scripts.gitlab_sca import _finish_candidate
        return _finish_candidate(report, root, output, tuple(proposals), candidate_request)
    print(f"DepReach {report['status']} | {report['projects_scanned']} inputs | "
          f"{len(rows)} findings | {report['coverage']} | {len(report['errors'])} errors")
    print("Report " + ascii(str(output / "summary.json")))
    return report["exit_code"]


def _uv_options(parser, args):
    if args.uv_binary is None and args.uv_cache is None:
        return None
    if not (args.uv_binary and args.uv_cache and args.releases):
        parser.error("Provide --uv-binary, --uv-cache and --releases together")
    if (args.github_draft or args.verify_python or args.verify_node or args.python_migration or args.omit_dev
            or args.allow_npm or args.allow_cargo or args.cargo_releases or args.npm_releases):
        parser.error("Use a dedicated full project scan and custom checker for uv updates")
    if args.apply and not args.verify_image:
        parser.error("Applying a uv update requires a dedicated --verify-image")
    try:
        for path in (args.uv_binary, args.uv_cache, args.releases):
            if (not path.is_absolute() or ".." in path.parts or str(path).startswith(("\\\\", "//"))
                    or any(":" in part for part in path.parts[1:])):
                raise ValueError
            check_path(path)
            for checkout in (args.root, args.base_root):
                if checkout and path.resolve(strict=True).is_relative_to(checkout.resolve()):
                    raise ValueError
        if (not args.uv_binary.is_file() or not args.uv_cache.is_dir() or not args.releases.is_file()
                or not os.access(args.uv_binary, os.X_OK)
                or args.uv_cache in args.uv_binary.parents
                or any(place and place.resolve().is_relative_to(args.uv_cache)
                       for place in (args.root, args.base_root, args.output, args.releases))):
            raise ValueError
    except (ValueError, RuntimeError, OSError):
        parser.error("Use absolute paths to a trusted uv executable, separate cache and releases outside the checkout")
    return {"binary": args.uv_binary, "cache": args.uv_cache}


def _select_component(parser, args):
    from scripts.ci_components import valid_path
    from scripts.isolated_tests import NODE_IMAGE, PYTHON_IMAGE
    if (not args.github_draft or not valid_path(args.project_directory)
            or bool(args.verify_node) == bool(args.verify_python)
            or args.verify_image != (NODE_IMAGE if args.verify_node else PYTHON_IMAGE)
            or args.uv_binary or args.go_proxy or args.cargo_releases or args.allow_cargo
            or args.python_reviewed_targets or args.npm_reviewed_targets):
        parser.error("--project-directory requires a GitHub draft for a detected service and its built-in image")
    if (args.verify_node and (not args.download_npm_archives or args.allow_pypi or args.releases)
            or args.verify_python and (not args.download_wheels or args.allow_npm or args.npm_releases)):
        parser.error("Use only the selected project's registry and verified downloads for a scoped draft")
    _scope_root(parser, args)


def _scope_root(parser, args):
    args.workspace = args.root.absolute()
    if args.output is None:
        args.output = args.workspace / ".depreach-ci" / uuid.uuid4().hex
    else:
        try:
            output, workspace = args.output.resolve(), args.workspace.resolve()
        except (OSError, ValueError, RuntimeError):
            parser.error("Cannot resolve project or report location")
        if output.is_relative_to(workspace) and not output.is_relative_to(workspace / ".depreach-ci"):
            parser.error("Place service reports outside the checkout or under its .depreach-ci directory")
    args.root = args.workspace / args.project_directory


def _build_review(parser, args, pair):
    allowed = {"root", "output", "source", "offline", "advisories", "fail_on", "require_complete",
               "kev", "epss", "fetch_kev", "fetch_epss", "risk_max_age_days", "fail_on_kev", *pair}
    if pair == ("dotnet_il", "dotnet_reviewed_targets"):
        allowed.add("dotnet_entry")
    if "jvm_jars" in pair:
        allowed.update({"jvm_entry", "spring_entry", "spring_auto"})
    if pair == ("go_calls", "go_reviewed_targets"):
        allowed.update({"mitigations", "go_entry", "go_http"})
    names = " and ".join("--" + key.replace("_", "-") for key in pair)
    if (any(len(getattr(args, name) or []) != 1 for name in pair)
            or any(key not in allowed and value != parser.get_default(key) for key, value in vars(args).items())):
        parser.error(f"Provide {names} once each in a dedicated read-only scan of one build")
    for name in pair:
        setattr(args, name, getattr(args, name)[0])


def _select_approved_build(parser, args):
    """Resolve the pinned index to the existing sealed-directory arguments."""
    if not (args.evidence_store or args.evidence_index_sha256):
        return
    fields = (args.evidence_store, args.evidence_index_sha256,
              args.evidence_repository, args.evidence_revision)
    if (not all(options and len(options) == 1 for options in fields)
            or args.evidence_run_id or args.evidence_sha256 or args.reachability_dir or args.reviewed_evidence):
        parser.error("Use --evidence-store with exactly one --evidence-index-sha256, "
                     "--evidence-repository and --evidence-revision, without a separate build selection")
    if args.output is None:
        from tempfile import gettempdir
        args.output = Path(gettempdir()) / ("depreach-" + uuid.uuid4().hex)

    from scripts.review_store import select_build
    try:
        directory, run_id, digest = select_build(
            args.evidence_store[0], root=args.root, output=args.output,
            repository=args.evidence_repository[0], revision=args.evidence_revision[0],
            index_sha256=args.evidence_index_sha256[0])
    except ValueError:
        parser.error("Cannot select a unique approved build. Check the external store, index digest and revision.")
    args.evidence_store = args.evidence_index_sha256 = None
    args.reachability_dir = [directory]
    args.evidence_run_id = [run_id]
    args.evidence_sha256 = [digest]


def _configure_evidence(parser, args):
    from scripts.evidence_bundle import load, load_directory
    from scripts.review_provenance import configure, InvalidReceipt

    allowed = {
        "root", "output", "source", "offline", "advisories", "fail_on", "require_complete",
        "kev", "epss", "fetch_kev", "fetch_epss", "risk_max_age_days", "fail_on_kev",
        "python_version", "target_os", "target_cpu", "node_version", "libc", "reviewed_evidence", "reachability_dir",
        "evidence_repository", "evidence_revision", "evidence_run_id", "evidence_sha256",
    }
    if (len(args.reviewed_evidence or []) + len(args.reachability_dir or []) != 1
            or any(key not in allowed and value != parser.get_default(key) for key, value in vars(args).items())):
        parser.error("Choose one --reviewed-evidence or --reachability-dir in a dedicated read-only scan of one revision")
    if args.output is None:
        if args.evidence_sha256:
            from tempfile import gettempdir
            # Node can resolve JSON from previous in-tree reports on a later scan.
            args.output = Path(gettempdir()) / ("depreach-" + uuid.uuid4().hex)
        else:
            args.output = Path.cwd() / ".depreach-ci" / uuid.uuid4().hex
    try:
        if args.evidence_sha256 and args.output.absolute().resolve().is_relative_to(args.root.absolute().resolve()):
            parser.error("Choose a fresh report directory outside the project for approved evidence")
        if args.reachability_dir:
            args.reachability_dir = args.reachability_dir[0]
            fields = load_directory(args.reachability_dir, args.root.absolute(), args.output.absolute())
            configure(args, fields)
        else:
            args.reviewed_evidence = args.reviewed_evidence[0]
            fields = load(args.reviewed_evidence, args.root.absolute(), args.output.absolute())
    except InvalidReceipt as exc:
        parser.error(f"Cannot verify approved evidence ({exc}). Check the selected build and approved digest.")
    except ValueError as exc:
        if args.reachability_dir:
            parser.error(f"Cannot prepare automatic reachability ({exc}). Check the trusted directory or supply "
                         "--reviewed-evidence with explicit entry points.")
        parser.error("Invalid external reviewed evidence configuration")
    except (OSError, RuntimeError):
        parser.error("Invalid external reviewed evidence configuration")
    for name, value in fields.items():
        setattr(args, name, value)


def _validate_autofix_profile(parser, args):
    from scripts.isolated_tests import GO_IMAGE, NODE_IMAGE, PYTHON_IMAGE
    allowed = {
        "root", "output", "source", "advisories", "fail_on", "require_complete", "kev", "epss",
        "fetch_kev", "fetch_epss", "risk_max_age_days", "fail_on_kev", "autofix_profile",
        "verify_image", "verify_timeout", "github_draft", "search_alternatives",
    }
    if args.autofix_profile == "go":
        allowed.update(("allow_go", "verify_go"))
        matched = (args.verify_go and args.allow_go and not args.search_alternatives
                   and not args.kev and not args.epss and args.verify_image == GO_IMAGE)
    elif args.autofix_profile in ("unittest", "pytest"):
        allowed.update(("verify_python", "allow_pypi", "download_wheels"))
        matched = (args.verify_python == args.autofix_profile and args.allow_pypi and args.download_wheels
                   and args.verify_image in (None, PYTHON_IMAGE))
    else:
        allowed.update(("verify_node", "allow_npm", "download_npm_archives"))
        matched = (args.verify_node and args.allow_npm and args.download_npm_archives
                   and args.verify_image in (None, NODE_IMAGE))
    if (not args.github_draft or (not args.search_alternatives and args.autofix_profile != "go") or not matched
            or any(key not in allowed and value != parser.get_default(key) for key, value in vars(args).items())):
        parser.error("--autofix-profile requires a dedicated GitHub draft and the selected built-in checker")
    if args.advisories:
        try:
            check_path(args.advisories.absolute())
            if args.advisories.resolve(strict=True).is_relative_to(args.root.resolve(strict=True)):
                raise ValueError
        except (OSError, ValueError, RuntimeError):
            parser.error("Keep trusted AutoFix advisory snapshots outside the checkout on an unlinked path")


def _validate_scan_directory(parser, args):
    from scripts.ci_components import valid_path
    # Check parsed options before constructing any resolver, GitHub client or
    # verification context. New write capabilities are excluded by default.
    allowed = {
        "root", "scan_directory", "output", "source", "advisories", "offline", "routes", "route_target",
        "route_import", "route_via",
        "fail_on", "require_complete", "python_version", "omit_dev", "kev", "epss",
        "fetch_kev", "fetch_epss", "risk_max_age_days", "fail_on_kev",
    }
    if (not valid_path(args.scan_directory)
            or any(name not in allowed and value != parser.get_default(name)
                   for name, value in vars(args).items())):
        parser.error("--scan-directory requires a read-only service scan with no registry or comparison")


def main(argv=None):
    return _main(argv)


class _CandidateParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("Invalid candidate configuration")


def _main(argv, *, candidate_request=None):
    from scripts.review_provenance import add_arguments, validate_arguments
    parser_type = argparse.ArgumentParser if candidate_request is None else _CandidateParser
    parser = parser_type(prog="depreach ci", description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path, nargs="?", default=Path.cwd())
    parser.add_argument("--project-directory", help="Independent service path for a built-in GitHub draft job")
    parser.add_argument("--routes", nargs=3, action="append", metavar=("FRAMEWORK", "SOURCE", "APP"),
                        help="Include local fastapi or express route candidates in summary.json only")
    parser.add_argument("--route-target", action="append", metavar="NAME",
                        help="Review a local function or the export selected by --route-import")
    parser.add_argument("--route-via", action="append", metavar="HELPER",
                        help="Require a named local helper with --route-import or --route-package")
    parser.add_argument("--route-package", nargs=8, action="append",
                        metavar=("HANDLER", "REF", "CATALOG", "CATALOG_SHA256", "INDEX",
                                 "SOURCE_SHA256", "INVENTORY_SHA256", "CACHE"),
                        help="Review a locked Express npm export offline. REF and INDEX each accept auto")
    parser.add_argument("--route-import", nargs=5, action="append",
                        metavar=("HANDLER", "SIBLING", "SOURCE_SHA256", "TARGET_SHA256", "START_BYTE"),
                        help="Review one pinned sibling export with --routes express and --route-target")
    parser.add_argument("--scan-directory", help="Read-only service in a detected multi-project workspace")
    parser.add_argument("--autofix-profile", choices=("unittest", "pytest", "npm", "pnpm", "go"),
                        help="Require a matching root checker profile for an automatic GitHub draft")
    parser.add_argument("-o", "--output", type=Path, help="New artifact directory. Defaults to .depreach-ci/RUN.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--source", choices=("vdb", "osv"),
                        help="VDB by default. OSV sends package names and versions to api.osv.dev.")
    source.add_argument("--advisories", type=Path, help="Use a local OSV JSON record, array or vulns envelope")
    source.add_argument("--purl-advisories", type=Path, action="append",
                        help="External exact advisory catalog for approved package URLs. Requires --offline.")
    parser.add_argument("--offline", action="store_true", help="Never refresh VDB or contact data providers")
    parser.add_argument("--github-actions", action="store_true",
                        help="Read only workflow and action declarations, without running jobs or resolving tags")
    parser.add_argument("--actions-releases", type=Path, action="append",
                        help="Independent public GitHub Actions commit-to-release mappings for OSV matching")
    releases = parser.add_mutually_exclusive_group()
    releases.add_argument("--releases", type=Path, help="PyPI version JSON snapshot for plain pin proposals")
    releases.add_argument("--allow-pypi", action="store_true", help="Send Python package names and versions to PyPI")
    parser.add_argument("--uv-binary", type=Path, help="Absolute path to a trusted uv executable for offline resolution")
    parser.add_argument("--uv-cache", type=Path, help="Absolute path to a prepared trusted uv cache outside the checkout")
    parser.add_argument("--go-proxy", type=Path, help="Absolute path to an approved local Go module proxy")
    parser.add_argument("--cargo-metadata", type=Path, action="append", help="External filtered Cargo metadata v1")
    parser.add_argument("--ruby-reviewed-targets", type=Path, action="append",
                        help="External Ruby singleton method review for a pure Ruby Bundler selection")
    parser.add_argument("--ruby-sources", type=Path, action="append",
                        help="External directory of approved Ruby class or module files named by SHA-256")
    parser.add_argument("--php-reviewed-targets", type=Path, action="append",
                        help="External PSR-4 class review with Composer revisions, entry and targets")
    parser.add_argument("--php-sources", type=Path, action="append",
                        help="External directory of approved PHP class files named by SHA-256")
    parser.add_argument("--rust-reviewed-targets", type=Path, action="append",
                        help="External review binding Rust functions and compiler features to the Cargo selection")
    parser.add_argument("--rust-sources", type=Path, action="append",
                        help="External directory of approved Rust crate sources named by SHA-256")
    parser.add_argument("--cpp-objects", type=Path, action="append",
                        help="External directory of paired Clang LLVM IR and Linux x86-64 ELF objects")
    parser.add_argument("--cpp-reviewed-targets", type=Path, action="append",
                        help="Independent call review binding exact objects and symbols to a Conan or vcpkg build")
    parser.add_argument("--conan-graph", type=Path, action="append",
                        help="External Conan 2 graph info JSON for one root conan.lock")
    parser.add_argument("--conan-build", type=Path, action="append",
                        help="External approval binding the lock, graph and public ConanCenter recipe revisions")
    parser.add_argument("--vcpkg-status", type=Path, action="append",
                        help="External snapshot of the installed vcpkg status database for one root vcpkg.json")
    parser.add_argument("--vcpkg-build", type=Path, action="append",
                        help="External approval of Microsoft registry ports, triplets, features and direct roots")
    parser.add_argument("--purl-build", type=Path, action="append",
                        help="Approve exact public registry identities from one purl-inventory.json")
    parser.add_argument("--cocoapods-build", type=Path, action="append",
                        help="Approve public specs, subspecs and spec checksums from one Podfile.lock")
    parser.add_argument("--carton-build", type=Path, action="append",
                        help="Approve public CPAN distributions and module roots from one cpanfile.snapshot")
    parser.add_argument("--luarocks-build", type=Path, action="append",
                        help="Approve exact public LuaRocks revisions, roots and scoped links for one luarocks.lock")
    parser.add_argument("--lua-sources", type=Path, action="append",
                        help="External snapshot of a Lua 5.4.9 entry and its approved runtime modules")
    parser.add_argument("--lua-reviewed-targets", type=Path, action="append",
                        help="Bind reviewed Lua functions to approved runtime rocks and local advisory IDs")
    parser.add_argument("--shards-build", type=Path, action="append",
                        help="Approve Crystal production manifests and selected Git commits for one shard.lock")
    parser.add_argument("--zig-build", type=Path, action="append",
                        help="External Zig 0.15.2 selection of approved GitHub commits and lazy dependencies")
    parser.add_argument("--zig-archives", type=Path, action="append",
                        help="External directory of SHA-256 addressed Zig archives for --zig-build")
    parser.add_argument("--deno-build", type=Path, action="append",
                        help="External approval of public npm instances and root specifiers in deno.lock v5")
    parser.add_argument("--deno-sources", type=Path, action="append",
                        help="External Deno 2.9.10 entry and approved npm ESM source snapshot")
    parser.add_argument("--deno-reviewed-targets", type=Path, action="append",
                        help="Bind Deno call targets to exact npm instances, source bytes and advisory IDs")
    parser.add_argument("--gleam-build", type=Path, action="append",
                        help="External approval of gleam.toml, manifest.toml and public Hex package checksums")
    parser.add_argument("--gleam-beams", type=Path, action="append",
                        help="Directory of approved Gleam 1.19.2 modules compiled for Erlang/OTP 27")
    parser.add_argument("--gleam-reviewed-targets", type=Path, action="append",
                        help="Bind a Gleam main/0 and reviewed functions to selected public Hex packages")
    parser.add_argument("--wordpress-build", type=Path, action="append",
                        help="External approval of WordPress.org plugin and theme releases and installation roots")
    parser.add_argument("--apk-build", type=Path, action="append",
                        help="External approval of an Alpine release, installed packages, source origins and roots")
    parser.add_argument("--dpkg-build", type=Path, action="append",
                        help="External approval of a Debian release, installed binaries, source versions and roots")
    parser.add_argument("--opam-build", type=Path, action="append",
                        help="External approval of public opam metadata and optional switch edges")
    parser.add_argument("--ocaml-calls", type=Path, action="append",
                        help="Protected OCaml 5.4 typed implementation export from the selected build")
    parser.add_argument("--ocaml-reviewed-targets", type=Path, action="append",
                        help="Bind OCaml compilation units and target functions to a reviewed opam switch")
    parser.add_argument("--cabal-build", type=Path, action="append",
                        help="External approval of Hackage units and local roots in one cabal-plan.json")
    parser.add_argument("--haskell-calls", type=Path, action="append",
                        help="Protected GHC 9.10.3 Core export for selected Cabal units")
    parser.add_argument("--haskell-reviewed-targets", type=Path, action="append",
                        help="Bind an executable entry and reviewed Haskell functions to approved Cabal units")
    parser.add_argument("--julia-build", type=Path, action="append",
                        help="External approval of General package UUIDs and trees in one Julia environment")
    parser.add_argument("--julia-sources", type=Path, action="append",
                        help="Directory of selected Julia application and package modules")
    parser.add_argument("--julia-calls", type=Path, action="append",
                        help="Protected Julia 1.13.5 parser export of the selected source files")
    parser.add_argument("--julia-reviewed-targets", type=Path, action="append",
                        help="Bind a Julia entry and exported package methods to one approved environment")
    parser.add_argument("--renv-build", type=Path, action="append",
                        help="Approve direct renv roots and optional public Bioconductor releases")
    parser.add_argument("--r-sources", type=Path, action="append",
                        help="Directory of selected R application and package sources")
    parser.add_argument("--r-calls", type=Path, action="append",
                        help="Protected R 4.5 parser export of the selected sources and namespace exports")
    parser.add_argument("--r-reviewed-targets", type=Path, action="append",
                        help="Bind an R entry and reviewed package functions to one approved renv snapshot")
    parser.add_argument("--mix-build", type=Path, action="append",
                        help="External approval of production Hex roots and edges for one mix.lock and mix.exs")
    parser.add_argument("--rebar-build", type=Path, action="append",
                        help="External approval of public Hex applications and optional edges for one rebar.lock")
    parser.add_argument("--elixir-beams", type=Path, action="append",
                        help="Directory of selected Elixir BEAM modules from an approved Mix build on OTP 27")
    parser.add_argument("--elixir-reviewed-targets", type=Path, action="append",
                        help="Bind an Elixir entry and reviewed functions to approved Mix application instances")
    parser.add_argument("--erlang-beams", type=Path, action="append",
                        help="Directory of selected Erlang/OTP 27 BEAM modules for an approved Rebar3 build")
    parser.add_argument("--erlang-reviewed-targets", type=Path, action="append",
                        help="Bind an Erlang entry and exact module, function and arity targets to approved Hex apps")
    parser.add_argument("--gradle-graph", type=Path, action="append",
                        help="External Gradle runtimeClasspath export from a trusted root build")
    parser.add_argument("--gradle-build", type=Path, action="append",
                        help="External approval binding the Gradle lock, declarations and runtime graph")
    parser.add_argument("--swift-deps", type=Path, action="append",
                        help="External swift package show-dependencies --format json tree")
    parser.add_argument("--swift-build", type=Path, action="append",
                        help="External approval binding the SwiftPM manifest, lock, graph and checkout revisions")
    parser.add_argument("--swift-sil", type=Path, action="append",
                        help="External directory of Swift compiler modules from -emit-silgen")
    parser.add_argument("--swift-reviewed-targets", type=Path, action="append",
                        help="External approval of Swift modules, compiled entry and exact target symbols")
    parser.add_argument("--pub-deps", type=Path, action="append",
                        help="External dart pub deps --json output for one pubspec.lock")
    parser.add_argument("--pub-build", type=Path, action="append",
                        help="External approval binding pubspec.yaml, pubspec.lock and the Dart dependency export")
    parser.add_argument("--dart-calls", type=Path, action="append",
                        help="External Dart analyzer capture bound to --pub-build")
    parser.add_argument("--dart-sources", type=Path, action="append",
                        help="External directory of captured Dart source files named by SHA-256")
    parser.add_argument("--dart-reviewed-targets", type=Path, action="append",
                        help="External approval of Dart entry, capture and exact hosted function targets")
    parser.add_argument("--cargo-build", type=Path, action="append",
                        help="External approval binding the Cargo.lock and metadata digests to one target")
    parser.add_argument("--go-http", nargs=3, action="append", metavar=("APP", "DISCOVERY", "SHA256"),
                        help="Review pinned HTTP candidates separately in the offline Go summary")
    parser.add_argument("--go-entry", nargs=2, action="append", metavar=("FILE", "SHA256"),
                        help="Review one pinned Go application entry separately in the offline CI summary")
    parser.add_argument("--go-calls", type=Path, action="append", help="External typed call capture for go-deps.json")
    parser.add_argument("--go-reviewed-targets", type=Path, action="append",
                        help="External Go review with approved capture digest and exact function targets")
    parser.add_argument("--spring-auto", action="count",
                        help="Review eligible Spring MVC findings automatically in one offline JVM scan")
    parser.add_argument("--spring-entry", action="append", metavar="FINGERPRINT",
                        help="Discover direct Spring MVC handlers for one finding in the offline JVM scan")
    parser.add_argument("--jvm-entry", nargs=2, action="append", metavar=("FILE", "SHA256"),
                        help="Review one pinned JVM application method separately in the offline CI summary")
    parser.add_argument("--jvm-jars", type=Path, action="append", help="External directory of selected JVM archives")
    parser.add_argument("--jvm-reviewed-targets", type=Path, action="append",
                        help="External JVM review with Maven export and JAR digests, entry and target descriptors")
    parser.add_argument("--dotnet-entry", nargs=2, action="append", metavar=("FILE", "SHA256"),
                        help="Review one pinned .NET application method separately in the offline CI summary")
    parser.add_argument("--dotnet-il", type=Path, action="append", help="External IL capture for project.assets.json")
    parser.add_argument("--dotnet-reviewed-targets", type=Path, action="append",
                        help="External .NET review with approved IL digest, runtime assets and method signatures")
    parser.add_argument("--allow-go", action="store_true",
                        help="With --verify-go, send selected Go module names and versions to the public Go proxy "
                             "and checksum service in a separate container. Use only for public dependencies.")
    parser.add_argument("--go-releases", type=Path, help="Absolute path to trusted go mod download -json receipts")
    parser.add_argument("--nuget-feed", type=Path, help="Absolute path to a separate local NuGet archive directory")
    parser.add_argument("--nuget-releases", type=Path, help="Absolute path to trusted NuGet SHA-512 release records")
    parser.add_argument("--composer-releases", type=Path, action="append",
                        help="External approved Packagist package records and SHA-256 digests")
    parser.add_argument("--composer-archives", type=Path, action="append",
                        help="External directory of approved Composer ZIP archives")
    parser.add_argument("--composer-php", type=Path, action="append",
                        help="Absolute path to a trusted PHP CLI for isolated Composer resolution")
    parser.add_argument("--composer-phar", type=Path, action="append",
                        help="Absolute path to the pinned Composer 2.11.4 PHAR")
    parser.add_argument("--gem-releases", type=Path, action="append",
                        help="External approved RubyGems names, versions and SHA-256 digests")
    parser.add_argument("--gem-archives", type=Path, action="append",
                        help="External directory of approved pure-Ruby .gem archives")
    parser.add_argument("--gem-ruby", type=Path, action="append",
                        help="Absolute path to trusted Ruby for offline RubyGems resolution")
    parser.add_argument("--pub-releases", type=Path, action="append",
                        help="External approved pub.dev names, versions and SHA-256 digests")
    parser.add_argument("--pub-archives", type=Path, action="append",
                        help="External directory of approved public .tar.gz archives for Dart Pub")
    parser.add_argument("--pub-dart", type=Path, action="append",
                        help="Absolute path to the trusted Dart SDK executable for offline resolution")
    parser.add_argument("--yarn-releases", type=Path, action="append",
                        help="External approved npm versions and SHA-256 digests for a Yarn Classic patch")
    parser.add_argument("--yarn-archives", type=Path, action="append",
                        help="External directory of approved public npm .tgz archives")
    parser.add_argument("--yarn-node", type=Path, action="append",
                        help="Absolute path to trusted Node 22 or 24 for offline Yarn resolution")
    parser.add_argument("--yarn-cli", type=Path, action="append",
                        help="Absolute path to the trusted Yarn Classic 1.22.22 lib/cli.js")
    parser.add_argument("--maven-repo", type=Path, help="Absolute path to a separate local Maven repository")
    parser.add_argument("--maven-releases", type=Path, help="Absolute path to trusted POM and JAR SHA-256 records")
    npm = parser.add_mutually_exclusive_group()
    npm.add_argument("--npm-releases", type=Path, help="Local npm version metadata for v3 leaf updates")
    npm.add_argument("--allow-npm", action="store_true", help="Send npm names and versions to registry.npmjs.org")
    cargo = parser.add_mutually_exclusive_group()
    cargo.add_argument("--cargo-releases", type=Path, help="Local JSON array of crates.io sparse index records")
    cargo.add_argument("--allow-cargo", action="store_true", help="Send crate names to index.crates.io")
    parser.add_argument("--search-alternatives", action="store_true",
                        help="Look up alternative releases and npm parents at explicitly enabled registries")
    delivery = parser.add_mutually_exclusive_group()
    delivery.add_argument("--apply", action="store_true", help="Write eligible updates in a disposable trusted checkout")
    delivery.add_argument("--github-draft", action="store_true",
                          help="Create or update a verified draft PR from a trusted scheduled or manual Actions run")
    parser.add_argument("--verify-image", help="Run before and after checks in a local Linux Docker image pinned by digest")
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--verify-python", choices=("unittest", "pytest"),
                          help="Run built-in checks in a local Python 3.11 Docker image for root requirements.txt")
    profiles.add_argument("--verify-node", action="store_true",
                          help="Run node:test in a local Node 24 Docker image for a root npm v3 or pnpm v9 lock")
    profiles.add_argument("--verify-go", action="store_true",
                          help="Run go test in a pinned offline Docker image with local inputs or --allow-go")
    parser.add_argument("--download-npm-archives", action="store_true",
                        help="Allow verified downloads from registry.npmjs.org including the CLI for pnpm checks")
    wheels = parser.add_mutually_exclusive_group()
    wheels.add_argument("--wheelhouse", type=Path, help="Local directory of trusted universal Python wheels")
    wheels.add_argument("--download-wheels", action="store_true",
                        help="Allow verified downloads from files.pythonhosted.org for built-in Python checks")
    parser.add_argument("--verify-timeout", type=int, default=300, help="Seconds per check, default 300")
    parser.add_argument("--mitigations", type=Path, action="append", help="Trusted mitigation records for open risks")
    parser.add_argument("--mitigation-rule", type=Path,
                        help="External reviewed rule for a single temporary JSON feature switch")
    risk.add_arguments(parser, policy=True)
    parser.add_argument("--omit-dev", action="store_true")
    parser.add_argument("--python-version")
    parser.add_argument("--target-os", help="npm operating system such as linux")
    parser.add_argument("--target-cpu", help="npm architecture such as x64")
    parser.add_argument("--node-version", action="append", help="Node version for engines constraints, e.g. 22.14.0")
    parser.add_argument("--libc", help="npm target C library such as glibc or musl")
    parser.add_argument("--reviewed-evidence", type=Path, action="append",
                        help="External absolute JSON file with reviewed targets, archives and optional test evidence")
    parser.add_argument("--reachability-dir", type=Path, action="append",
                        help="Infer entry points using an external directory with reviewed.json and archives/")
    parser.add_argument("--evidence-store", type=Path, action="append",
                        help="Select a sealed build for the specified repository and revision from an external store")
    parser.add_argument("--evidence-index-sha256", action="append",
                        help="Independently approved SHA-256 of the store's index.json")
    add_arguments(parser)
    parser.add_argument("--python-coverage", type=Path, help="External coverage.py JSON report from a trusted test run")
    parser.add_argument("--python-coverage-root", type=Path, help="External installed package tree for the same run")
    parser.add_argument("--python-reviewed-targets", type=Path, help="Trusted, version-specific Python review catalog")
    parser.add_argument("--python-migration", type=Path,
                        help="External reviewed Python rename rule and regression case. Writing requires --verify-python")
    parser.add_argument("--python-wheel-cache", type=Path, help="External wheel cache for static analysis only")
    parser.add_argument("--django-entries", action="append", metavar="URLCONF",
                        help="Join conditional Django handlers to an offline Python review")
    parser.add_argument("--flask-entries", nargs=2, action="append", metavar=("SOURCE", "APP"),
                        help="Join conditional Flask handlers to an offline Python review")
    parser.add_argument("--python-entrypoint", action="append", default=[], metavar="MODULE.FUNCTION",
                        help="Python function in each pinned requirements project, repeatable")
    parser.add_argument("--npm-reviewed-targets", type=Path, help="Trusted, version-specific JS review catalog")
    parser.add_argument("--npm-coverage", type=Path, help="One raw Node V8 coverage JSON from a trusted test run")
    parser.add_argument("--npm-coverage-root", type=Path, help="External npm project with the tested node_modules")
    parser.add_argument("--npm-entry-file", action="append", default=[], metavar="FILE",
                        help="Relative JS entry file or TypeScript entry with --npm-typescript, repeatable")
    parser.add_argument("--npm-typescript", action="append", choices=("node24-strip",),
                        help="Review first-party TypeScript under the Node 24 type-stripping profile")
    parser.add_argument("--npm-archive-cache", type=Path, help="Local verified npm archive cache. Never downloads.")
    parser.add_argument("--fail-on", choices=("never", "any", "high", "critical"), action="append",
                        help="Set one severity threshold for this scan (default: never)")
    parser.add_argument("--require-complete", action="store_true", help="Fail on coverage gaps")
    parser.add_argument("--base-root", type=Path, help="Compare another checkout using this run's advisory provider")
    parser.add_argument("--new-only", action="store_true", help="Gate new findings and fail on uncertain comparison")
    parser.add_argument("--fail-on-supply-chain", action="store_true",
                        help="Stop on npm or pnpm integrity and source changes or new npm install scripts. Requires --base-root")
    args = parser.parse_args(argv)
    if args.spring_auto and (args.spring_auto != 1 or args.spring_entry or args.jvm_entry
                             or not args.offline or not args.jvm_jars or not args.jvm_reviewed_targets):
        parser.error("Use --spring-auto once with --offline, JVM inputs and no manual entry selection")
    if args.spring_entry and (len(args.spring_entry) != 1 or not args.offline
                              or not args.jvm_jars or not args.jvm_reviewed_targets):
        parser.error("Use --spring-entry once with --offline, --jvm-jars and --jvm-reviewed-targets")
    if args.dotnet_entry and (len(args.dotnet_entry) != 1 or not args.offline
                              or not args.dotnet_il or not args.dotnet_reviewed_targets):
        parser.error("Use --dotnet-entry once with --offline, --dotnet-il and --dotnet-reviewed-targets")
    if args.jvm_entry and (len(args.jvm_entry) != 1 or not args.offline
                           or not args.jvm_jars or not args.jvm_reviewed_targets):
        parser.error("Use --jvm-entry once with --offline, --jvm-jars and --jvm-reviewed-targets")
    if args.go_http and (len(args.go_http) != 1 or not args.offline or args.go_entry
                         or not args.go_calls or not args.go_reviewed_targets):
        parser.error("Use --go-http once with offline Go review and without --go-entry")
    if args.go_entry and (len(args.go_entry) != 1 or not args.offline
                          or not args.go_calls or not args.go_reviewed_targets):
        parser.error("Use --go-entry once with --offline, --go-calls and --go-reviewed-targets")
    if args.routes and (len(args.routes) != 1 or args.routes[0][0] not in {"fastapi", "express"}):
        parser.error("Use --routes once with fastapi or express, a relative source file and an app name")
    if args.route_package:
        args.route_package = _package_selection(parser, args)
    if args.route_target:
        if not args.routes or len(args.route_target) != 1:
            parser.error("Supply --route-target once with --routes")
        args.route_target, = args.route_target
        if args.routes[0][0] == "fastapi":
            from scripts.fastapi_entries import _qualified as valid_target
        else:
            from scripts.express_paths import _valid_name as valid_target
        if not valid_target(args.route_target):
            parser.error("Use a qualified FastAPI function or an Express function for --route-target")
    if args.route_import:
        args.route_import = _route_import(parser, args)
    if args.route_via:
        from scripts.express_paths import _valid_name
        if (not (args.route_import or args.route_package) or len(args.route_via) != 1
                or not _valid_name(args.route_via[0])):
            parser.error("Use --route-via once with --route-import or --route-package and one local function name")
        if args.route_package:
            args.route_package["via"] = args.route_via[0]
        else:
            args.route_import["helper"] = args.route_via[0]
    if args.fail_on and len(args.fail_on) > 1:
        parser.error("Supply --fail-on only once")
    args.fail_on = args.fail_on[0] if args.fail_on else "never"
    if args.mitigations:
        if args.go_calls and len(args.mitigations) != 1:
            parser.error("Provide at most one --mitigations policy for a Go call review")
        args.mitigations = args.mitigations[-1]
    args.source = args.source or "vdb"
    _select_approved_build(parser, args)
    validate_arguments(parser, args)
    if args.purl_advisories:
        selected = [k for k in LOCAL_CATALOGS if getattr(args, k + "_build")]
        if not args.offline or len(selected) != 1:
            choices = " or ".join("--" + k + "-build" for k in sorted(LOCAL_CATALOGS))
            parser.error("Use --purl-advisories with --offline and exactly one approval from " + choices)
    if args.github_actions or args.actions_releases:
        allowed = {"root", "output", "source", "offline", "advisories", "fail_on", "require_complete",
                   "github_actions", "actions_releases"}
        if (not args.github_actions or len(args.actions_releases or ()) > 1
                or any(k not in allowed and v != parser.get_default(k) for k, v in vars(args).items())):
            parser.error("Use --github-actions in a dedicated read-only scan with at most one --actions-releases")
        if args.actions_releases:
            if not args.advisories and args.source != "osv":
                parser.error("Use --actions-releases with --advisories or --source osv")
            args.actions_releases, = args.actions_releases
    if args.node_version:
        if len(args.node_version) != 1 and (args.npm_typescript or args.reviewed_evidence or args.reachability_dir):
            parser.error("Supply --node-version once for a reviewed scan")
        args.node_version = args.node_version[-1]
    if args.npm_typescript:
        from scripts.node_reviewed import typescript_entry
        allowed = {"root", "output", "source", "offline", "advisories", "fail_on", "require_complete",
                   "kev", "epss", "fetch_kev", "fetch_epss", "risk_max_age_days", "fail_on_kev",
                   "npm_typescript", "npm_entry_file", "npm_archive_cache", "npm_reviewed_targets",
                   "target_os", "target_cpu", "node_version", "libc"}
        if (len(args.npm_typescript) != 1 or not args.npm_entry_file
                or not all(typescript_entry(name.removeprefix("./")) for name in args.npm_entry_file)
                or any(k not in allowed and v != parser.get_default(k) for k, v in vars(args).items())):
            parser.error("Use --npm-typescript once with explicit .ts, .cts or .mts entries in a dedicated npm review")
        args.npm_typescript = args.npm_typescript[0]
    if args.cpp_objects or args.cpp_reviewed_targets:
        if not (args.conan_graph or args.vcpkg_status):
            parser.error("Use --cpp-objects and --cpp-reviewed-targets with one Conan or vcpkg build")
        pair = ("conan_graph", "conan_build") if args.conan_graph else ("vcpkg_status", "vcpkg_build")
        _build_review(parser, args, (*pair, "cpp_objects", "cpp_reviewed_targets"))
    elif args.conan_graph or args.conan_build:
        _build_review(parser, args, ("conan_graph", "conan_build"))
    elif args.vcpkg_status or args.vcpkg_build:
        _build_review(parser, args, ("vcpkg_status", "vcpkg_build"))
    for adapter in SNAPSHOTS:
        option = adapter + "_build"
        if adapter == "zig" and (args.zig_build or args.zig_archives):
            _build_review(parser, args, ("zig_build", "zig_archives", "purl_advisories"))
        elif adapter == "shards" and args.shards_build:
            _build_review(parser, args, ("shards_build", "purl_advisories"))
        elif adapter == "luarocks" and (args.lua_sources or args.lua_reviewed_targets):
            _build_review(parser, args, ("luarocks_build", "purl_advisories", "lua_sources", "lua_reviewed_targets"))
        elif adapter in LOCAL_CATALOGS and getattr(args, option) and args.purl_advisories:
            _build_review(parser, args, (option, "purl_advisories"))
        elif adapter == "deno" and (args.deno_sources or args.deno_reviewed_targets):
            _build_review(parser, args, ("deno_build", "deno_sources", "deno_reviewed_targets"))
        elif adapter == "gleam" and (args.gleam_beams or args.gleam_reviewed_targets):
            _build_review(parser, args, ("gleam_build", "gleam_beams", "gleam_reviewed_targets"))
        elif adapter == "renv" and (args.r_sources or args.r_calls or args.r_reviewed_targets):
            _build_review(parser, args, ("renv_build", "r_sources", "r_calls", "r_reviewed_targets"))
        elif adapter == "julia" and (args.julia_sources or args.julia_calls or args.julia_reviewed_targets):
            _build_review(parser, args, ("julia_build", "julia_sources", "julia_calls", "julia_reviewed_targets"))
        elif adapter == "cabal" and (args.haskell_calls or args.haskell_reviewed_targets):
            _build_review(parser, args, ("cabal_build", "haskell_calls", "haskell_reviewed_targets"))
        elif adapter == "opam" and (args.ocaml_calls or args.ocaml_reviewed_targets):
            _build_review(parser, args, ("opam_build", "ocaml_calls", "ocaml_reviewed_targets"))
        elif getattr(args, option):
            _build_review(parser, args, (option,))
    if args.erlang_beams or args.erlang_reviewed_targets:
        _build_review(parser, args, ("rebar_build", "erlang_beams", "erlang_reviewed_targets"))
    elif args.elixir_beams or args.elixir_reviewed_targets:
        _build_review(parser, args, ("mix_build", "elixir_beams", "elixir_reviewed_targets"))
    elif args.mix_build:
        _build_review(parser, args, ("mix_build",))
    elif args.rebar_build:
        _build_review(parser, args, ("rebar_build",))
    if args.gradle_graph or args.gradle_build:
        fields = ("gradle_graph", "gradle_build")
        if args.jvm_jars or args.jvm_reviewed_targets:
            fields += ("jvm_jars", "jvm_reviewed_targets")
        _build_review(parser, args, fields)
    if args.swift_sil or args.swift_reviewed_targets:
        _build_review(parser, args, ("swift_deps", "swift_build", "swift_sil", "swift_reviewed_targets"))
    elif args.swift_deps or args.swift_build:
        _build_review(parser, args, ("swift_deps", "swift_build"))
    if args.dart_calls or args.dart_sources or args.dart_reviewed_targets:
        _build_review(parser, args, ("pub_deps", "pub_build", "dart_calls", "dart_sources", "dart_reviewed_targets"))
    elif args.pub_deps or args.pub_build:
        _build_review(parser, args, ("pub_deps", "pub_build"))
    if args.rust_reviewed_targets or args.rust_sources:
        _build_review(parser, args, ("cargo_metadata", "cargo_build", "rust_reviewed_targets", "rust_sources"))
    elif args.cargo_metadata or args.cargo_build:
        _build_review(parser, args, ("cargo_metadata", "cargo_build"))
    for name, option, _, _ in _BUILD_REVIEWS:
        if name in {"dart", "swift", "erlang", "elixir", "gleam", "deno", "lua", "r",
                    "julia", "haskell", "ocaml", "cpp"} or (
                name == "jvm" and args.gradle_graph):
            continue
        catalog = name + "_reviewed_targets"
        if getattr(args, option) or getattr(args, catalog):
            _build_review(parser, args, (option, catalog))
    for language in ("Rust", "PHP", "Ruby", "Deno"):
        if getattr(args, language.lower() + "_reviewed_targets"):
            extra = "node" if language == "Deno" else language.lower()
            grammars = ("javascript", "typescript") if extra == "node" else (extra,)
            from importlib import import_module
            try:
                import_module("tree_sitter")
                for grammar in grammars:
                    import_module("tree_sitter_" + grammar)
            except ImportError:
                parser.error(f"{language} source review requires the depreach[{extra}] extra")
    if args.verify_go:
        from scripts.isolated_tests import GO_IMAGE
        if not (args.go_proxy and args.go_releases) and not args.allow_go:
            parser.error("--verify-go needs --go-proxy and --go-releases, or --allow-go")
        if args.verify_image is not None and args.verify_image != GO_IMAGE:
            parser.error("--verify-go requires the exact built-in Go image")
        args.verify_image = GO_IMAGE
    if args.reviewed_evidence or args.reachability_dir:
        _configure_evidence(parser, args)
    if args.npm_typescript:
        from scripts.node_reviewed import typescript_version
        if args.node_version is not None and not typescript_version(args.node_version):
            parser.error("The node24-strip profile requires Node 24")
    if args.autofix_profile:
        _validate_autofix_profile(parser, args)
    if args.scan_directory is not None:
        _validate_scan_directory(parser, args)
    if args.maven_repo or args.maven_releases:
        from scripts import maven_fix
        maven_fix.validate(parser, args)
    if args.nuget_feed or args.nuget_releases:
        from scripts import nuget_fix
        nuget_fix.validate(parser, args)
    if args.composer_releases or args.composer_archives or args.composer_php or args.composer_phar:
        from scripts import composer_fix
        composer_fix.validate(parser, args)
    if args.gem_releases or args.gem_archives or args.gem_ruby:
        from scripts import gem_fix
        gem_fix.validate(parser, args)
    if args.pub_releases or args.pub_archives or args.pub_dart:
        from scripts import pub_fix
        pub_fix.validate(parser, args)
    if args.yarn_releases or args.yarn_archives or args.yarn_node or args.yarn_cli:
        from scripts import yarn_fix
        yarn_fix.validate(parser, args)
    risk.validate(parser, args)
    args.uv_resolver = _uv_options(parser, args)
    if args.go_proxy or args.go_releases or args.allow_go:
        from scripts import go_fix
        if args.output is None:
            args.output = Path.cwd() / ".depreach-ci" / uuid.uuid4().hex
        go_fix.validate(parser, args)
    if args.mitigation_rule:
        if not args.mitigations:
            parser.error("--mitigation-rule requires a trusted --mitigations policy")
        if (args.github_draft or args.base_root or args.verify_python or args.verify_node or args.omit_dev
                or args.python_migration or args.releases or args.allow_pypi or args.npm_releases
                or args.allow_npm or args.cargo_releases or args.allow_cargo):
            parser.error("Use a dedicated full project scan and custom checker for a temporary control")
        if args.apply and not args.verify_image:
            parser.error("Applying a temporary control requires --verify-image")
    if args.python_migration:
        if args.github_draft or args.verify_node or (args.verify_image and not args.verify_python):
            parser.error("--python-migration supports local preview or built-in Python checks only")
        if args.apply and not args.verify_python:
            parser.error("Applying a --python-migration requires --verify-python")
        if not (args.releases or args.allow_pypi):
            parser.error("--python-migration requires --releases or --allow-pypi")
    if args.python_version is None:
        args.python_version = "3.11" if args.verify_python else platform.python_version()
    if args.verify_python:
        from scripts.isolated_tests import PYTHON_IMAGE
        args.verify_image = args.verify_image or PYTHON_IMAGE
        if not (args.releases or args.allow_pypi) or not (args.wheelhouse or args.download_wheels):
            parser.error("--verify-python requires PyPI metadata and either --wheelhouse or --download-wheels")
        if not re.fullmatch(r"3\.11(?:\.[0-9]{1,3})?", args.python_version):
            parser.error("Built-in Python verification requires Python 3.11")
        if args.download_wheels and not args.allow_pypi:
            parser.error("--download-wheels requires --allow-pypi")
        if args.wheelhouse and args.wheelhouse.resolve().is_relative_to(args.root.resolve()):
            parser.error("Keep the wheelhouse outside the application checkout")
    elif args.wheelhouse or args.download_wheels:
        parser.error("--wheelhouse and --download-wheels require --verify-python")
    if args.verify_node:
        from scripts.isolated_tests import NODE_IMAGE, NODE_VERSION
        args.verify_image = args.verify_image or NODE_IMAGE
        if not (args.npm_releases or args.allow_npm) or bool(args.npm_archive_cache) == args.download_npm_archives:
            parser.error("--verify-node requires npm metadata and either --npm-archive-cache or --download-npm-archives")
        if args.download_npm_archives and not args.allow_npm:
            parser.error("--download-npm-archives requires --allow-npm")
        if args.npm_archive_cache and args.npm_archive_cache.resolve().is_relative_to(args.root.resolve()):
            parser.error("Keep the npm archive cache outside the application checkout")
        if args.omit_dev:
            parser.error("Built-in Node verification requires development dependencies")
        for field, value in (("node_version", NODE_VERSION), ("target_os", "linux"),
                             ("target_cpu", "x64"), ("libc", "glibc")):
            if getattr(args, field) not in (None, value):
                parser.error(f"Built-in Node verification requires --{field.replace('_', '-')} {value}")
            setattr(args, field, value)
    elif args.download_npm_archives:
        parser.error("--download-npm-archives requires --verify-node")
    if args.search_alternatives and not (args.allow_pypi or args.allow_npm):
        parser.error("--search-alternatives requires --allow-pypi or --allow-npm")
    args.candidate_search = CandidateSearch() if args.search_alternatives else None
    py_review = (args.python_reviewed_targets, args.python_entrypoint, args.python_wheel_cache)
    if args.django_entries and (not args.offline or not all(py_review) or len(args.django_entries) != 1):
        parser.error("--django-entries requires one selection and an offline Python review")
    if args.flask_entries and (not args.offline or not all(py_review) or len(args.flask_entries) != 1):
        parser.error("--flask-entries requires one selection and an offline Python review")
    if args.python_coverage or args.python_coverage_root:
        if not (args.python_coverage and args.python_coverage_root and all(py_review)):
            parser.error("--python-coverage and --python-coverage-root require a complete Python reviewed-target setup")
        if args.apply or args.verify_image or args.github_draft or args.base_root or args.project_directory:
            parser.error("Use --python-coverage in a dedicated read-only scan of one revision")
    if any(py_review):
        if not all(py_review):
            parser.error("Provide --python-reviewed-targets, --python-entrypoint and --python-wheel-cache together")
        from scripts.python_reviewed import validate_entries
        try:
            args.python_entrypoint = validate_entries(args.python_entrypoint)
        except ValueError as exc:
            parser.error(str(exc))
    review = (args.npm_reviewed_targets, args.npm_entry_file, args.npm_archive_cache)
    if args.npm_coverage or args.npm_coverage_root:
        if not (args.npm_coverage and args.npm_coverage_root and all(review)):
            parser.error("--npm-coverage and --npm-coverage-root require a complete npm reviewed-target setup")
        if (args.apply or args.verify_image or args.github_draft or args.base_root or args.project_directory
                or args.python_coverage or args.python_coverage_root):
            parser.error("Use --npm-coverage in a dedicated read-only scan of one revision")
    if any(review[:2]) or args.npm_archive_cache and not args.verify_node:
        if not all(review):
            parser.error("Provide --npm-reviewed-targets, --npm-entry-file and --npm-archive-cache together")
        from scripts.node_entrypoints import validate_entry_files
        try:
            args.npm_entry_file = validate_entry_files(args.npm_entry_file)
        except ValueError as exc:
            parser.error(str(exc))
    if args.offline and (args.source == "osv" or args.allow_pypi or args.allow_npm):
        parser.error("--offline cannot contact OSV, npm or PyPI")
    if args.offline and args.allow_cargo:
        parser.error("--offline is incompatible with --allow-cargo")
    if (args.cargo_releases or args.allow_cargo) and (args.verify_python or args.verify_node):
        parser.error("Use a dedicated --verify-image for Cargo checks")
    if args.github_draft and (not args.verify_image or args.offline or args.omit_dev or args.base_root):
        parser.error("--github-draft requires --verify-image and a full online default-branch scan")
    if args.project_directory is not None:
        _select_component(parser, args)
    elif args.scan_directory is not None:
        args.project_directory = args.scan_directory
        _scope_root(parser, args)
    if (args.apply or args.verify_image) and not (args.go_proxy or args.allow_go or args.nuget_feed or args.maven_repo
                                                 or args.composer_releases or args.gem_releases or args.pub_releases
                                                 or args.yarn_releases or args.mitigation_rule
                                                 or args.releases or args.allow_pypi or args.npm_releases
                                                 or args.allow_npm or args.cargo_releases or args.allow_cargo):
        parser.error("Applying or testing proposals requires an explicitly enabled registry or release snapshot")
    if not 1 <= args.verify_timeout <= 3600:
        parser.error("Expected --verify-timeout between 1 and 3600")
    if args.new_only and not args.base_root:
        parser.error("--new-only requires --base-root")
    if args.fail_on_supply_chain and not args.base_root:
        parser.error("--fail-on-supply-chain requires --base-root")
    if args.base_root:
        base, head = args.base_root.resolve(), args.root.resolve()
        if head.is_relative_to(base):
            parser.error("The base checkout must not contain the scanned checkout")
    if not re.fullmatch(r"[1-9]\.[0-9]{1,2}(?:\.[0-9]{1,3})?", args.python_version):
        parser.error("Expected a numeric Python version")
    try:
        root = args.root.absolute()
        output = (args.output or (Path.cwd() / ".depreach-ci" / uuid.uuid4().hex)).absolute()
        check_path(output, allow_missing=True)
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        if args.allow_go:
            from tempfile import TemporaryDirectory
            with TemporaryDirectory(prefix="depreach-modules-") as directory:
                work = Path(directory).absolute()
                check_path(work)
                if any(work.resolve().is_relative_to(p.resolve()) for p in (root, output)):
                    raise ValueError("Go downloads require an external temporary directory")
                args.download_directory = work
                return _run(args, root, output)
        if candidate_request is not None:
            return _run(args, root, output, candidate_request=candidate_request)
        return _run(args, root, output)
    except (ValueError, OSError) as exc:
        if candidate_request is not None:
            return None
        print(f"DepReach could not write a new CI artifact directory ({type(exc).__name__})", file=sys.stderr)
        return 4


if __name__ == "__main__":
    sys.exit(main())
