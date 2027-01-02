"""Local npm call diagnostics. Package hints do not establish reachability."""
from hashlib import sha256
from pathlib import Path
import json
import os
import stat

from scripts import auto_evidence, discovery
from scripts.build_calls import require

from scripts import auto_links, auto_node, npm_inventory


def _file(file, raw, budget=auto_node._LIMIT, *, detect_commonjs=False):
    gaps = set()
    imports = []
    categories = dict(builtin=0, excluded=0, alternate=0)
    calls = []
    try:
        for call in auto_node._calls(file, raw, gaps, imports=imports, detect_commonjs=detect_commonjs,
                                     categories=categories):
            if len(calls) >= budget:
                gaps.add("node_call_limit")
                break
            calls.append(call)
    except (RuntimeError, ImportError):
        gaps.add("node_parser_unavailable")
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
        gaps.add("node_source_invalid")
    parsed = not gaps.intersection({"node_parser_unavailable", "node_source_invalid", "node_syntax_limit",
                                    "node_binding_ambiguous"})
    if not parsed:
        calls.clear()
        imports.clear()
    if not detect_commonjs and Path(file).suffix not in {".cjs", ".mjs"}:
        gaps.add("module_format_unverified")
    names = {name for name in imports if name}
    calls = [call for call in calls if call["package"] in names]
    return dict(import_categories=categories, parsed=parsed, source_sha256=sha256(raw).hexdigest(), verified_imports=len(imports) - imports.count(None),
                unresolved_imports=imports.count(None), import_names=names, calls=calls, direct=0, parent_only=0,
                reviewed_targets=0, runtime_proven=False, gaps=sorted(gaps))


def _observations(files, *, commonjs=False):
    remaining = auto_node._LIMIT
    records = {}
    for file in auto_node.source_order(files):
        parser_name = file + ".cjs" if commonjs is True and file.endswith(".js") else file
        records[file] = _file(parser_name, files[file], remaining,
                              detect_commonjs=commonjs == "auto" and file.endswith(".js"))
        remaining -= len(records[file]["calls"])
    return records


def _routes(project, bom, rows, gaps):
    index = auto_links.prepare(bom, project)
    if not isinstance(index, auto_links._Index):
        gaps.add("inventory_unresolved")
        return {}
    routes = {}
    remaining = 100_000
    for row in rows:
        remaining -= len(row["component_refs"])
        require(remaining >= 0)
        for ref, path in zip(row["component_refs"], row["installation_paths"], strict=True):
            name = auto_links._npm_name(index, row, ref, path)
            if not name:
                gaps.add("resolution_ambiguous")
                continue
            if any(step["name"] != step["declared_name"] or step["alternate_parents"]
                   or step["omitted_parent_count"] for step in path["steps"]):
                gaps.add("resolution_ambiguous")
                continue
            root = "npm-instance:" + path["steps"][0]["to"]
            routes.setdefault(name, {}).setdefault(root, set()).add(ref)
    return routes


def _join(files, project, bom, rows, *, configs=None, commonjs=False):
    gaps = set()
    routes = _routes(project, bom, rows, gaps)
    locations = {c["bom-ref"].removeprefix("npm-instance:") for c in bom["components"]}
    components = {c["bom-ref"]: c for c in bom["components"]}
    records = _observations(files, commonjs=commonjs)
    for file, record in records.items():
        applicable = {k: v for k, v in (configs or {}).items() if file.startswith(k[:k.rfind("/") + 1])}
        calls = record.pop("calls")
        record["call_sites"] = len(calls)
        if applicable:
            # Unknown or inherited resolution settings must not grant import credit.
            calls = []
            record["unresolved_imports"] += record["verified_imports"]
            record["verified_imports"] = 0
            record["gaps"] = sorted(set(record["gaps"]) | {"custom_resolution_unchecked"})
        names = record.pop("import_names")
        known = {}
        if not applicable and project["completeness"] == "complete":
            for name in names:
                location = npm_inventory._resolve(Path(file).parent.as_posix(), name, locations)
                ref = "npm-instance:" + location if location else None
                if (ref in components and name != bom["metadata"]["component"]["name"]
                        and name == auto_links._package_name(components[ref])):
                    known[name] = ref
        record["lock_bindings"] = len(known)
        record["needs_scope"] = len(names) - len(known)
        if record["needs_scope"] and not applicable:
            record["gaps"] = sorted(set(record["gaps"]) | {"binding_scope_missing"})
        hits, parents, subpaths = set(), set(), set()
        for call in calls:
            name = call["package"]
            targets = routes.get(name)
            if targets:
                root = known.get(name)
                if root and set(targets) == {root}:
                    if call["symbol"].startswith(name + "/"):
                        subpaths.add(root)
                    if root in targets[root]:
                        hits.add(root)
                    parents.update(targets[root] - {root})
                else:
                    record["gaps"] = sorted(set(record["gaps"]) | {"resolution_ambiguous"})
        record["subpath_bindings"] = len(subpaths)
        record["parent_only"] = len(parents)
        record["downstream_refs"] = sorted(parents)
        record["direct"] = len(hits)
        record["direct_refs"] = sorted(hits)
        gaps.update(record["gaps"])
    return records, sorted(gaps)


_GUIDE = {
    "node_source_invalid": "Check the source syntax and encoding.",
    "node_syntax_limit": "Review the oversized syntax tree separately.",
    "node_call_limit": "Inspect omitted calls separately within a smaller project.",
    "node_dynamic_import": "Check dynamic module selection manually.",
    "node_call_unresolved": "Check the binding and any reassignment.",
    "node_binding_ambiguous": "Inspect shadowing and dynamic scope.",
    "node_parser_unavailable": "Install the node extra in the scanner environment.",
    "node_projection_unsupported": "Check the TypeScript projection.",
    "module_format_unverified": "Select an explicit .cjs or .mjs module.",
    "custom_resolution_unchecked": "Verify local resolver configuration.",
    "inventory_unresolved": "Review inventory gaps and regenerate the report.",
    "resolution_ambiguous": "Verify the lock path and alternate parents.",
    "nested_project_skipped": "Scan nested projects separately.",
    "source_limit": "Review omitted files in a smaller capture.",
    "review_source_mismatch": "Match reviewed entry bytes to the report.",
    "profile_unavailable": "Enable the matching automatic capture profile before starting the process.",
    "binding_scope_missing": "Verify the package declaration and the nearest enclosing lock.",
    "wrapper_unresolved": "Check the explicit local import and wrapper binding.",
    "inputs_changed": "Check the approved checkout and pinned report.",
    "no_application_sources": "Select a service containing application modules.",
}


def render(result):
    lines = ["Local npm observations. Runtime and exploitability unproven."]
    if "profile" in result:
        lines.append("Profile " + result["profile"])
    for key, value in result.get("counts", {}).items():
        lines.append(f"{key} = {value}")
    if result.get("selection_reason"):
        lines.append("Selection - " + result["selection_reason"])
    for kind, count in result.get("import_categories", {}).items():
        lines.append(f"Imports {kind} = {count}")
    for step in result.get("wrapper_chain", []):
        lines.append(f"{step['kind']} {step['file_id'][:16]} line {step['line']}")
    if result.get("wrapper_chain"):
        lines.append("Verify the exported package function against a reviewed advisory target.")
    for stage, measure in result.get("progress", {}).items():
        lines.append(f"{stage} {measure['observed']}/{measure['total']} {measure['unit']}")
    for reason, group in sorted(result.get("groups", {}).items()):
        lines.append(f"{reason} = {group['count']} (example {group['example'][:16]})")
    for step in result.get("ranking", {}).get("next_steps", []):
        lines.append("Next - " + step)
    for gap in result["gaps"]:
        if gap in _GUIDE:
            lines.append(f"{gap} - {_GUIDE[gap]}")
        else:
            lines.append("Unknown gap - verify the approved inputs.")
    return "\n".join(lines)


def _automatic_digest(files, configs):
    hashes = {name: sha256(raw).hexdigest() for name, raw in (files | configs).items()}
    return sha256(json.dumps([hashes, []], sort_keys=True).encode()).hexdigest()


def _capture(root, profile="default", *, omitted=None):
    if profile == "expanded" and getattr(auto_evidence, "_PROFILE", None) == "expanded":
        files, reasons, _, configs = auto_evidence._capture(root, auto_evidence._JS)
        return files, configs, 0, set(reasons), _automatic_digest(files, configs)
    limit = 512 if profile == "expanded" else 128
    pending = [root]
    files, configs, gaps = [], {}, set()
    visited = size = skipped = 0
    while pending:
        folder = pending.pop()
        discovery.check_path(folder)
        entries = []
        with os.scandir(folder) as listing:
            for entry in listing:
                visited += 1
                require(visited <= auto_evidence._MAX_ENTRIES)
                entries.append(entry)
        if folder != root and any(e.name.casefold().rstrip(". ") in discovery.NPM | {
                "package.json", "pnpm-lock.yaml", "yarn.lock"} for e in entries):
            gaps.add("nested_project_skipped")
            continue
        for entry in sorted(entries, key=lambda e: e.name):
            if entry.name in discovery.EXCLUDED:
                continue
            path = folder / entry.name
            rel = path.relative_to(root)
            info = entry.stat(follow_symlinks=False)
            require(not discovery.redirected(info) and len(rel.parts) <= 24 and len(str(rel)) <= 512)
            if entry.name.casefold() in {"tsconfig.json", "jsconfig.json"}:
                size += info.st_size
                require(size <= auto_evidence._MAX_TOTAL and len(configs) < limit)
                configs[rel.as_posix()] = auto_evidence._read(path, auto_evidence._MAX_SOURCE)
            elif stat.S_ISDIR(info.st_mode):
                pending.append(path)
            elif path.suffix in auto_evidence._JS:
                files.append((info.st_size, rel.as_posix()))
    selected = {}
    for length, name in sorted(files):
        if (len(selected) + len(configs) >= limit or length > auto_evidence._MAX_SOURCE
                or size + length > auto_evidence._MAX_TOTAL):
            if omitted is not None and len(omitted) < 128:
                omitted.append(dict(file_id=sha256(name.encode()).hexdigest(), first_loss="capture"))
            skipped += 1
            gaps.add("source_limit")
            continue
        selected[name] = auto_evidence._read(root / name, length)
        require(len(selected[name]) == length)
        size += length
    if not selected:
        gaps.add("no_application_sources")
    hashes = {k: sha256(v).hexdigest() for k, v in (selected | configs).items()}
    digest = sha256(json.dumps([hashes, files, sorted(gaps)], sort_keys=True).encode()).hexdigest()
    if profile == "expanded":
        require(not skipped)
        digest = _automatic_digest(selected, configs)
    return selected, configs, skipped, gaps, digest


def _reviewed(records, rows, gaps, selected=None):
    targets = set()
    for row in rows:
        for witness in row.get("reviewed_static_evidence", {}).get("witnesses", []):
            if selected and selected != witness["component_ref"]:
                continue
            steps = witness["steps"]
            if any(node["relative_file"] not in records or
                   records[node["relative_file"]]["source_sha256"] != node["module_source_sha256"]
                   for step in steps for node in (step["caller"], step["target"]) if not node["instance"]):
                gaps.add("review_source_mismatch")
                continue
            targets.add((witness["entry"], witness["component_ref"], steps[-1]["target"]["symbol"]))
    for file, _, _ in targets:
        records[file]["reviewed_targets"] += 1


def _progress(counts, rows, records):
    copies = {ref for row in rows for ref in row["component_refs"]}
    called = {ref for item in records.values() for ref in item["direct_refs"]}
    targets = {(w["entry"], w["component_ref"], w["steps"][-1]["target"]["symbol"])
               for row in rows for w in row.get("reviewed_static_evidence", {}).get("witnesses", [])
               if w["component_ref"] in copies}
    return dict(capture=dict(observed=counts["captured"], total=counts["discovered"], unit="files"),
                parse=dict(observed=counts["parsed"], total=counts["captured"], unit="modules"),
                attribution=dict(observed=len(called), total=len(copies), unit="affected installations"),
                verified=dict(observed=counts["reviewed_targets"], total=len(targets), unit="saved targets"))


def _rank(rows, records, gaps):
    affected = {ref for row in rows for ref in row["component_refs"]}
    direct = {ref for item in records.values() for ref in item["direct_refs"]}
    parents = {ref for item in records.values() for ref in item["downstream_refs"]}
    missing = affected - direct
    steps = []
    if missing:
        for reason in ("inventory_unresolved", "resolution_ambiguous", "binding_scope_missing",
                       "custom_resolution_unchecked", "nested_project_skipped", "source_limit",
                       "node_parser_unavailable", "node_syntax_limit", "node_call_limit",
                       "node_call_unresolved", "module_format_unverified"):
            if reason in gaps:
                steps.append(_GUIDE[reason])
        if missing & parents:
            steps.append("Review the parent call against the downstream package target.")
        steps.append("Supply a reviewed entry, exact archive and advisory target.")
    return dict(without_direct_hint=len(missing), parent_only=len(missing & parents), next_steps=steps[:3])


def _edge_gap(bom, selected):
    parents = {}
    for edge in bom["dependencies"]:
        for ref in edge["dependsOn"]:
            parents.setdefault(ref, set()).add(edge["ref"])
    node, seen = selected, set()
    for distance in range(128):
        if node == "npm-instance:root":
            return None
        candidates = parents.get(node, set())
        if not candidates:
            return dict(reason="missing_incoming_edge", hops_from_copy=distance,
                        component_id=sha256(node.encode()).hexdigest())
        if len(candidates) != 1 or node in seen:
            break
        seen.add(node)
        node, = candidates
    return dict(reason="unresolved_chain")


def _loss(item):
    if not item["parsed"]:
        return "parser"
    if "module_format_unverified" in item["gaps"]:
        return "format"
    if "custom_resolution_unchecked" in item["gaps"] or item["unresolved_imports"] or item["needs_scope"]:
        return "import_resolution"
    if "node_call_limit" in item["gaps"]:
        return "call_budget"
    if "node_call_unresolved" in item["gaps"]:
        return "binding"
    if not item["verified_imports"]:
        return "no_package_import"
    if not item["call_sites"]:
        return "no_static_call"
    if not item["direct"] and not item["parent_only"]:
        return "installation"
    if not item["reviewed_targets"]:
        return "target_mapping"
    return None


def diagnose(directory, pin, root, number, source_pin, *, profile="default", installation=None, entry=None):
    from scripts import fleet_sources, npm_finding_review

    root, directory = Path(root).absolute(), Path(directory).absolute()
    for path in (root, directory):
        require(".." not in path.parts and not str(path).startswith(("//", "\\\\")))
        discovery.check_path(path)
    require(1 <= number <= 9999 and profile in ("default", "expanded"))
    if profile == "expanded" and os.environ.get("DEPREACH_CALLS_PROFILE") not in (None, "expanded"):
        return dict(status="unknown", profile=profile, gaps=["profile_unavailable"])
    project, bom, rows, _ = next(data for data in npm_finding_review._load(directory, pin)
                                 if data[0]["artifacts"] == f"project-{number:04d}")
    reader = fleet_sources._Reader(directory, fleet_sources.Budget())
    summary, digest = reader(directory / "summary.json")
    require(pin == digest)
    project_id = sha256(json.dumps([pin, number, project["manifest"], project["input_sha256"]]).encode()).hexdigest()
    manifest = Path(project["manifest"]).name
    require(manifest in discovery.NPM)
    auto_evidence._verify(root / manifest, project, summary, root)
    omitted = []
    files, configs, skipped, issues, snapshot = _capture(root, profile, omitted=omitted)
    selected = None
    if installation is not None:
        selected = "npm-instance:" + installation
        require(source_pin is not None and any(selected in row["component_refs"] for row in rows))
    automatic = profile == "expanded" and getattr(auto_evidence, "_PROFILE", None) == "expanded"
    provider = "automatic" if automatic else "diagnostic"
    if source_pin is None:
        return dict(status="snapshot", profile=profile, capture_provider=provider, source_sha256=snapshot, gaps=sorted(issues))
    if snapshot != source_pin:
        require(not skipped and source_pin == _automatic_digest(files, configs))
    capture_digest = snapshot
    package_bytes = auto_evidence._read(root / "package.json", 1024 * 1024)
    require(npm_inventory.input_digest(package_bytes, auto_evidence._read(root / manifest, 32 * 1024 * 1024), {
        "omit_dev": not summary["include_dev"], "omit_optional": False,
        "target_os": summary["target_os"], "target_cpu": summary["target_cpu"],
    }) == project["input_sha256"])
    package = json.loads(package_bytes)
    records, reasons = _join(files, project, bom, rows, configs=configs, commonjs="auto" if "type" not in package else package["type"] == "commonjs")
    issues.update(reasons)
    if selected:
        rows = [dict(row, component_refs=[selected]) for row in rows if selected in row["component_refs"]]
        for item in records.values():
            for refs, count in (("direct_refs", "direct"), ("downstream_refs", "parent_only")):
                item[refs] = [selected] if selected in item[refs] else []
                item[count] = len(item[refs])
    chain = None
    if entry is not None:
        from scripts.npm_call_diagnostics_wrapper import observe
        chain = observe(entry, files, records, package.get("type", "commonjs") == "commonjs")
        if not chain:
            issues.add("wrapper_unresolved")
    locations = []
    if chain:
        first, start, last, end = chain
        for kind, file, line in (("local_call", first, start), ("package_call", last, end)):
            locations.append(dict(kind=kind, file_id=sha256(file.encode()).hexdigest(),
                                  source_sha256=records[file]["source_sha256"], line=line))
    _reviewed(records, rows, issues, selected)
    require(_capture(root, profile)[-1] == capture_digest)
    auto_evidence._verify(root / manifest, project, summary, root)
    reader.confirm()
    npm_finding_review._load(directory, pin)
    counts = dict(captured=len(files), parsed=sum(r["parsed"] for r in records.values()), skipped=skipped)
    counts.update(discovered=len(files) + skipped, examined=len(records),
                  unsupported_format=sum("module_format_unverified" in r["gaps"] for r in records.values()))
    for key in ("verified_imports", "unresolved_imports", "direct", "parent_only", "reviewed_targets"):
        counts[key] = sum(r[key] for r in records.values())
    categories = {key: sum(r["import_categories"][key] for r in records.values())
                  for key in ("builtin", "excluded", "alternate")}
    categories["unresolved"] = counts["unresolved_imports"]
    ranking = _rank(rows, records, issues)
    progress = _progress(counts, rows, records)
    result = []
    for name, item in sorted(records.items()):
        for key in ("direct_refs", "downstream_refs"):
            item[key + "_omitted"] = max(0, len(item[key]) - 8)
            item[key] = [sha256(ref.encode()).hexdigest() for ref in item[key][:8]]
        result.append(dict(item, first_loss=_loss(item), file_id=sha256(name.encode()).hexdigest()))
    if selected:
        result.sort(key=lambda r: (not r["reviewed_targets"], not r["direct"], not r["parent_only"], r["file_id"]))
    groups = {}
    for item in result:
        reason = item["first_loss"] or "reviewed"
        group = groups.setdefault(reason, dict(count=0, example=item["file_id"]))
        group["count"] += 1
    if omitted:
        groups["capture"] = dict(count=skipped, example=omitted[0]["file_id"])
    edge = None
    if selected and not counts["direct"] and not counts["parent_only"]:
        edge = _edge_gap(bom, selected)
    return dict(edge_gap=edge, status="partial" if issues else "observed", project=number, project_id=project_id,
                profile=profile, capture_provider=provider, gaps=sorted(issues), counts=counts, files=result[:128],
                installation_id=sha256(selected.encode()).hexdigest() if selected else None,
                files_unlisted=max(0, len(result) - 128),
                import_categories=categories, wrapper_observed=bool(chain), wrapper_chain=locations, progress=progress, groups=groups, ranking=ranking, omitted=omitted, omitted_unlisted=skipped - len(omitted),
                source_sha256=source_pin, summary_sha256=pin, runtime_proven=False,
                selection_reason=(edge["reason"] if edge else "no_matching_source_call" if selected and not counts["direct"]
                                  and not counts["parent_only"] else None))


def _operator_summary(report):
    keys = ("status", "gaps", "summary_sha256", "source_sha256", "profile", "capture_provider",
            "project_id", "installation_id", "selection_reason", "counts", "progress", "ranking", "runtime_proven")
    digest = sha256(json.dumps(report, sort_keys=True).encode("ascii")).hexdigest()
    return dict({key: report[key] for key in keys}, diagnostics_sha256=digest)


def _remaining(args, summary, project, rows, ref):
    """Count only positive matches for the same advisory and exact package version."""
    from scripts import fleet_sources, npm_finding_review

    root = Path(args.after).absolute()
    require(".." not in root.parts and not str(root).startswith(("//", "\\\\")))
    discovery.check_path(root)
    reader = fleet_sources._Reader(root, fleet_sources.Budget())
    current, pin = reader(root / "summary.json")
    require(pin == args.after_sha256 and current.get("project_directory") == summary.get("project_directory"))
    require(all(current[k] == summary[k] for k in ("include_dev", "target_os", "target_cpu", "node_version",
                                                   "libc", "excluded_directories")))
    original, = [r for r in rows if r["manifest"] == project["manifest"] and r["cve"] == args.advisory
                 and ref in r["component_refs"]]
    projects = npm_finding_review._load(root, pin)
    matches = {(p["manifest"], copy) for p, _, findings, _ in projects for r in findings
               if r["purl"] == original["purl"] and r["cve"] == original["cve"] for copy in r["component_refs"]}
    reader.confirm()
    if (project["manifest"], ref) in matches:
        return len(matches)
    return None


def _html(args, report):
    from scripts import ci_html, fleet_sources

    directory = Path(args.report).absolute()
    target = Path(args.html_dir if args.html_dir is not None else args.html).absolute()
    path = target / "index.html" if args.html_dir is not None else target
    require(report["status"] in ("partial", "observed") and path.suffix == ".html")
    require(not str(target).startswith(("//", "\\\\")))
    discovery.check_path(target.parent)
    require(".." not in path.parts and not path.is_relative_to(Path(args.root).absolute())
            and not path.is_relative_to(directory))
    reader = fleet_sources._Reader(directory, fleet_sources.Budget())
    summary, digest = reader(directory / "summary.json")
    rows, checksum = reader(directory / "findings.json")
    require(digest == report["summary_sha256"] and checksum == summary["findings_sha256"])
    project, = [p for p in summary["projects"] if p["artifacts"] == f'project-{args.project:04d}']
    context = dict(report, manifest=project["manifest"], component_ref="npm-instance:" + (args.installation or ""))
    if args.after:
        require(not path.is_relative_to(Path(args.after).absolute()))
        context["remaining"] = _remaining(args, summary, project, rows, context["component_ref"])
        context["after_sha256"] = args.after_sha256
    confirm = None
    if args.revision:
        from scripts import sca_brief

        _, confirm, brief, _ = sca_brief._comparison_run(
            directory, args.revision, args.brief_sha256, fleet_sources.Budget())
        require(brief["summary_sha256"] == digest)
        record, = [p for p in brief["application_calls"]["projects"] if p["project_index"] == args.project]
        require(record["manifest"] == project["manifest"] and record["input_sha256"] == project["input_sha256"]
                and record["snapshot_sha256"] == report["source_sha256"] and not report["counts"]["skipped"])
        context["workflow_revision"] = args.revision
    assets = {}
    for item in summary["projects"]:
        for name, key in (("open-risks.json", "open_risks_sha256"), ("proposal.json", "proposal_sha256")):
            if key in item:
                value, digest = reader(directory / item["artifacts"] / name)
                require(digest == item[key])
                assets[item["artifacts"], name] = value
    page = ci_html.write_report(directory, summary, rows, npm=context, assets=assets)
    reader.confirm()
    if confirm:
        confirm()
    if args.html_dir is not None:
        target.mkdir()
        discovery.check_path(target)
    with path.open("xb") as stream:
        stream.write(page)


def main(argv=None):
    import argparse

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise ValueError

    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("report")
    parser.add_argument("--summary-sha256", required=True)
    parser.add_argument("--profile", choices=("default", "expanded"), default="default")
    parser.add_argument("--entry")
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--html-dir", help="Create a new directory containing only index.html")
    destination.add_argument("--html", help="New standalone HTML path outside the report and source trees")
    parser.add_argument("--installation")
    parser.add_argument("--revision")
    parser.add_argument("--brief-sha256")
    parser.add_argument("--after")
    parser.add_argument("--after-sha256")
    parser.add_argument("--advisory")
    parser.add_argument("--root", required=True)
    parser.add_argument("--project", type=int, default=1)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--snapshot", action="store_true")
    mode.add_argument("--source-sha256")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--operator-summary", action="store_true")
    try:
        args = parser.parse_args(argv)
        if args.revision is not None or args.brief_sha256 is not None:
            require(args.revision and args.brief_sha256 and (args.html or args.html_dir))
        if any(v is not None for v in (args.after, args.after_sha256, args.advisory)):
            require(all((args.after, args.after_sha256, args.advisory, args.installation, args.html or args.html_dir)))
    except ValueError:
        print("Invalid arguments. See --help.")
        return 2
    try:
        report = diagnose(args.report, args.summary_sha256, args.root, args.project, args.source_sha256,
                          profile=args.profile, installation=args.installation, entry=args.entry)
        require(len(json.dumps(report)) <= 256000)
        if args.html is not None or args.html_dir is not None:
            _html(args, report)
        if args.operator_summary and report["status"] != "unknown":
            require(args.source_sha256 is not None)
            report = _operator_summary(report)
    except (ValueError, LookupError, TypeError, AttributeError, OSError, RecursionError, OverflowError,
            StopIteration, auto_evidence._Gap):
        report = dict(status="unknown", gaps=["inputs_changed"])
    if args.json or args.operator_summary:
        print(json.dumps(report, sort_keys=True))
    elif report["status"] == "snapshot":
        print(report["source_sha256"])
    else:
        print(render(report))
    return 4 if report["status"] == "unknown" else 0


if __name__ == "__main__":
    raise SystemExit(main())
