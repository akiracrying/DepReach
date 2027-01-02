"""Inspect a trusted saved CI summary without loading application code."""
import json
import re

from packageurl import PackageURL

from scripts import build_calls
from scripts.build_calls import require
from scripts.ci_data import _unique
from scripts.ci_diff import fingerprint
from scripts.python_reviewed import _symbol
from scripts.spring_entry_review import _matched_source

FRAMEWORKS = ("flask", "django")


def _hash(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value))
    return value


def _path(value):
    require(type(value) is str and len(value) <= 512 and all(
        re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part) for part in value.split("/")))
    return value


def _join(project, rows, framework):
    web = project[framework + "_entries"]
    stats = project["static_evidence"]
    require(web["status"] == "conditional" and web["registration_proven"] is False
            and web["runtime_proven"] is False and web["is_reachable"] is None)
    row, = [r for r in rows if r["fingerprint"] == web["finding_fingerprint"]]
    evidence = row["reviewed_static_evidence"]
    witness, = evidence["witnesses"]
    pkg = PackageURL.from_string(row["purl"])
    require(row["fingerprint"] == fingerprint(row) and _matched_source(row, web["advisory"])
            and pkg.type == "pypi" and pkg.version == row["installed_version"]
            and row["component_refs"] == [f"python:{pkg.name}@{pkg.version}"]
            and row["component_refs"] == [web["component_ref"]]
            and evidence["status"] == "reviewed_static_path" and evidence["runtime_proven"] is False
            and all(web[k] == witness[k] for k in ("component_ref", "wheel_sha256", "purl", "advisory"))
            and row["purl"] == web["purl"] and web["purl"] in project["packages"]
            and stats["inventory_sha256"] == evidence["inventory_sha256"] == web["inventory_sha256"] == project["input_sha256"]
            and stats["input_sha256"] == evidence["input_sha256"] == web["input_sha256"]
            and stats["catalog_sha256"] == evidence["catalog_sha256"] and witness["entry"] in stats["entries"])
    steps = witness["steps"]
    require(1 <= len(steps) <= 128 and steps[0]["caller"]["symbol"] == witness["entry"]
            and steps[-1]["target"]["symbol"] == web["target"] and steps[-1]["target"]["purl"] == row["purl"]
            and all(a["target"] == b["caller"] for a, b in zip(steps, steps[1:])))
    require(1 <= len(web["entries"]) <= 128)
    require(all(_symbol(step["target"]["symbol"]) for step in steps)
            and type(witness["definition_line"]) is int and witness["definition_line"] > 0)
    require(all(step["target"]["purl"] is None or step["target"]["purl"] in project["packages"]
                for step in steps))
    final = steps[-1]["target"]
    result = []
    for handler in web["entries"]:
        if framework == "django":
            _hash(web["sources"][_path(handler["urlconf"])])
            if handler["verb"] != "UNSPECIFIED":
                require(handler["verb"] in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
                        and handler["function"].endswith("." + handler["verb"].lower()))
            if "root_urlconf" in handler or "include_line" in handler:
                _hash(web["sources"][_path(handler["root_urlconf"])])
        review = handler["review"]
        definition = review["definition"]
        require(review["status"] == "path_found" and review["runtime_proven"] is False
                and review["handler"] == handler["function"] == review["path"][0]
                and review["target"] == witness["entry"] == review["path"][-1]
                and len(review["path"]) <= 128 and all(_symbol(s) for s in review["path"])
                and definition["source"] == steps[0]["caller"]["relative_file"]
                and definition["sha256"] == steps[0]["caller"]["module_source_sha256"]
                and handler["sha256"] == web["sources"][handler["source"]]
                and type(handler["registration_line"]) is int and handler["registration_line"] > 0
                and type(handler["line"]) is int and handler["line"] > 0
                and re.fullmatch("[A-Z]{1,16}", handler["verb"]) and _symbol(web["target"]))
        result.append(dict(framework=framework, project=_path(project["manifest"]),
                           fingerprint=row["fingerprint"], component_ref=web["component_ref"],
                           inventory_sha256=_hash(project["input_sha256"]), app_sha256=_hash(stats["app_sha256"]),
                           input_sha256=_hash(web["input_sha256"]), wheel_sha256=_hash(web["wheel_sha256"]),
                           catalog_sha256=_hash(stats["catalog_sha256"]), target=web["target"],
                           registration_line=handler["registration_line"],
                           registration_file=_path(handler.get("urlconf", handler["source"])),
                           application_path=review["path"],
                           path=review["path"] + [s["target"]["symbol"] for s in steps],
                           target_source=_path(final["relative_file"]), target_line=witness["definition_line"],
                           target_sha256=_hash(final["module_source_sha256"]),
                           limitations=_limitations(web, review, evidence),
                           handler=handler["function"], source=_path(handler["source"]), line=handler["line"],
                           source_sha256=_hash(handler["sha256"]), verb=handler["verb"], entry=witness["entry"],
                           entry_sha256=_hash(definition["sha256"]), entry_file=_path(definition["source"])))
    return result


def summarize(directory, digest):
    inputs = build_calls.Inputs(directory, directory)
    report, actual = inputs.document(directory / "summary.json", inventory=True, allow_floats=True)
    require(actual == digest and len(report["projects"]) <= 128)
    raw, checksum = inputs.capture(directory / "findings.json", inventory=True)
    require(checksum == report["findings_sha256"])
    rows = json.loads(raw.decode("utf8"), object_pairs_hook=_unique,
                      parse_float=build_calls._finite, parse_constant=build_calls._invalid)
    require(type(rows) is list and len(rows) == report["findings"] <= 4096)
    items, gaps, seen, counts = [], [], set(), []
    for project in report["projects"]:
        if project.get("provider") != "pinned_requirements":
            continue
        name = _path(project["manifest"])
        require(name not in seen and project["status"] == "scanned")
        seen.add(name)
        local = [r for r in rows if r["manifest"] == name]
        folder = project["artifacts"]
        require(re.fullmatch("project-[0-9]{4}", folder) and len(local) == project["findings"])
        data, _ = inputs.capture(directory / folder / "findings.json", inventory=True)
        require(json.loads(data.decode("utf8"), object_pairs_hook=_unique,
                           parse_float=build_calls._finite, parse_constant=build_calls._invalid) == local)
        for framework in FRAMEWORKS:
            web = project.get(framework + "_entries")
            entries = project.get("static_evidence", {}).get("entries", [])
            require(isinstance(entries, list) and len(entries) <= 32 and all(_symbol(e) for e in entries))
            count = dict(framework=framework, project=name, application_entries=len(set(entries)),
                         gap=True, missing=web is None, observed=0)
            if framework == "django":
                count["dispatch_unresolved"] = web is not None
            counts.append(count)
            try:
                joined = _join(project, local, framework)
                excluded = web["excluded"]
                require(type(excluded) is int and 0 <= excluded <= 128 - len(joined))
            except (LookupError, TypeError, ValueError, AttributeError):
                gaps.append(dict(project=name, framework=framework, reason="missing_report" if web is None else "unverified_join"))
                continue
            require(len(items) + len(joined) <= 512)
            items.extend(joined)
            partial = bool(excluded or any(r["limitations"] for r in joined))
            if framework == "django":
                count["dispatch_unresolved"] = bool(web["reasons"])
            count.update(gap=partial, observed=len(joined) + excluded)
            if partial:
                gaps.append(dict(project=name, framework=framework, reason="partial_capture"))
    inputs.confirm()
    return dict(schema_version=1, summary_sha256=digest, findings_sha256=checksum,
                items=items, gaps=gaps, coverage=counts, runtime_proven=False, is_reachable=None)


def _limitations(*records):
    codes = set()
    for record in records:
        reasons = record["reasons"]
        require(type(reasons) is list and len(reasons) <= 128)
        for reason in reasons:
            codes.add(reason if re.fullmatch("[a-z][a-z0-9_]{0,63}", reason) else "unclassified_gap")
    return sorted(codes)


def explain(report, finding, handler=None):
    _hash(finding)
    require(handler is None or _symbol(handler))
    items = [r for r in report["items"] if r["fingerprint"] == finding
             and (handler is None or r["handler"] == handler)]
    return dict(report, items=items, status="conditional" if items else "unknown",
                reasons=[] if items else ["no_verified_handler"])


def scoped(report, framework):
    if framework == "all":
        return report
    require(framework in FRAMEWORKS)
    return dict(report, **{k: [r for r in report[k] if r["framework"] == framework] for k in ("items", "gaps", "coverage")})


def coverage(report, framework="all"):
    summaries = {}
    for key in FRAMEWORKS if framework == "all" else (framework,):
        rows = [r for r in report["coverage"] if r["framework"] == key]
        items = [r for r in report["items"] if r["framework"] == key]
        summaries[key] = dict(projects=len(rows), projects_with_gaps=sum(r["gap"] for r in rows),
                              application_entries=sum(r["application_entries"] for r in rows),
                              joined_entries=len({(r["project"], r["entry"]) for r in items}),
                              observed_registrations=sum(r["observed"] for r in rows),
                              exact_joins=len(items), findings=len({r["fingerprint"] for r in items}),
                              missing_reports=sum(r["missing"] for r in rows))
        if key == "django":
            summaries[key].update(
                recognized_handlers=len({(r["project"], r["source"], r["handler"]) for r in items}),
                unresolved_dispatch_projects=sum(r.get("dispatch_unresolved", False) for r in rows))
    return dict(schema_version=1, frameworks=summaries, summary_sha256=report["summary_sha256"],
                findings=len({r["fingerprint"] for r in report["items"]}), runtime_proven=False)


def compare(before, after):
    """Compare verified groups. A one-sided observation cannot establish removal."""
    from collections import defaultdict

    def groups(report):
        result = defaultdict(list)
        for row in report["items"]:
            result[row["project"], row["framework"], row["fingerprint"]].append(row)
        return result

    def signature(rows, fields):
        return sorted({tuple(tuple(row[k]) if isinstance(row[k], list) else row[k] for k in fields)
                       for row in rows})

    left, right = groups(before), groups(after)
    changes = []
    for key in sorted(left.keys() | right.keys()):
        old, new = left[key], right[key]
        item = dict(project=key[0], framework=key[1], fingerprint=key[2])
        if not old or not new:
            changes.append(dict(item, status="unknown", reasons=["one_sided_evidence"]))
            continue
        a, b = old[0], new[0]
        if a["component_ref"] != b["component_ref"]:
            changes.append(dict(item, status="unknown", reasons=["installation_changed"]))
            continue
        if key[1] == "django" and any(r["verb"] != "UNSPECIFIED" for r in old + new):
            method = ("handler", "source", "verb", "registration_file")
            if signature(old, method) != signature(new, method):
                changes.append(dict(item, status="unknown", reasons=["method_identity_changed"]))
                continue
        registration = ("handler", "verb", "registration_file", "registration_line")
        handler = ("handler", "source", "line", "source_sha256", "entry", "entry_sha256", "application_path")
        target = ("target", "target_source", "target_line", "target_sha256", "wheel_sha256")
        changes.append(dict(item, status="compared",
                            registration_changed=signature(old, registration) != signature(new, registration),
                            handler_changed=signature(old, handler) != signature(new, handler),
                            target_changed=any(a[k] != b[k] for k in target),
                            inventory_changed=a["inventory_sha256"] != b["inventory_sha256"],
                            coverage_incomplete=any(row["limitations"] for row in old + new)))
    return dict(schema_version=1, before=before["summary_sha256"], after=after["summary_sha256"],
                changes=changes, gaps=before["gaps"] + after["gaps"], runtime_proven=False, is_reachable=None)


def main(argv=None):
    import argparse
    from pathlib import Path
    import sys

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("report", type=Path)
    parser.add_argument("--summary-sha256", required=True)
    parser.add_argument("--scope", choices=("all", *FRAMEWORKS), default="all")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--coverage", action="store_true")
    mode.add_argument("--compare", nargs=2, metavar=("BASE_REPORT", "BASE_SHA256"))
    mode.add_argument("--explain", metavar="FINGERPRINT")
    parser.add_argument("--handler", metavar="MODULE.FUNCTION")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.handler and not args.explain:
        parser.error("--handler requires --explain")
    try:
        report = scoped(summarize(args.report, args.summary_sha256), args.scope)
        if args.coverage:
            report = coverage(report, args.scope)
        if args.compare:
            base, digest = args.compare
            report = compare(scoped(summarize(Path(base), digest), args.scope), report)
        if args.explain:
            report = explain(report, args.explain, args.handler)
        encoded = json.dumps(report, sort_keys=True)
        require(len(encoded) <= 2 * 1024 * 1024)
    except (ValueError, LookupError, TypeError, AttributeError, OSError, RecursionError, OverflowError):
        print("Invalid or unavailable Python web evidence", file=sys.stderr)
        return 4
    if args.json:
        print(encoded)
    elif args.coverage:
        print(f"Distinct findings: {report['findings']}")
        for key, counts in report["frameworks"].items():
            print(key, f"entries {counts['joined_entries']}/{counts['application_entries']},",
                  f"joins {counts['exact_joins']}/{counts['observed_registrations']},",
                  f"projects with gaps {counts['projects_with_gaps']}/{counts['projects']}")
            if key == "django":
                print(f"Recognized handlers {counts['recognized_handlers']}, "
                      f"projects with unresolved dispatch {counts['unresolved_dispatch_projects']}")
    elif args.compare:
        print(f"Finding groups: {len(report['changes'])}. Coverage gaps: {len(report['gaps'])}.")
        for change in report["changes"][:24]:
            fields = [k[:-8] for k, v in change.items() if k.endswith("_changed") and v]
            print(change["framework"], change["project"][:120], change["fingerprint"], change["status"],
                  ", ".join(fields) or "-", "partial" if change.get("coverage_incomplete") else "")
        if len(report["changes"]) > 24:
            print("Additional comparisons omitted. Use --json.")
    else:
        print(f"Conditional handlers: {len(report['items'])}. Coverage gaps: {len(report['gaps'])}. Runtime unproven.")
        if report.get("status") == "unknown":
            print("Unknown. No verified handler for this selection.")
        for item in report["items"][:24]:
            if args.explain:
                print(item["framework"], item["component_ref"], item["wheel_sha256"])
                if item["framework"] == "django" and item["verb"] != "UNSPECIFIED":
                    print(f"Conditional {item['verb']} {item['handler']} at {item['source']}:{item['line']}")
                    print(f"Registration {item['registration_file']}:{item['registration_line']}. Dispatch unproven.")
                print(" -> ".join(item["path"])[:1024])
                print("Limitations: " + (", ".join(item["limitations"])[:256] or "none recorded"))
                continue
            print(item["fingerprint"], item["framework"], item["verb"], item["handler"], "->", item["entry"])
        if len(report["items"]) > 24:
            print("Additional handlers omitted. Use --json.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
