"""Read a pinned CI report locally and review npm installations."""
from pathlib import Path
import re

from scripts import fleet_sources, reach_explain, repair_rank, sca_brief, watch
from scripts.build_calls import require


def _load(root, pin):
    require(type(pin) is str and re.fullmatch("[0-9a-f]{64}", pin))
    reader = fleet_sources._Reader(root, fleet_sources.Budget())
    summary, digest = reader(root / "summary.json")
    require(pin == digest)
    fleet_sources._preflight(summary, reader.budget)
    _, boms, *_ = watch._load(root, read=reader)
    findings, checksum = reader(root / "findings.json")
    require(checksum == summary["findings_sha256"])
    grouped = watch._by_project(findings)
    plans = repair_rank._Reader(repair_rank._MAX_RUN)
    projects = []
    for project in summary["projects"]:
        if project["provider"] != "npm":
            continue
        name = project["manifest"]
        folder = root / project["artifacts"]
        rows, _ = reader(folder / "findings.json")
        reach_explain._same(rows, grouped[name])
        risks, checksum = reader(folder / "open-risks.json")
        require(checksum == project["open_risks_sha256"])
        plan, _ = plans(folder / "plan.json")
        sca_brief._validate_risks(summary, rows, plan, risks)
        for _ in reach_explain._project(project, rows, boms[name]):
            pass
        projects.append((project, boms[name], rows, risks))
    require(projects)
    plans.confirm()
    sca_brief._confirm_report(root, reader)
    return projects


def _groups(number, project, bom, rows, risks):
    nodes = {c["bom-ref"]: c for c in bom["components"]}
    edges = {e["ref"]: e["dependsOn"] for e in bom["dependencies"]}
    roots = set(edges["npm-instance:root"])
    installed = set(roots)
    pending = list(roots)
    nested = set()
    while pending:
        for child in edges.get(pending.pop(), ()):
            nested.add(child)
            if child not in installed:
                installed.add(child)
                pending.append(child)
    versions = {}
    for component in nodes.values():
        versions.setdefault(component["purl"].rsplit("@", 1)[0], set()).add(component["version"])
    index = fleet_sources._risk_index(risks)
    groups = {}
    for row in rows:
        ids = {s["id"] for s in row.get("source_records", []) if s["matched"]} or {row["cve"]}
        require(all(re.fullmatch("[A-Za-z0-9._:+-]{1,128}", value) for value in ids))
        risk = index[row["purl"], sca_brief._identifier(row["cve"])]
        advice = _advice(risk, row, ids)
        for ref in row["component_refs"]:
            component = nodes[ref]
            require(component["purl"] == row["purl"] and component["version"] == row["installed_version"])
            require(re.fullmatch("[0-9A-Za-z._+-]{1,128}", component["version"]))
            require(re.fullmatch("npm-instance:[@A-Za-z0-9._/~-]{1,1024}", ref))
            if ref not in groups:
                role = ("both" if ref in nested else "direct") if ref in roots else (
                    "transitive" if ref in nested else "unresolved")
                groups[ref] = dict(project=number, installation=ref.removeprefix("npm-instance:"),
                                   version=component["version"], role=role, advisories=set(), advice=[],
                                   installed_version_count=len(versions[row["purl"].rsplit("@", 1)[0]]),
                                   planner=risk["plan_status"], candidate=risk["candidate_version"])
            groups[ref]["advice"].append(dict(advice, call=_call(row, ref)))
            groups[ref]["advisories"].update(ids)
    parents, complete = _parents(roots, edges, groups)
    for ref, item in groups.items():
        item["parents"] = sorted(parents[ref], key=lambda p: (p["hops"], p["installation"]))
        item["paths_complete"] = complete and project["completeness"] == "complete" and ref in installed
    return [dict(item, advisories=sorted(item["advisories"])) for _, item in sorted(groups.items())]


def _advice(risk, row, ids):
    field = "osv_fix_versions" if row["source"] == "osv" else "vdb_fix_versions"
    hints = sorted(set(row.get(field, [])))
    require(all(re.fullmatch("[0-9A-Za-z._+-]{1,128}", value) for value in hints))
    conflict = ("different_fix_suggestions" if risk["plan_status"] == "conflicting_versions" else
                "upstream_assessment" if risk["fix_status"] == "conflicting" else None)
    return dict(ids=sorted(ids), suggested=hints, assessment=risk["fix_status"], conflict=conflict)


def _parents(roots, edges, affected):
    from collections import deque

    parents = {ref: [] for ref in affected}
    budget = 100_000
    for root in sorted(roots):
        queue = deque([(root, 0)])
        seen = {root}
        while queue:
            node, distance = queue.popleft()
            children = edges.get(node, ())
            budget -= 1 + len(children)
            if budget < 0:
                return parents, False
            for child in children:
                if child in seen:
                    continue
                seen.add(child)
                queue.append((child, distance + 1))
                if child in parents:
                    require(re.fullmatch("npm-instance:[@A-Za-z0-9._/~-]{1,1024}", root))
                    parents[child].append(dict(installation=root.removeprefix("npm-instance:"), hops=distance + 1))
    return parents, True


def parent_review(report, project, parent):
    selected = [item for item in report.get("items", []) if item["project"] == project
                and any(p["installation"] == parent for p in item["parents"])]
    if not selected:
        return dict(status="unknown", gaps=["no_verified_parent_route"], items=[])
    return dict(status="review", items=selected, parent=parent, project=project,
                paths_complete=all(item["paths_complete"] for item in selected),
                next_step="Check the parent release constraints, regenerate the lock in isolation, "
                          "test and rescan every affected installation.", update_authorized=False)


CALL_REVIEW = ("depreach ci app --offline --advisories trusted/osv.json --npm-entry-file main.cjs "
               "--npm-archive-cache trusted/archives --npm-reviewed-targets trusted/reviewed.json "
               "-o reports/reviewed")


def _call(row, ref):
    record = row.get("reviewed_static_evidence")
    if not record:
        return "unsupported"
    if record["status"] == "reviewed_static_path" and not any(
            w["component_ref"] == ref for w in record["witnesses"]):
        return "unknown"
    return record["status"]


_INVENTORY = {
    "target_platform_unspecified": "Identify the target OS, CPU and libc for conditional installations.",
    "target_node_unspecified": "Check the Node version used on the deployment target.",
    "engine_constraint_unsupported": "Verify engine requirements outside the supported Node constraints.",
    "node_engine_unsupported": "Review the unsupported Node version range.",
    "dependency_range_mismatch": "Compare the locked version with its declaring parent's required range.",
}


def _uncertainty(projects):
    reasons = {reason for p, *_ in projects for reason in p["inventory_reasons"]}
    codes = sorted(set(_INVENTORY).intersection(reasons))
    notes = [_INVENTORY[key] for key in codes]
    if reasons.difference(codes) or not notes and any(p["completeness"] != "complete" for p, *_ in projects):
        notes.append("Review additional inventory gaps in the selected CI summary.")
    return dict(inventory_notes=notes, advisory_lookup_issues=sum(len(p["lookup_issues"]) for p, *_ in projects))


def review(directory, summary_sha256):
    try:
        projects = _load(Path(directory).absolute(), summary_sha256)
        items = [item for data in projects for item in _groups(int(data[0]["artifacts"][8:]), *data)]
        return dict(status="verified", projects=len(projects), gaps=[], runtime_proven=False,
                    affected_copies=len(items), published_ids=len({v for r in items for v in r["advisories"]}),
                    items=items, call_review=CALL_REVIEW, **_uncertainty(projects))
    except (ValueError, LookupError, TypeError, AttributeError, OSError, RecursionError, OverflowError):
        return dict(status="unknown", gaps=["npm_evidence_unavailable"], runtime_proven=False)


def _selection(report, args):
    if report["status"] != "verified":
        return report
    result = {k: v for k, v in report.items() if k != "items"}
    if args.parent:
        result.update(parent_review(report, args.project, args.parent))
    elif args.installation:
        result["items"] = [r for r in report["items"] if r["project"] == args.project
                           and r["installation"] == args.installation]
        if not result["items"]:
            result.update(status="unknown", gaps=["installation_not_found"])
    return result


def main(argv=None):
    import argparse
    import json

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise ValueError

    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("report")
    parser.add_argument("--summary-sha256", required=True)
    parser.add_argument("--project", type=int)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--parent")
    mode.add_argument("--installation")
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
        require((args.project is not None) == bool(args.parent or args.installation))
        require(args.project is None or args.project > 0)
    except ValueError:
        print("Invalid arguments. See --help.")
        return 2
    result = _selection(review(args.report, args.summary_sha256), args)
    encoded = json.dumps(result, sort_keys=True)
    if len(encoded) > 65536:
        result = dict(status="unknown", gaps=["selection_limit"])
        encoded = json.dumps(result)
    if args.json:
        print(encoded)
    else:
        print("Local npm review", result["status"], "Runtime unproven.")
        if "affected_copies" in result:
            print("Affected copies", result["affected_copies"], "Published IDs", result["published_ids"])
            print("Advisory lookup issues", result["advisory_lookup_issues"])
            for note in result["inventory_notes"]:
                print("Inventory", note)
        for gap in result["gaps"]:
            print("Gap", gap)
        for item in result.get("items", []):
            print(item["installation"], item["version"], item["role"], item["planner"])
            print("Installed version count", item["installed_version_count"], "Candidate", item["candidate"] or "-")
            for advice in item["advice"]:
                if advice["conflict"]:
                    print("Conflict", advice["conflict"])
                print(*advice["ids"], advice["call"], advice["assessment"], "Suggestions", *advice["suggested"])
            for parent in item["parents"]:
                print("Parent", parent["installation"], "hops", parent["hops"])
            if not item["paths_complete"]:
                print("Incomplete dependency paths")
        if result.get("items"):
            print(result.get("next_step", "Check every copy before changing the lock."))
            print("Call review example", CALL_REVIEW)
    return 4 if result["status"] == "unknown" else 0


if __name__ == "__main__":
    raise SystemExit(main())
