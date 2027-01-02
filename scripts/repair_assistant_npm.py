"""Offline triage of npm installations from pinned DepReach CI artifacts."""
from scripts import dependency_explain, fleet_sources, remediation, watch
from scripts.reach_entrypoints import _root
from scripts.temporary_protection import _local, _require


def _report(report, report_sha256):
    root = _root(_local(report))
    reader = fleet_sources._Reader(root, fleet_sources.Budget())
    summary, pin = reader(root / "summary.json")
    _require(type(report_sha256) is str and report_sha256 == pin and "findings_sha256" in summary
             and not summary["applied"] and not summary.get("inventory_precedes_update"))
    fleet_sources._preflight(summary, reader.budget)
    _, boms, pending, _, _, _ = watch._load(root, read=reader)
    _require(not any(pending.values()))
    rows, _ = reader(root / "findings.json")
    from packageurl import PackageURL

    hints = dependency_explain._Hints(summary["advisories"])
    for item in summary["projects"]:
        if item["provider"] != "npm":
            continue
        local = [r for r in rows if r["manifest"] == item["manifest"]]
        saved, _ = reader(root / item["artifacts"] / "findings.json")
        dependency_explain._same(saved, local)
        graph = dependency_explain._graph(item, boms[item["manifest"]])
        for row in local:
            package = PackageURL.from_string(row["purl"])
            _require(row["installed_version"] == package.version)
            hints.count(row, package)
            dependency_explain._paths(row, graph, True)
    reader.confirm()
    return summary, boms, rows, reader


def projects(*, report, report_sha256):
    summary, _, _, _ = _report(report, report_sha256)
    return [dict(project=p["artifacts"], findings=p["findings"], inventory=p["completeness"])
            for p in summary["projects"] if p["provider"] == "npm"]


def _selection(*, report, report_sha256, project, component, finding):
    summary, boms, rows, reader = _report(report, report_sha256)
    _require(type(project) is type(component) is type(finding) is str and project and finding)
    item, = [p for p in summary["projects"] if p["artifacts"] == project and p["provider"] == "npm"]
    local = [r for r in rows if r["manifest"] == item["manifest"]]
    matches = [r for r in local if finding in (r["cve"], *r["aliases"])
               and (not component or component in r["component_refs"])]
    if len(matches) > 1 or (matches and not component and len(matches[0]["component_refs"]) > 1):
        raise ValueError("Ambiguous finding. Select one installation and advisory.")
    _require(component and len(matches) == 1)
    row, = matches
    bom = boms[item["manifest"]]
    refs = sorted(c["bom-ref"] for c in bom["components"] if c.get("purl") == row["purl"])
    _require(refs == row["component_refs"] and refs.count(component) == 1)
    reader.confirm()
    return summary, item, bom, local, row


def select(**case):
    _, item, _, _, row = _selection(**case)
    return dict(project=item["artifacts"], component=case["component"], finding=row["cve"],
                purl=row["purl"], risk="open")


def _path(item, bom, row, component):
    graph = dependency_explain._graph(item, bom)
    path, = [p for p in graph.verified(row) if p["component_ref"] == component]
    return path


def provenance(**case):
    _, item, bom, _, row = _selection(**case)
    path = _path(item, bom, row, case["component"])
    steps = path["steps"]
    alternatives = [dict(child=s["to"], selected=s["from"] or "project_root",
                         others=[p or "project_root" for p in s["alternate_parents"]],
                         omitted=s["omitted_parent_count"]) for s in steps
                    if s["alternate_parents"] or s["omitted_parent_count"]]
    unresolved = not steps or path["truncated"] or not path["tree_complete"] or bool(path["reasons"])
    return dict(alternatives=alternatives, unresolved=unresolved, status=path["status"], path=[s["to"] for s in steps],
                direct_dependency=steps[0]["to"] if steps else None,
                parent=steps[-1]["from"] or "project_root" if steps else None,
                missing=path["reasons"], parent_call="unverified", affected_call="unverified",
                scanner_status=row["reachability"]["status"])


def _verify_plan(proposal, strategy, selected, bom, local, folder):
    from packageurl import PackageURL
    from scripts import npm_fix
    from scripts.npm_explain_paths import _place
    from scripts.protection_evidence import _json
    from scripts.protection_followup import _pin
    from scripts.temporary_protection import _read

    actions = proposal["actions"]
    batched = strategy == "parent_upgrade"
    if batched:
        _require(len(actions) >= 2 and selected is actions[0] and selected["role"] == "leaf")
    targets = {}
    locations = {}
    leaves = set(selected["locations"])
    parents = {_place(edge["ref"]) for edge in bom["dependencies"] if edge["ref"] != "npm-instance:root"
               and any(_place(ref) in leaves for ref in edge["dependsOn"])}
    for entry in actions:
        purl = entry["purl"]
        pkg = PackageURL.from_string(purl)
        version = entry["candidate_version"]
        _require(purl not in targets and entry["status"] == "proposed" and entry["reason"] is None
                 and entry["target_purl"] == pkg._replace(version=version).to_string()
                 and npm_fix.satisfies(version, ">" + pkg.version))
        if batched and entry is not selected:
            _require(entry["role"] == "parent" and parents.intersection(entry["locations"]))
        elif not batched:
            _require("role" not in entry)
        targets[purl] = entry
        locations[purl] = []
    expected = []
    for component in bom["components"]:
        purl = component["purl"]
        if purl in targets:
            locations[purl].append(_place(component["bom-ref"]))
            action = targets[purl]
            component = dict(component, purl=action["target_purl"], version=action["candidate_version"])
        expected.append(component)
    _require(all(locations[p] and sorted(locations[p]) == sorted(a["locations"]) for p, a in targets.items()))
    proposed = _json(_read(folder / "proposed-sbom.json", 16 << 20))
    dependency_explain._same(proposed, dict(bom, components=expected))
    scan = proposal["rescan"]
    _pin(scan["input_sha256"])
    _require(scan["completeness"] == "complete" and type(scan["instances"]) is int
             and scan["instances"] == len(expected) and type(scan["versions_checked"]) is int
             and scan["versions_checked"] == len({c["purl"] for c in expected}))
    previous = sorted({(r["purl"], r["cve"]) for r in local})
    for key in ("removed", "remaining"):
        _require(scan[key] == [dict(purl=p, advisory=a) for p, a in previous
                               if (p in targets) == (key == "removed")])


def availability(*, planner=None, **case):
    from datetime import datetime, timezone
    from scripts import npm_fix
    from scripts.npm_explain_paths import _place

    summary, item, bom, local, row = _selection(**case)
    action, = [a for a in remediation.build_plan(local)["actions"] if a["purl"] == row["purl"]]
    root = _root(_local(case["report"]))
    read = fleet_sources._Reader(root, fleet_sources.Budget())
    folder = root / case["project"]
    risks, digest = read(folder / "open-risks.json")
    _require(digest == item["open_risks_sha256"])
    risk = fleet_sources._risk_index(risks)[row["purl"], row["cve"]]
    _require(risk["plan_status"] == action["status"] and risk["component_refs"] == row["component_refs"])
    hints = row.get("osv_fix_versions", row.get("vdb_fix_versions", []))
    state = "published_hint" if hints else "unknown"
    if risk["fix_status"] == "conflicting":
        state = "conflicting"
    elif (not hints and risk["fix_status"] == "no_fix_available" and risk["mitigation_status"] == "active"
          and risk["mitigation"]["upstream"] == "no_fix_available" and "mitigations_sha256" in summary
          and risk["mitigation"]["review_by"] >= datetime.now(timezone.utc).date().isoformat()):
        state = "host_attested_no_fix"
    strategy = None
    if planner is not None:
        from scripts.protection_checks import _authenticated
        from scripts.protection_followup import _pin

        binding = _authenticated(planner)
        proposal, pin = read(folder / "proposal.json")
        _require(binding == dict(report_sha256=case["report_sha256"], project=case["project"],
                                 proposal_sha256=pin, lock_sha256=_pin(proposal["before_sha256"]))
                 and state == "published_hint" and proposal["rescan"]["status"] == "passed"
                 and item["update"] == proposal["status"] == "proposed"
                 and summary["releases"]["npm"]["mode"] in ("snapshot", "network")
                 and proposal["verification"] == "metadata_only"
                 and _pin(proposal["after_sha256"]) != proposal["before_sha256"])
        target = {}
        npm_fix._candidate(action, target)
        change, = [a for a in proposal["actions"] if a["purl"] == row["purl"]]
        _require(change["status"] == "proposed" and all(change[k] == v for k, v in target.items())
                 and sorted(change["locations"]) == sorted(_place(ref) for ref in row["component_refs"]))
        strategy = proposal.get("strategy", "leaf")
        _require(strategy in ("leaf", "parent_upgrade"))
        _verify_plan(proposal, strategy, change, bom, local, folder)
        state = "registry_metadata_candidate"
    read.confirm()
    result = dict(state=state, hints=hints, strategy=strategy, compatibility="unverified")
    if state == "host_attested_no_fix":
        result["review_by"] = risk["mitigation"]["review_by"]
    return result


def recommend(*, planner=None, **case):
    summary, item, _, _, _ = _selection(**case)
    path = provenance(**case)
    release = availability(**case, planner=planner)
    if path["unresolved"] or summary["coverage"] != "complete_for_inputs":
        step = "collect_dependency_paths"
    elif item["lookup_issues"] or item["versions_checked"] != len(item["packages"]):
        step = "retry_advisory_lookup"
    elif release["strategy"] == "leaf":
        step = "review_lock_only"
    elif release["strategy"] == "parent_upgrade":
        step = "review_parent_batch"
    elif release["state"] == "conflicting":
        step = "reconcile_release_evidence"
    elif path["alternatives"]:
        step = "compare_parent_paths"
    elif release["state"] == "published_hint":
        step = "verify_registry_release"
    else:
        step = "check_upstream"
    return dict(next_step=step, risk="open", write_authorized=False, compatibility="unverified")


def copies(**case):
    from packageurl import PackageURL

    _, _, _, _, selected = _selection(**case)
    summary, boms, rows, _ = _report(case["report"], case["report_sha256"])
    projects_by_path = {p["manifest"]: p for p in summary["projects"] if p["provider"] == "npm"}
    package = PackageURL.from_string(selected["purl"])._replace(version=None)
    ids = {selected["cve"], *selected["aliases"]}
    affected = set()
    for row in rows:
        item = projects_by_path.get(row["manifest"])
        if not item or not ids.intersection([row["cve"], *row["aliases"]]):
            continue
        if PackageURL.from_string(row["purl"])._replace(version=None) != package:
            continue
        refs = sorted(c["bom-ref"] for c in boms[item["manifest"]]["components"] if c.get("purl") == row["purl"])
        _require(refs and refs == row["component_refs"])
        affected.update((item["artifacts"], ref, row["purl"]) for ref in refs)
    affected.remove((case["project"], case["component"], selected["purl"]))
    return dict(other_affected=[dict(project=p, component=c, purl=u) for p, c, u in sorted(affected)],
                independent_review=bool(affected), coverage=summary["coverage"])


def request(**case):
    """Only anonymous, bounded counts and fixed ranking instructions leave this projection."""
    import json
    from scripts import dependency_guidance

    summary, item, bom, _, row = _selection(**case)
    paths = dependency_explain._paths(row, dependency_explain._graph(item, bom), True)
    packet = dependency_explain._packet(item, row, paths, dependency_explain._Hints(summary["advisories"]))
    prompt, _ = dependency_guidance.task(packet)
    raw = json.dumps(dict(instructions=prompt, data=packet), sort_keys=True, separators=(",", ":")).encode()
    _require(len(raw) <= 4096)
    return raw


def rank(*, provider=None, approved_sha256=None, timeout_ms=1000, planner=None, **case):
    from scripts import dependency_guidance, repair_assistant
    from scripts.protection_evidence import _json

    fallback = recommend(**case, planner=planner)
    advice = dict(advice="not_requested", ranked=[])
    if provider is not None:
        try:
            raw = request(**case)
            response = repair_assistant._invoke(raw, provider, approved_sha256, timeout_ms, 1024)
            result = dependency_guidance.assessment(_json(response), _json(raw)["data"])
            _require(raw == request(**case))
            advice = dict(advice="recorded", ranked=result["opinion"]["next_steps"])
        except Exception:
            advice = dict(advice="unavailable", ranked=[])
        _require(fallback == recommend(**case, planner=planner))
    return dict(fallback, **advice)


def card(*, planner=None, provider=None, approved_sha256=None, timeout_ms=1000, **case):
    """Build an English local reviewer card. Never send this view to the callback."""
    advice = rank(**case, planner=planner, provider=provider, approved_sha256=approved_sha256,
                  timeout_ms=timeout_ms)
    path = provenance(**case)
    others = copies(**case)
    release = availability(**case, planner=planner)
    selected = select(**case)
    return dict(title="Review an affected npm installation", scanner=selected, dependency=path,
                installations=others, update=release, optional_advice=advice["ranked"],
                advice_status=advice["advice"], next_action=advice["next_step"].replace("_", " ").capitalize(),
                limits="Parent calls, affected function calls, runtime exposure and compatibility are unverified.",
                risk="open", change_authorized=False)


def main(argv=None):
    """Read one immutable local report without registry or provider access."""
    import json
    import sys

    args = sys.argv[1:] if argv is None else argv
    try:
        report, digest, *selection = args
        common = dict(report=report, report_sha256=digest)
        if not selection:
            result = dict(projects=projects(**common))
        else:
            project, component, finding = selection
            result = card(**common, project=project, component=component, finding=finding)
    except Exception:
        print(json.dumps(dict(status="withheld", next_action="Verify the report and select one installation.")))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
