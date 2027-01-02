"""Compare two pinned offline npm scans. Never apply or execute a candidate."""
from scripts import repair_assistant_npm as npm
from scripts.temporary_protection import _require


def _pair(*, before, after):
    initial, item, bom, _, row = npm._selection(**before)
    current, boms, rows, _ = npm._report(after["report"], after["report_sha256"])
    _require(after.keys() == {"report", "report_sha256", "project"} and type(after["project"]) is str)
    candidate, = [p for p in current["projects"] if p["artifacts"] == after["project"]
                  and p["provider"] == "npm" and p["manifest"] == item["manifest"]]
    _require(initial.get("project_directory") == current.get("project_directory"))
    _require(all(initial[k] == current[k] for k in ("include_dev", "target_os", "target_cpu",
                                                   "node_version", "libc", "excluded_directories")))
    # A missing sibling is not negative evidence even when the selected slot is clean.
    old, _, original_rows, _ = npm._report(before["report"], before["report_sha256"])
    manifests = {p["manifest"] for p in old["projects"] if p["provider"] == "npm"}
    prior = {(r["manifest"], ref) for r in original_rows if r["manifest"] in manifests and _matches(r, row)
             for ref in r["component_refs"]}
    present = {(p["manifest"], c["bom-ref"]) for p in current["projects"] if p["provider"] == "npm"
               for c in boms[p["manifest"]]["components"]
               if c.get("purl") and _identity(c["purl"]) == _identity(row["purl"])}
    return initial, item, bom, row, current, candidate, boms, rows, len(prior - present)


def _identity(purl):
    from packageurl import PackageURL

    return PackageURL.from_string(purl)._replace(version=None)


def _map(bom, component, original):
    matches = [c for c in bom["components"] if c["bom-ref"] == component]
    if not matches:
        return "missing", None
    target, = matches
    if not target.get("purl") or _identity(target["purl"]) != _identity(original):
        return "identity_changed", None
    return "same_slot", target["purl"]


def _matches(row, selected):
    return (_identity(row["purl"]) == _identity(selected["purl"])
            and bool({row["cve"], *row["aliases"]}.intersection([selected["cve"], *selected["aliases"]])))


def _status(initial, current, item, bom, rows, selected, component, target):
    from packageurl import PackageURL
    from scripts.osv import _match

    if not target:
        return "unmapped"
    if any(row["manifest"] == item["manifest"] and row["purl"] == target
           and _matches(row, selected) and component in row["component_refs"] for row in rows):
        return "still_affected"
    source = initial["advisories"]
    if (source != current["advisories"] or source["source"] != "osv" or source["mode"] != "snapshot"
            or any(s["coverage"] != "complete_for_inputs" for s in (initial, current))
            or item["lookup_issues"] or item["versions_checked"] != len(item["packages"])):
        return "unknown"
    graph = npm.dependency_explain._graph(item, bom)
    path, = graph._paths.for_finding(dict(component_refs=[component], purl=target))
    if path["status"] != "resolved" or path["truncated"] or not path["tree_complete"]:
        return "unknown"
    affected, gaps, _ = _match(selected["source_records"], PackageURL.from_string(target))
    return "unknown" if affected or gaps else "unaffected_in_snapshot"


def _unconfirmed(initial, current, boms, rows, selected):
    """Check all matching package versions, even those absent from the reported findings."""
    from packageurl import PackageURL
    from scripts.osv import _match

    source = initial["advisories"]
    if source != current["advisories"] or source["source"] != "osv" or source["mode"] != "snapshot":
        return None
    reported = {(r["manifest"], ref) for r in rows if r["purl"].startswith("pkg:npm/") and _matches(r, selected)
                for ref in r["component_refs"]}
    cache = {}
    count = 0
    for item in current["projects"]:
        if item["provider"] != "npm":
            continue
        manifest = item["manifest"]
        graph = npm.dependency_explain._graph(item, boms[manifest])
        for component in boms[manifest]["components"]:
            purl = component.get("purl")
            if not purl or _identity(purl) != _identity(selected["purl"]):
                continue
            if purl not in cache:
                if len(cache) >= 256:
                    return None
                applies, gaps, _ = _match(selected["source_records"], PackageURL.from_string(purl))
                cache[purl] = applies, gaps
            applies, gaps = cache[purl]
            ref = component["bom-ref"]
            path, = graph._paths.for_finding(dict(component_refs=[ref], purl=purl))
            if (gaps or (applies and (manifest, ref) not in reported) or path["status"] != "resolved"
                    or path["truncated"] or not path["tree_complete"]):
                count += 1
    return count


def _remaining(summary, boms, rows, selected):
    projects = {p["manifest"]: p for p in summary["projects"] if p["provider"] == "npm"}
    chains = {}
    seen = set()
    for row in rows:
        item = projects.get(row["manifest"])
        if not item or not _matches(row, selected):
            continue
        for path in row["installation_paths"]:
            key = item["artifacts"], path["component_ref"]
            if key in seen:
                continue
            seen.add(key)
            if len(chains) < 32:
                chains[key] = dict(project=key[0], component=key[1], version=row["installed_version"],
                                   path=[step["to"] for step in path["steps"]],
                                   path_status=path["status"], truncated=path["truncated"])
    return dict(chains=list(chains.values()), affected=len(seen), omitted=len(seen) - len(chains),
                coverage=summary["coverage"])


def _maintenance(before, after, component, selected):
    if before["dependencies"] != after["dependencies"]:
        return False
    old, new = ({c["bom-ref"]: c.get("purl") for c in graph["components"]} for graph in (before, after))
    if old.keys() != new.keys() or not all(old.values()) or not all(new.values()):
        return False
    changed = {ref for ref in old if old[ref] != new[ref]}
    parents = {}
    for edge in before["dependencies"]:
        for child in edge["dependsOn"]:
            parents.setdefault(child, set()).add(edge["ref"])
    pending, ancestry = [component], set()
    while pending:
        ref = pending.pop()
        if ref not in ancestry:
            ancestry.add(ref)
            pending.extend(parents.get(ref, ()))
    return bool(changed) and changed.isdisjoint(ancestry) and all(
        _identity(old[r]) == _identity(new[r]) != _identity(selected["purl"]) for r in changed)


def _versions(before, after, component, target):
    def collect(graph):
        parents = {edge["ref"] for edge in graph["dependencies"] if component in edge["dependsOn"]}
        index = {c["bom-ref"]: c for c in graph["components"] if c.get("purl")}
        return index, parents.intersection(index)

    old, left = collect(before)
    new, right = collect(after)
    if not target:
        right = set()
    refs = sorted(left | right)
    return dict(original=old[component]["version"], candidate=new[component]["version"] if target else None,
                parents=[dict(component=ref, original=old[ref]["version"] if ref in left else None,
                              candidate=new[ref]["version"] if ref in right else None,
                              same_package=ref in left and ref in right and
                              _identity(old[ref]["purl"]) == _identity(new[ref]["purl"])) for ref in refs[:16]],
                omitted=max(0, len(refs) - 16))


_BIND = ("before", "after", "original_project", "candidate_project", "original_input",
         "candidate_input", "component", "finding")


def _tests(view, evidence):
    from scripts.protection_checks import _authenticated
    from scripts.protection_followup import _pin

    if evidence is None:
        return "not_run"
    try:
        _require(view["mapping"] == "same_slot" and evidence.keys() == {"scope", "original", "candidate", "observed"})
        scope = _authenticated(evidence["scope"])
        _require(scope.keys() == {*_BIND, "original_source", "candidate_source", "suite", "environment"}
                 and all(scope[k] == view[k] for k in _BIND))
        for key in ("original_source", "candidate_source", "suite", "environment"):
            _pin(scope[key])
        _require(scope["original_source"] != scope["candidate_source"]
                 and evidence["observed"] == (scope["original_source"], scope["candidate_source"]))
        for side in ("original", "candidate"):
            result = _authenticated(evidence[side])
            code = result["exit_code"]
            _require(type(code) is int and code in (0, 1) and type(result["skipped"]) is int
                     and type(result["tests"]) is int and 0 < result["tests"] <= 10000000)
            _require(result == dict(scope_sha256=evidence["scope"][1], side=side,
                                    source_sha256=scope[side + "_source"], input_sha256=view[side + "_input"],
                                    status="failed" if code else "passed", exit_code=code,
                                    skipped=0, tests=result["tests"]))
            if side == "original":
                _require(code == 0)
                count = result["tests"]
            else:
                _require(count == result["tests"])
        return "candidate_failed" if code else "passed"
    except Exception:
        return "unverified"


def compare(*, before, after, evidence=None):
    initial, item, bom, row, current, candidate, boms, rows, missing = _pair(before=before, after=after)
    mapping, target = _map(boms[candidate["manifest"]], before["component"], row["purl"])
    status = _status(initial, current, candidate, boms[candidate["manifest"]], rows, row,
                     before["component"], target)
    remaining = _remaining(current, boms, rows, row)
    remaining["unaccounted"] = missing
    remaining["unconfirmed"] = _unconfirmed(initial, current, boms, rows, row)
    incomplete = missing or remaining["unconfirmed"] != 0
    unrelated = (status == "still_affected" and target == row["purl"]
                 and _maintenance(bom, boms[candidate["manifest"]], before["component"], row))
    versions = _versions(bom, boms[candidate["manifest"]], before["component"], target)
    view = dict(versions=versions, unrelated_maintenance=unrelated,
                remaining=remaining, status=status, mapping=mapping, original_purl=row["purl"], candidate_purl=target,
                before=before["report_sha256"], after=after["report_sha256"],
                original_project=item["artifacts"], candidate_project=candidate["artifacts"],
                original_input=item["input_sha256"], candidate_input=candidate["input_sha256"],
                component=before["component"], finding=row["cve"], risk="open", change_authorized=False)
    tests = _tests(view, evidence)
    if tests == "candidate_failed":
        step = "investigate_failed_upgrade"
    elif incomplete or status in ("unknown", "unmapped") or remaining["coverage"] != "complete_for_inputs":
        step = "complete_comparison"
    elif unrelated:
        step = "review_selected_dependency"
    elif status == "still_affected":
        step = ("review_temporary_controls" if target == row["purl"] and
                npm.availability(**before)["state"] in ("unknown", "host_attested_no_fix")
                else "review_affected_version")
    elif remaining["affected"]:
        step = "review_remaining_copies"
    elif tests != "passed":
        step = "verify_application_tests"
    else:
        step = "request_independent_review"
    if status == "still_affected" or remaining["affected"]:
        reason = "affected_installation"
    elif incomplete or status != "unaffected_in_snapshot" or tests != "passed":
        reason = "incomplete_verification"
    else:
        reason = "independent_cleanup_required"
    return dict(view, application_tests=tests, next_step=step,
                mitigation=dict(if_active="retain", reason=reason, removal_authorized=False))


def main(argv=None):
    """Compare two saved scans without consuming tests, credentials or application files."""
    import json
    import sys

    try:
        old, old_pin, project, component, finding, new, new_pin, other = sys.argv[1:] if argv is None else argv
        result = compare(before=dict(report=old, report_sha256=old_pin, project=project,
                                     component=component, finding=finding),
                         after=dict(report=new, report_sha256=new_pin, project=other))
    except Exception:
        print(json.dumps(dict(status="withheld", next_step="verify_scan_inputs", change_authorized=False)))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
