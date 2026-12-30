"""Write a local, advisory-only action queue for a fresh full CI scan."""
from datetime import datetime, timezone
from heapq import nsmallest
import argparse
import json
import os
import re
from pathlib import Path
import sys

from scripts import ci_explain, fleet_sources, mitigations, reach_explain, remediation, repair_rank, shadow_build, watch
from scripts.build_calls import require
from scripts.ci_data import _unique
from scripts.mitigations import _identifier
from scripts.osv import LEVELS


_LIMIT = 100
_MAX_BRIEF_BYTES = 8 * 1024 * 1024
_ACTIONS = {
    "contain": "Consider a temporary restriction on access to the affected feature. "
               "Reproduce the affected behavior in isolation and test the control against that case and normal use. "
               "Assign an owner and set a review deadline. Monitor upstream releases and keep the risk open.",
    "verify_update": "A candidate version alone does not prove a fix. Check every parent constraint. "
                     "Compare isolated tests before and after the update, then rescan all affected copies "
                     "before closing the risk.",
    "resolve_conflict": "Reconcile conflicting release or mitigation records with the upstream advisory.",
    "review_affected_target": "The suggested release has findings in this scan. Review its advisories, "
                              "check an alternative release in isolation and rescan every affected copy.",
    "check_upstream": "Check the upstream advisory for a fixed version. Missing version data does not rule out a fix.",
}
_PATHS = {"reachable", "reviewed_static_path"}


def _decisions(plan):
    # Pin previews require the original checkout. Only compare the decision fields
    # that can be reconstructed from the recorded findings alone.
    require(type(plan["schema_version"]) is int and plan["schema_version"] == 1
            and plan["mode"] == "dry_run" and plan["scope"] == "reported_findings_only"
            and type(plan["actions"]) is list)
    return [{key: item[key] for key in ("purl", "advisories", "status", "candidate_version")}
            for item in plan["actions"]]


def _check_review_date(risk, today):
    state = risk["mitigation_status"]
    if state in ("active", "expired"):
        require((mitigations._date(risk["mitigation"]["review_by"]) < today) == (state == "expired"))


def _confirm_report(root, reader):
    reader.confirm()
    # Rendering or comparing reports can cross midnight after the first validation.
    # The reader retains the validated risk lists, including entries outside the preview.
    summary, _ = reader(root / "summary.json")
    if "mitigations_sha256" in summary:
        today = datetime.now(timezone.utc).date()
        for number in range(1, len(summary["projects"]) + 1):
            risks, _ = reader(root / f"project-{number:04d}" / "open-risks.json")
            for risk in risks:
                _check_review_date(risk, today)


def _validate_risks(summary, rows, plan, risks):
    rebuilt = remediation.build_plan([r for r in rows if r["purl"].startswith(remediation.PLAN_PREFIXES)])
    reach_explain._same(_decisions(plan), _decisions(rebuilt))
    expected = mitigations.open_risks(rows, rebuilt)
    today = datetime.now(timezone.utc).date()
    for saved, risk in zip(risks, expected, strict=True):
        state, detail = saved["mitigation_status"], saved["mitigation"]
        if state != "none":
            require("mitigations_sha256" in summary)
            if state == "ambiguous":
                require(detail is None and risk["aliases"])
            else:
                require(state in ("active", "expired") and _identifier(detail["advisory"])
                        in (risk["advisory"], *risk["aliases"]))
                _check_review_date(saved, today)
                if state == "active":
                    require("purl" not in detail)
                    mitigations.validate_policy({"schema_version": 1,
                                                 "mitigations": [dict(detail, purl=risk["purl"])]})
                else:
                    require(detail.keys() == {"advisory", "owner", "reference", "review_by"}
                            and mitigations._text(detail["owner"], 256) and mitigations._reference(detail["reference"]))
            risk.update(mitigation_status=state, mitigation=detail)
            risk["fix_status"], risk["next_action"] = mitigations._next_action(
                risk["plan_status"], risk["candidate_version"], state, detail)
        reach_explain._same(saved, risk)


def _action(fix, candidate, *, affected_target=False):
    if affected_target:
        require(candidate is None and fix in ("unknown", "fix_available", "no_fix_available"))
        return "review_affected_target"
    if fix == "no_fix_available":
        return "contain"
    if fix == "conflicting":
        return "resolve_conflict"
    return "verify_update" if candidate else "check_upstream"


def _dotnet_ref(target, purl):
    """Reconstruct the exact restore identity, including an optional runtime identifier."""
    from packageurl import PackageURL
    from scripts import nuget_assets

    require(type(target) is str and len(target) <= 257 and type(purl) is str and len(purl) <= 2048)
    framework, slash, rid = target.partition("/")
    require(nuget_assets.valid_target(framework, rid if slash else None))
    pkg = PackageURL.from_string(purl)
    require(pkg.type == "nuget" and not pkg.namespace and not pkg.qualifiers and not pkg.subpath
            and pkg.version and pkg.version.isascii() and pkg.name.isascii())
    return nuget_assets.component_ref(target, pkg.name, pkg.version)


def _visible_hints(brief):
    return {(entry["project_index"], entry["finding_index"], entry["component_ref"]): entry["application"]
            for entry in brief["entries"]}


def _check_npm_routes(summary, grouped, boms, hints, records):
    """Bind visible npm calls and bound the possible kinds of omitted calls by installation path."""
    from scripts import auto_links

    captures = {record["project_index"]: record for record in records}
    capacity = {"package_call": 0, "parent_call": 0}
    omitted_npm = False
    for number, project in enumerate(summary["projects"], 1):
        if not project["findings"]:
            continue
        record = captures[number]
        if not _capture_can_supply_sites(record["files"], record["gaps"], project["provider"]):
            continue
        manifest = project["manifest"]
        npm = project["provider"] == "npm"
        if npm:
            index = auto_links.prepare(boms[manifest], project)
        for position, row in enumerate(grouped[manifest], 1):
            for offset, ref in enumerate(row["component_refs"]):
                key = number, position, ref
                if not npm:
                    # Other providers retain the shared aggregate bound across both kinds.
                    if key not in hints:
                        for kind in capacity:
                            capacity[kind] += 1
                    continue
                if key in hints:
                    hint = hints[key]
                    if hint["sites"]:
                        require(type(hint["sites"]) is list and len(hint["sites"]) <= 5)
                        kind, sites = auto_links.link(row, ref, index, hint["sites"])
                        require(kind == hint["kind"] and sites == hint["sites"])
                else:
                    omitted_npm = True
                    if not isinstance(index, auto_links._Index):
                        continue
                    path = row["installation_paths"][offset]
                    if auto_links._npm_name(index, row, ref, path):
                        capacity["parent_call" if len(path["steps"]) > 1 else "package_call"] += 1
    return capacity if omitted_npm else None


def _entries(root, reader, summary, rows, analysis, *, selected=None):
    if not summary["projects"]:
        require(not rows and summary["exit_code"] == 3 and not summary["versions_checked"])
        return
    _, boms, *_ = watch._load(root, read=reader)
    plans = repair_rank._Reader(repair_rank._MAX_RUN)
    language = shadow_build.validate(summary, rows, boms)
    grouped = watch._by_project(rows)
    if selected is not None:
        _check_npm_routes(summary, grouped, boms, _visible_hints(selected), selected["application_calls"]["projects"])
    elif hasattr(analysis, "hints"):
        # The GitLab priority replay supplies visible hints only. Recheck aggregate claims
        # from the bounded job artifact when there are omitted installations.
        capacity = _check_npm_routes(summary, grouped, boms, analysis.hints, analysis.records)
        if capacity is not None:
            saved = repair_rank._Reader(_MAX_BRIEF_BYTES)
            brief, _ = saved(root / "sca-brief.json")
            require(brief["summary_sha256"] == reader(root / "summary.json")[1])
            reach_explain._same(brief["application_calls"]["projects"], analysis.records)
            require(_visible_hints(brief) == analysis.hints)
            for kind, limit in capacity.items():
                visible = sum(hint["kind"] == kind for hint in analysis.hints.values())
                require(brief["counts"][kind] <= visible + limit)
            saved.confirm()
    for number, project in enumerate(summary["projects"], 1):
        folder = root / f"project-{number:04d}"
        local, _ = reader(folder / "findings.json")
        reach_explain._same(local, grouped[project["manifest"]])
        risks, _ = reader(folder / "open-risks.json")
        plan, _ = plans(folder / "plan.json")
        _validate_risks(summary, local, plan, risks)
        index = fleet_sources._risk_index(risks)
        reach_explain._typescript_review(summary, project, project.get("static_evidence"))
        # Exhaust the iterator to check the static and test evidence counters too.
        for _ in reach_explain._project(project, local, boms[project["manifest"]]):
            pass
        if analysis and local:
            analysis.start(number, project, boms[project["manifest"]], summary)
        for position, row in enumerate(local, 1):
            purl, advisory = row["purl"], row["cve"]
            risk = index[purl, _identifier(advisory)]
            fix = risk["fix_status"]
            affected_target = risk["next_action"]["kind"] == "review_affected_target"
            action = _action(fix, risk["candidate_version"], affected_target=affected_target)
            review = row[language + "_call_evidence"] if language else row.get("reviewed_static_evidence")
            witnessed = {path["component_ref"] for path in review["witnesses"]} if review else set()
            negative_target = selected = None
            if language == "dotnet" and review["status"] == "no_path_found":
                # shadow_build already verified the unique resolved route against this target.
                negative_target = review["target"]
                selected = _dotnet_ref(negative_target, purl)
            elif language == "jvm" and project["provider"] == "gradle" and review["calls_evaluated"]:
                # validate_saved reconstructed these selections from the lock, runtime graph and classpath.
                selected, = (instance["component_ref"] for instance in row["gradle_build_evidence"]["instances"]
                             if instance["status"] == "selected")
            if selected is not None:
                require(selected in row["component_refs"])
            level = watch.severity(row) or "UNKNOWN"
            require(len(purl) <= 2048 and len(advisory) <= 256)
            for ref in row["component_refs"]:
                require(len(ref) <= 2048)
                state, value = ("unsupported", None) if not review else (review["status"], review["is_reachable"])
                if (state in _PATHS and ref not in witnessed) or (selected is not None and ref != selected):
                    state, value = "unknown", None
                item = {"project_index": number, "finding_index": position, "component_ref": ref,
                        "purl": purl, "advisory": advisory, "severity": level,
                        "status": state, "is_reachable": value, "runtime_proven": False,
                        "fix_status": fix, "candidate_version": risk["candidate_version"], "action": action}
                if affected_target:
                    item["plan_status"] = risk["plan_status"]
                if negative_target:
                    item["dotnet_review_target"] = negative_target
                elif selected is not None:
                    item["gradle_review_ref"] = selected
                if analysis:
                    item["application"] = analysis.match(row, ref)
                yield item
    plans.confirm()


def _priority(item):
    kind = item.get("application", {}).get("kind")
    return (item["severity"] != "CRITICAL", item["status"] not in _PATHS,
            item["action"] != "contain", -LEVELS.index(item["severity"]),
            {"package_call": 0, "parent_call": 1}.get(kind, 2))


def _brief(root, reader, analysis=None, *, selected=None):
    summary, digest = reader(root / "summary.json")
    fleet_sources._preflight(summary, reader.budget)
    require(summary["format"] == "depreach.ci" and summary["schema_version"] == 1
            and not summary["errors"] and not summary["applied"] and not summary.get("inventory_reused"))
    rows, checksum = reader(root / "findings.json")
    require(checksum == summary["findings_sha256"] and len(rows) == summary["findings"])
    policy = summary["policy"]
    require(type(policy["triggered"]) is bool and policy["new_only"] is False
            and "comparison" not in summary and "supply_chain" not in summary)
    if summary.get("verification") in ("failed", "blocked"):
        from scripts.ci import _matches_policy
        require(summary["exit_code"] == 3 and policy["fail_on"] in ("never", "any", "high", "critical")
                and policy["triggered"] == _matches_policy(rows, policy["fail_on"]))
    else:
        # The producer attaches failure reasons only to failed or blocked verification.
        require(summary.get("verification_reasons", []) == [])
        shadow_build.validate_policy(summary, rows)
    counts = dict.fromkeys(("affected_instances", "critical", "critical_with_path", "inconclusive", *_ACTIONS), 0)
    if analysis:
        counts.update(package_call=0, parent_call=0)

    def counted():
        for item in _entries(root, reader, summary, rows, analysis, selected=selected):
            critical = item["severity"] == "CRITICAL"
            counts["affected_instances"] += 1
            counts["critical"] += critical
            counts["critical_with_path"] += critical and item["status"] in _PATHS
            counts["inconclusive"] += item["status"] in ("unknown", "unsupported")
            counts[item["action"]] += 1
            if analysis and item["application"]["kind"] in ("package_call", "parent_call"):
                counts[item["application"]["kind"]] += 1
            yield item

    entries = nsmallest(_LIMIT, counted(), key=_priority)
    return {"format": "depreach.sca-brief", "schema_version": 1, "summary_sha256": digest,
            **({"application_calls": {"workflow_revision": analysis.revision, "projects": analysis.projects,
                                      "scope": "syntactic_import_calls"}} if analysis else {}),
            "scan_exit_code": summary["exit_code"], "policy_triggered": policy["triggered"],
            "coverage": summary["coverage"], "verification": summary.get("verification", "not_run"),
            "delivery": summary.get("delivery", {}).get("status"), "advisory_only": True,
            "counts": counts, "entries": entries, "omitted": counts["affected_instances"] - len(entries),
            "guidance": _ACTIONS}


_UNAVAILABLE = "Brief unavailable or invalid. Inspect the job evidence"
_REACHABILITY = {"unknown": None, "unsupported": None, "reviewed_static_path": None,
                 "reachable": True, "no_path_found": False}


def _validate_decision(brief):
    """Check the v1 decision inputs. This cannot authenticate the original scan."""
    require(type(brief) is dict and brief["format"] == "depreach.sca-brief"
            and type(brief["schema_version"]) is int and brief["schema_version"] == 1
            and brief["advisory_only"] is True and type(brief["policy_triggered"]) is bool
            and re.fullmatch("[0-9a-f]{64}", brief["summary_sha256"]))
    code = brief["scan_exit_code"]
    require(type(code) is int and code in (0, 1, 3)
            and brief["coverage"] in ("complete_for_inputs", "partial", "unknown")
            and brief["verification"] in ("not_run", "passed", "failed", "blocked"))
    rows, counts, omitted = brief["entries"], brief["counts"], brief["omitted"]
    # Earlier v1 reports did not distinguish rejected updates from missing hints.
    counts = {"review_affected_target": 0, **counts}
    total = counts["affected_instances"]
    require(type(total) is int and total >= 0 and type(omitted) is int
            and type(rows) is list and len(rows) == min(total, _LIMIT) and len(rows) + omitted == total)
    # Both severity and KEV gates require a finding with at least one installation.
    # Incomplete checks take precedence over either gate in ci._summarize.
    require(not brief["policy_triggered"] or (code != 0 and total > 0))
    require(code != 1 or total > 0)
    require(brief["verification"] not in ("failed", "blocked") or code == 3)
    visible = dict.fromkeys(("critical", "critical_with_path", "inconclusive", *_ACTIONS), 0)
    negative_targets = set()
    runtime_refs = {}
    scoped = any("dotnet_review_target" in row for row in rows)
    for row in rows:
        if scoped and row["status"] == "no_path_found":
            require("dotnet_review_target" in row)
        if "dotnet_review_target" in row:
            target = row["dotnet_review_target"]
            selected = _dotnet_ref(target, row["purl"])
            negative_targets.add(target)
            require(len(negative_targets) == 1)
            require(type(row["component_ref"]) is str
                    and re.fullmatch(r"depreach:nuget-assets:[a-f0-9]{64}", row["component_ref"]))
            require(row["status"] == ("no_path_found" if row["component_ref"] == selected else "unknown"))
        if "gradle_review_ref" in row:
            selected = row["gradle_review_ref"]
            require(not scoped and all(type(ref) is str and re.fullmatch(r"depreach:gradle:[1-9][0-9]{0,8}", ref)
                                       for ref in (selected, row["component_ref"])))
            key = row["project_index"], row["finding_index"]
            require(all(type(position) is int and position > 0 for position in key))
            require(runtime_refs.setdefault(key, selected) == selected)
            require(row["component_ref"] == selected or row["status"] == "unknown")
        status, fix, candidate = row["status"], row["fix_status"], row["candidate_version"]
        require(row["runtime_proven"] is False and row["is_reachable"] is _REACHABILITY[status]
                and row["severity"] in LEVELS)
        require(fix in ("unknown", "conflicting", "no_fix_available", "candidate", "fix_available")
                and (candidate is None or (type(candidate) is str and candidate))
                and (fix != "candidate" or candidate) and (not candidate or fix not in ("unknown", "no_fix_available")))
        if "plan_status" in row:
            require(row["plan_status"] == "candidate_has_findings")
        action = _action(fix, candidate, affected_target="plan_status" in row)
        require(row["action"] == action)
        visible[action] += 1
        visible["inconclusive"] += status in ("unknown", "unsupported")
        visible["critical"] += row["severity"] == "CRITICAL"
        visible["critical_with_path"] += row["severity"] == "CRITICAL" and status in _PATHS
    for name, value in visible.items():
        require(type(counts[name]) is int and value <= counts[name] <= value + omitted)
    require(sum(counts[key] for key in _ACTIONS) == total
            and counts["critical_with_path"] <= counts["critical"])


NEXT_STEPS = {
    "omitted": "Review all findings in the full report",
    "failed": "Investigate the failed or blocked checks",
    "mixed": "Test a temporary restriction, check evidence gaps and rescan all affected copies",
    "incomplete": "Resolve gaps in the scan",
    "resolve_conflict": "Reconcile conflicting fix evidence with the upstream advisory",
    "contain": "Test a temporary restriction in isolation and set a review deadline",
    "inconclusive": "Review the missing path evidence",
    "review_affected_target": "Review findings on the suggested release before testing an alternative",
    "check_upstream": "Check upstream for a fixed version",
    "passed": "Review the tested change and rescan all affected copies after merging",
    "verify_update": "Verify the proposed update in isolation",
    "review": "Review the scan and policy evidence",
}


def _unscoped_negative(row):
    # Older v1 briefs did not identify which installation the review covered.
    ref = row.get("component_ref")
    if row["status"] != "no_path_found" or type(ref) is not str:
        return False
    return ((ref.startswith("depreach:nuget-assets:") and "dotnet_review_target" not in row)
            or (ref.startswith("depreach:gradle:") and "gradle_review_ref" not in row))


def next_step(brief):
    """Return one fixed suggestion for a parsed brief, without changing the CI decision."""
    try:
        _validate_decision(brief)
    except (KeyError, TypeError, ValueError):
        return _UNAVAILABLE
    if brief["omitted"]:
        return NEXT_STEPS["omitted"]
    if brief["verification"] in ("failed", "blocked"):
        return NEXT_STEPS["failed"]
    counts = brief["counts"]
    # A passing update check cannot cover a separate finding without a patch.
    if brief["verification"] == "passed" and counts["contain"]:
        return NEXT_STEPS["mixed"]
    if brief["coverage"] != "complete_for_inputs" or brief["scan_exit_code"] == 3:
        return NEXT_STEPS["incomplete"]
    if counts["resolve_conflict"]:
        return NEXT_STEPS["resolve_conflict"]
    if counts["contain"]:
        return NEXT_STEPS["contain"]
    if counts.get("review_affected_target"):
        return NEXT_STEPS["review_affected_target"]
    if counts["inconclusive"] or any(_unscoped_negative(row) for row in brief["entries"]):
        return NEXT_STEPS["inconclusive"]
    if counts["check_upstream"]:
        return NEXT_STEPS["check_upstream"]
    if counts["verify_update"]:
        if brief["verification"] == "passed":
            return NEXT_STEPS["passed"]
        return NEXT_STEPS["verify_update"]
    return NEXT_STEPS["review"]


def _markdown(brief):
    # No paths, model text, package identifiers or advisory strings in the job summary.
    counts = brief["counts"]
    lines = ["### DepReach next actions", "",
             f"- Critical finding instances with a reviewed static path · **{counts['critical_with_path']}**",
             f"- Total critical instances · **{counts['critical']}**",
             f"- Unknown or unsupported call checks · **{counts['inconclusive']}**", ""]
    if any("dotnet_review_target" in entry for entry in brief["entries"]):
        lines += ["A negative IL result covers only the reviewed .NET target. "
                  "Other installations need their own review.", ""]
    if any("gradle_review_ref" in entry for entry in brief["entries"]):
        lines += ["JVM call results cover only the selected Gradle runtime installation. "
                  "Other configurations need their own review.", ""]
    if "application_calls" in brief:
        lines += [f"- Installations with a possible package API call · **{counts['package_call']}**",
                  f"- Installations with a call to a parent package · **{counts['parent_call']}**", "",
                  "Open `sca-brief.html` for local call sites and coverage gaps. "
                  "A parent call does not establish a call to its dependency.", ""]
    if counts["critical_with_path"]:
        lines.append("Review these paths before release. Confirm runtime conditions for each affected copy.")
    if brief["coverage"] != "complete_for_inputs" or brief["scan_exit_code"] == 3:
        lines.append("Resolve incomplete checks and inventory gaps before relying on this scan.")
    if brief["delivery"]:
        lines.append("Review the draft and the before and after checks in `verification.json`. "
                     "A draft does not close the risk. Rescan after merging. "
                     "Check the new scan's `summary.json` and `findings.json` for remaining risks.")
        if counts["affected_instances"] > 1:
            lines.append("Check which copies the draft changes. Each affected installation needs separate evidence.")
    if brief["verification"] in ("failed", "blocked"):
        lines.append("Update verification did not pass. Keep the original dependencies and inspect "
                     "`verification.json` before retrying.")
    lines.append("")
    for action, guidance in _ACTIONS.items():
        if counts[action]:
            lines.append(f"- **{counts[action]}** · {guidance}")
    lines.extend(["", "Static paths do not establish exploitability. The scanner controls the CI outcome.",
                  f"See `sca-brief.json` for per-installation actions. Omitted entries · {brief['omitted']}.", ""])
    return "\n".join(lines)


def _reject_number(_):
    # Version 1 uses integer counters and indexes only.
    raise ValueError


def next_step_main(args):
    """Read only stdin for both CLI entry points. Never echo an unexpected argument."""
    if len(args) == 1 and args[0] in ("-h", "--help"):
        print("usage: depreach next-step < sca-brief.json\n\n"
              "Read one UTF-8 brief (up to 8 MiB) from stdin and suggest a review step offline.\n"
              "Exit 0 for advice or 4 for invalid input. The original scan exit code still applies.")
        return 0
    try:
        require(not args)
        raw = sys.stdin.buffer.read(_MAX_BRIEF_BYTES + 1)
        require(len(raw) <= _MAX_BRIEF_BYTES)
        brief = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                           parse_constant=_reject_number, parse_float=_reject_number)
        suggestion = next_step(brief)
    except (AttributeError, OSError, RecursionError, TypeError, ValueError):
        suggestion = _UNAVAILABLE
    print(suggestion)
    return 4 if suggestion == _UNAVAILABLE else 0


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse diagnostics may include paths, revisions or unexpected input.
        raise ValueError("Invalid brief arguments")


def _comparison_run(root, revision, pin, budget, *, selection=False):
    """Reuse the GitLab brief binding and the full inventory behind its bounded preview."""
    from scripts.discovery import declaration_digest

    require(re.fullmatch("[0-9a-f]{40}", revision) and revision != "0" * 40)
    require(re.fullmatch("[0-9a-f]{64}", pin))
    saved = repair_rank._Reader(_MAX_BRIEF_BYTES)
    brief, digest = saved(root / "sca-brief.json")
    require(pin == digest)
    _validate_decision(brief)
    calls = brief["application_calls"]
    require(calls["workflow_revision"] == revision and calls["scope"] == "syntactic_import_calls")
    reader = fleet_sources._Reader(root, budget)
    summary, checksum = reader(root / "summary.json")
    require(checksum == brief["summary_sha256"] and summary["exit_code"] in (0, 1)
            and not {"delivery", "verification", "project_directory", "repair_evidence"} & summary.keys()
            and all(p["update"] == "not_requested" for p in summary["projects"]))
    baseline = _brief(root, reader, selected=brief if selection and not brief["omitted"] else None)
    for key in ("summary_sha256", "scan_exit_code", "policy_triggered", "omitted", "coverage"):
        reach_explain._same(brief[key], baseline[key])
    rows, _ = reader(root / "findings.json")
    budget.projects += len(summary["projects"])
    budget.occurrences += len(rows)

    def confirm():
        # Check the byte chain again, including same-size replacements on Windows.
        for source, name in ((saved, "sca-brief.json"), (reader, "summary.json"), (reader, "findings.json")):
            path = root / name
            state = source.states[path]
            require(declaration_digest(path, state[2], expected_file=state[:2]) == source(path)[1])
        saved.confirm()
        _confirm_report(root, reader)

    return {"summary": summary, "findings": rows}, confirm, brief, baseline


def _site_file_limit(files, gaps, provider):
    # A parser failure stops the JS/TS walk before that file supplies any calls.
    # Earlier files can each supply sites for multiple installations.
    if provider in ("npm", "yarn", "pnpm") and "node_parser_unavailable" in gaps:
        return max(0, files - 1)
    return files


def _capture_can_supply_sites(files, gaps, provider):
    """Bound visible and omitted hints by the same project-wide failures."""
    # Per-file parser gaps and exhausted match budgets can coexist with earlier calls.
    if not _site_file_limit(files, gaps, provider) or {
        "selection_ambiguous", "workspace_resolution", "ambiguous_python_inputs",
        "unsafe_file", "unsafe_path", "linked_entry", "directory_limit", "source_limit", "file_limit", "path_limit",
    }.intersection(gaps):
        return False
    # A Go witness can fail its own line check after another one matched.
    return provider == "go-list" or "inputs_changed" not in gaps


def _validate_call_sites(brief, summary):
    """Check visible sites against their own project's capture, without opening checkout files."""
    from scripts import auto_evidence

    records = brief["application_calls"]["projects"]
    require(type(records) is list)
    expected = [(i, project) for i, project in enumerate(summary["projects"], 1) if project["findings"]]
    require(len(records) == len(expected))
    captures = {}
    for ordinal, (record, (number, project)) in enumerate(zip(records, expected), 1):
        files, gaps = record["files"], record["gaps"]
        require(type(record["project_index"]) is int and record["project_index"] == number
                and record["manifest"] == project["manifest"] and record["input_sha256"] == project["input_sha256"]
                and type(files) is int and 0 <= files <= auto_evidence._MAX_FILES
                and type(gaps) is list and all(type(g) is str and g for g in gaps) and len(gaps) == len(set(gaps)))
        if files:
            # Even a project entirely outside the preview must have a possible capture.
            require(not {"project_limit", "no_application_sources", "unsupported_manifest",
                         "revision_unavailable", "source_unavailable"}.intersection(gaps))
            reach_explain._hash(record["snapshot_sha256"])
        else:
            require(gaps and "snapshot_sha256" not in record)
        if ordinal > auto_evidence._MAX_PROJECTS:
            require(not files and gaps == ["project_limit"])
        limit = _site_file_limit(files, gaps, project["provider"])
        captures[number] = (limit, set(gaps), {}, _capture_can_supply_sites(files, gaps, project["provider"]))

    for entry in brief["entries"]:
        limit, gaps, sources, eligible = captures[entry["project_index"]]
        hint = entry["application"]
        kind, sites = hint["kind"], hint["sites"]
        require(set(hint) == {"kind", "sites"} and type(sites) is list and len(sites) <= 5
                and kind in ("package_call", "parent_call", "unknown", "unsupported")
                and bool(sites) == (kind in ("package_call", "parent_call"))
                and (kind == "unsupported") == (gaps == {"unsupported_manifest"}))
        if not sites:
            continue
        require(eligible)
        for site in sites:
            require(type(site) is dict and set(site) == {"file", "line", "package", "symbol", "source_sha256"}
                    and all(type(site[key]) is str and site[key] for key in ("file", "package", "symbol"))
                    and type(site["line"]) is int and site["line"] > 0)
            digest = reach_explain._hash(site["source_sha256"])
            require(sources.setdefault(site["file"], digest) == digest and len(sources) <= limit)


def select_service(job, *, revision, brief_sha256, allowed_services):
    """Select a review position only. The host authenticates the job and supplies allowed directories."""
    from scripts import ci_components, evidence_bundle

    def abstain(reason):
        return {"status": "abstain", "reason": reason}

    if (type(allowed_services) is not tuple or not 1 <= len(allowed_services) <= 8
            or not all(ci_components.valid_path(path) for path in allowed_services)
            or len(set(path.casefold() for path in allowed_services)) != len(allowed_services)):
        return abstain("invalid_scope")
    try:
        require(type(job) is type(Path()) and job.is_absolute() and job.name)
        job = evidence_bundle._checked(evidence_bundle._absolute(job), (), directory=True)
        run, confirm, brief, baseline = _comparison_run(job, revision, brief_sha256, fleet_sources.Budget(),
                                                        selection=True)
        summary = run["summary"]
        if brief["omitted"] or summary["skipped"] or not summary["include_dev"]:
            return abstain("incomplete_scope")
        entries = brief["entries"]
        # Trusted local hints may change the order. Rebind every installation and action
        # to the scan, then apply the brief's priority before considering allowed scope.
        def identity(item):
            return item["project_index"], item["finding_index"], item["component_ref"]

        for field in ("verification", "delivery"):
            reach_explain._same(brief[field], baseline[field])
        _validate_call_sites(brief, summary)
        counts = dict(baseline["counts"])
        for kind in ("package_call", "parent_call"):
            counts[kind] = sum(entry["application"]["kind"] == kind for entry in entries)
        reach_explain._same(brief["counts"], counts)
        if not entries:
            return abstain("no_findings")
        plain = [{k: v for k, v in entry.items() if k != "application"} for entry in entries]
        reach_explain._same(sorted(plain, key=identity), sorted(baseline["entries"], key=identity))
        priorities = [_priority(entry) for entry in entries]
        require(priorities == sorted(priorities))
        if len(entries) > 1 and priorities[0] == priorities[1]:
            return abstain("ambiguous_priority")
        top = entries[0]
        if top["action"] != "verify_update" or not top["candidate_version"]:
            return abstain("priority_blocked")
        number, finding = top["project_index"], top["finding_index"]
        project = summary["projects"][number - 1]
        path = project["manifest"]
        directory, _, filename = path.rpartition("/")
        if directory not in allowed_services:
            return abstain("outside_scope")
        if (project["provider"], filename) not in (("npm", "package-lock.json"),
                                                  ("pinned_requirements", "requirements.txt")):
            return abstain("unsupported_service")
        selected = directory.casefold() + "/"
        for other in summary["projects"]:
            if other is project:
                continue
            sibling = other["manifest"].rpartition("/")[0].casefold() + "/"
            if sibling == "/" or sibling.startswith(selected) or selected.startswith(sibling):
                return abstain("ambiguous_service")
        refs = watch._by_project(run["findings"])[path][finding - 1]["component_refs"]
        require(refs.count(top["component_ref"]) == 1)
        installation = refs.index(top["component_ref"]) + 1
        confirm()
        return {"status": "review", "project_index": number, "finding_index": finding,
                "installation_index": installation}
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RuntimeError, OverflowError):
        return abstain("observation_unverified")


def _unverified_pin_loss(previous, current, resolved):
    """A partial requirements inventory cannot prove that a dependency was removed.

    A declaration in a sibling requirements.in is not a selected version.
    Compare only the pins captured in the same service's inventory.
    """
    from scripts import ci_diff

    losses = {}
    for row in resolved:
        losses.setdefault(row["manifest"], set()).add(row["purl"])
    old = {p["manifest"]: p for p in previous if p["provider"] == "pinned_requirements"}
    for project in current:
        path = project["manifest"]
        if path not in losses or path not in old or project["provider"] != "pinned_requirements":
            continue
        before = old[path]
        # An unchanged reason set can hide a lost pin behind another
        # unresolved line or a changed include.
        if (project["input_sha256"] != before["input_sha256"]
                and set(project["inventory_reasons"]) - {"transitive_closure_not_established"}):
            return True
        if project["completeness"] == "partial":
            added = set(project["packages"]) - set(before["packages"])
            replacements = {ci_diff._package(value).name for value in added}
            if any(ci_diff._package(value).name not in replacements for value in losses[path]):
                return True
    return False


def _compare_roots(previous, current):
    """The host authenticates the project, revisions and pins independently of either job."""
    from scripts import ci_diff, evidence_bundle

    old, project, before, previous_pin = previous
    new, current_project, after, current_pin = current
    require(re.fullmatch("[1-9][0-9]{0,18}", project) and project == current_project and before != after)
    require(Path(old).is_absolute() and Path(new).is_absolute())
    old = evidence_bundle._checked(evidence_bundle._absolute(old), (), directory=True)
    new = evidence_bundle._checked(evidence_bundle._absolute(new), (old,), directory=True)
    budget = fleet_sources.Budget()
    base, confirm_base, _, _ = _comparison_run(old, before, previous_pin, budget)
    head, confirm_head, _, _ = _comparison_run(new, after, current_pin, budget)
    diff = ci_diff.compare_runs(base, head)
    confirm_base()
    confirm_head()
    gaps = diff["coverage_regressions"]
    missing = {g["manifest"] for g in gaps if g["reason"] == "project_missing"}
    previous_projects = base["summary"]["projects"]
    result = {"previous_projects": len(previous_projects), "current_projects": len(head["summary"]["projects"]),
              "missing_previous_projects": [i for i, p in enumerate(previous_projects, 1)
                                            if ci_diff._relative(p["manifest"]) in missing]}
    # Return only fixed classifications and project indexes. Never print manifest names in a job log.
    reasons = {g["reason"] for g in gaps}
    if not diff["same_source"]:
        reasons.add("advisory_snapshot_changed_or_unknown")
    if base["summary"]["skipped"] or head["summary"]["skipped"]:
        reasons.add("skipped_inputs")
    if diff["uncertain"] or _unverified_pin_loss(previous_projects, head["summary"]["projects"], diff["resolved"]):
        reasons.add("uncertain_findings")
    if reasons or not diff["comparable"]:
        return dict(result, status="coverage_gap", reasons=sorted(reasons))
    return dict(result, status="comparable", resolved_findings=len(diff["resolved"]),
                remaining_findings=len(head["findings"]))


def _compare_roots_main(args):
    if args in (["-h"], ["--help"]):
        print("usage: python -m scripts.sca_brief --compare-roots "
              "--previous JOB PROJECT_ID REVISION BRIEF_SHA256 --current JOB PROJECT_ID REVISION BRIEF_SHA256\n"
              "Use trusted pins from one GitLab instance and absolute job directories. "
              "Partial Python pins need an observed replacement in the same inventory. "
              "Declarations alone cannot confirm a version. "
              "Exit 0 for comparable observations, 3 for a gap. Scan exits remain independent.")
        return 0
    try:
        parser = _Parser(prog="scripts.sca_brief", add_help=False, allow_abbrev=False)
        for flag in ("--previous", "--current"):
            parser.add_argument(flag, nargs=4, action="append", required=True)
        options = parser.parse_args(args)
        previous, = options.previous
        current, = options.current
        result = _compare_roots(previous, current)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, RuntimeError, OverflowError):
        result = {"status": "coverage_gap", "reasons": ["observation_unverified"]}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "comparable" else 3


def _local_analysis(args):
    from scripts import auto_evidence, evidence_bundle

    require("DEPREACH_CALLS_ROOT" not in os.environ and "DEPREACH_CALLS_REVISION" not in os.environ)
    parser = _Parser(prog="scripts.sca_brief", add_help=False, allow_abbrev=False)
    parser.add_argument("report")
    parser.add_argument("--calls-root", required=True, action="append")
    parser.add_argument("--calls-revision", required=True, action="append")
    options = parser.parse_args(args)
    workspace, = options.calls_root
    revision, = options.calls_revision
    for value in (options.report, workspace):
        require(not value.startswith(("//", "\\\\")) and Path(value).is_absolute() and Path(value).name)
    root = evidence_bundle._checked(evidence_bundle._absolute(options.report), (), directory=True)
    checkout = evidence_bundle._checked(evidence_bundle._absolute(workspace), (), directory=True)
    require(not checkout.is_relative_to(root))
    analysis = auto_evidence.Analysis(checkout, revision)
    require(analysis.revision is not None)
    return root, analysis


def _require_no_html(root):
    # A basic brief must never inherit an older application-call page or a dangling link.
    try:
        (root / "sca-brief.html").lstat()
    except FileNotFoundError:
        return
    raise FileExistsError


def main(argv=None):
    try:
        args = sys.argv[1:] if argv is None else argv
        if args[:1] == ["--compare-roots"]:
            return _compare_roots_main(args[1:])
        if "--next-step" in args:
            return next_step_main(args[1:] if args[0] == "--next-step" else args)
        if len(args) == 1 and args[0] in ("-h", "--help"):
            print("usage: python -I -m scripts.sca_brief REPORT [--calls-root CHECKOUT --calls-revision SHA]\n"
                  "Use absolute directories and a nonzero 40-digit lowercase hex revision.\n"
                  "For two trusted GitLab jobs use --compare-roots --help.\n"
                  "For an existing brief use --next-step < sca-brief.json.")
            return 0
        if len(args) == 1:
            root = Path(args[0])
            require(root.is_absolute() and ".." not in root.parts and not str(root).startswith(("//", "\\\\")))
            analysis = None
            if workspace := os.environ.get("DEPREACH_CALLS_ROOT"):
                from scripts import auto_evidence
                analysis = auto_evidence.Analysis(workspace, os.environ.get("DEPREACH_CALLS_REVISION", ""))
        else:
            root, analysis = _local_analysis(args)
        reader = fleet_sources._Reader(root, fleet_sources.Budget())
        paths = [root / "sca-brief.json", root / "sca-brief.md"]
        if analysis:
            from scripts import auto_report
            paths.append(root / "sca-brief.html")
        brief = _brief(root, reader, analysis)
        if not analysis:
            _require_no_html(root)
        with ci_explain._outputs(*paths) as streams:
            data, page = streams[:2]
            encoded = json.dumps(brief, indent=2, allow_nan=False)
            data.write(encoded)
            page.write(_markdown(brief))
            if analysis:
                streams[2].write(auto_report.render(brief))
            _confirm_report(root, reader)
            if not analysis:
                _require_no_html(root)
        if os.environ.get("DEPREACH_BRIEF_DIGEST") == "1":
            import hashlib
            print(hashlib.sha256(encoded.encode("utf-8")).hexdigest())
        return 0
    except Exception:
        # Never echo details from the scanned project into the runner's command stream.
        return 4


if __name__ == "__main__":
    sys.exit(main())
