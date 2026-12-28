"""Write a local, advisory-only action queue for a fresh full CI scan."""
from datetime import datetime, timezone
from heapq import nsmallest
import json
import os
from pathlib import Path
import sys

from scripts import ci_explain, fleet_sources, mitigations, reach_explain, remediation, repair_rank, shadow_build, watch
from scripts.build_calls import require
from scripts.mitigations import _identifier
from scripts.osv import LEVELS


_LIMIT = 100
_ACTIONS = {
    "contain": "Consider a temporary restriction on access to the affected feature. "
               "Reproduce the affected behavior in isolation and test the control against that case and normal use. "
               "Assign an owner and set a review deadline. Monitor upstream releases and keep the risk open.",
    "verify_update": "A candidate version alone does not prove a fix. Check every parent constraint. "
                     "Compare isolated tests before and after the update, then rescan all affected copies "
                     "before closing the risk.",
    "resolve_conflict": "Reconcile conflicting release or mitigation records with the upstream advisory.",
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
                require((mitigations._date(detail["review_by"]) < today) == (state == "expired"))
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


def _entries(root, reader, summary, rows, analysis):
    if not summary["projects"]:
        require(not rows and summary["exit_code"] == 3 and not summary["versions_checked"])
        return
    _, boms, *_ = watch._load(root, read=reader)
    plans = repair_rank._Reader(repair_rank._MAX_RUN)
    language = shadow_build.validate(summary, rows, boms)
    grouped = watch._by_project(rows)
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
            action = ("contain" if fix == "no_fix_available" else
                      "resolve_conflict" if fix == "conflicting" else
                      "verify_update" if risk["candidate_version"] else "check_upstream")
            review = row[language + "_call_evidence"] if language else row.get("reviewed_static_evidence")
            witnessed = {path["component_ref"] for path in review["witnesses"]} if review else set()
            level = watch.severity(row) or "UNKNOWN"
            require(len(purl) <= 2048 and len(advisory) <= 256)
            for ref in row["component_refs"]:
                require(len(ref) <= 2048)
                state, value = ("unsupported", None) if not review else (review["status"], review["is_reachable"])
                if state in _PATHS and ref not in witnessed:
                    state, value = "unknown", None
                item = {"project_index": number, "finding_index": position, "component_ref": ref,
                        "purl": purl, "advisory": advisory, "severity": level,
                        "status": state, "is_reachable": value, "runtime_proven": False,
                        "fix_status": fix, "candidate_version": risk["candidate_version"], "action": action}
                if analysis:
                    item["application"] = analysis.match(row, ref)
                yield item
    plans.confirm()


def _priority(item):
    kind = item.get("application", {}).get("kind")
    return (item["severity"] != "CRITICAL", item["status"] not in _PATHS,
            item["action"] != "contain", -LEVELS.index(item["severity"]),
            {"package_call": 0, "parent_call": 1}.get(kind, 2))


def _brief(root, reader, analysis=None):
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
        shadow_build.validate_policy(summary, rows)
    counts = dict.fromkeys(("affected_instances", "critical", "critical_with_path", "inconclusive", *_ACTIONS), 0)
    if analysis:
        counts.update(package_call=0, parent_call=0)

    def counted():
        for item in _entries(root, reader, summary, rows, analysis):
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


def _markdown(brief):
    # No paths, model text, package identifiers or advisory strings in the job summary.
    counts = brief["counts"]
    lines = ["### DepReach next actions", "",
             f"- Critical finding instances with a reviewed static path · **{counts['critical_with_path']}**",
             f"- Total critical instances · **{counts['critical']}**",
             f"- Unknown or unsupported call checks · **{counts['inconclusive']}**", ""]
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
        lines.append("Review the draft and test evidence. Rescan after merging before closing the risk.")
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


def main(argv=None):
    try:
        arg, = sys.argv[1:] if argv is None else argv
        root = Path(arg)
        require(root.is_absolute() and ".." not in root.parts and not str(root).startswith(("//", "\\\\")))
        reader = fleet_sources._Reader(root, fleet_sources.Budget())
        analysis = None
        paths = [root / "sca-brief.json", root / "sca-brief.md"]
        if workspace := os.environ.get("DEPREACH_CALLS_ROOT"):
            from scripts import auto_evidence, auto_report
            analysis = auto_evidence.Analysis(workspace, os.environ.get("DEPREACH_CALLS_REVISION", ""))
            paths.append(root / "sca-brief.html")
        brief = _brief(root, reader, analysis)
        with ci_explain._outputs(*paths) as streams:
            data, page = streams[:2]
            json.dump(brief, data, indent=2, allow_nan=False)
            page.write(_markdown(brief))
            if analysis:
                streams[2].write(auto_report.render(brief))
            reader.confirm()
        return 0
    except Exception:
        # Never echo details from the scanned project into the runner's command stream.
        return 4


if __name__ == "__main__":
    sys.exit(main())
