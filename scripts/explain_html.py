"""Render the bounded, anonymous evidence in a DepReach explanation report."""
import base64
import hashlib
import re
from collections import Counter
from html import escape

from scripts import dependency_guidance


_STYLE = """
:root{color-scheme:light;--ink:#172e47;--muted:#52677b;--teal:#086f6e;--line:#d7e2e4;--tint:#e1f4ef}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:#f7f7f3;font:16px/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
header{background:#102641;color:#fff;border-top:4px solid #65d9c6}
header>div,main{max-width:1184px;margin:auto;padding:28px 32px}
h1,h2,h3,h4,p,dl,dd,ul{margin:0}
h1{font-size:clamp(28px,4vw,40px);line-height:1.15;letter-spacing:-.035em}
h2{font-size:20px;letter-spacing:-.02em}
h3,dt{font-size:13px;font-weight:600;color:var(--muted)}
h3{margin:0 0 10px;text-transform:uppercase;letter-spacing:.075em}
.row,.identity,.citations{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.row{justify-content:space-between}
.identity{color:#c8ddeb;font-size:14px;margin-bottom:20px}
.identity b{color:#fff;font-size:19px;letter-spacing:-.03em}
.identity b:before{content:"";display:inline-block;width:10px;height:10px;border:3px solid #65d9c6;
border-radius:50%;margin-right:9px;vertical-align:-1px}
#advisory{margin-top:12px;color:#d6e5f1;max-width:80ch;font-size:15px}
#status,.entry-status{display:inline-block;background:var(--tint);color:#075953;font-size:13px;
font-weight:700;border-radius:20px;padding:4px 12px}
#status.partial,.entry-status.error{background:#ffedcd;color:#79410b}
#status.preview,.entry-status.preview{background:#e2eefc;color:#23486c}
#budget,.entry,.notice,#empty{border:1px solid var(--line);border-radius:14px;background:white}
#budget{display:grid;grid-template-columns:repeat(5,1fr);padding:18px 0}
#budget div{padding:0 22px}
#budget div+div{border-left:1px solid var(--line)}
#budget dd{font-size:25px;font-weight:670;font-variant-numeric:tabular-nums}
.notice,#empty{padding:14px 20px;margin-top:14px;font-size:15px}
#preview-note{border-color:#b9dfd9;background:#edf9f6;color:#164e4b}
#omitted,.error-message{background:#fff5e3;color:#763f08;border-color:#eed6ac}
#omitted span{display:inline-block;margin-left:12px}
.entry,#empty{margin-top:24px}
.entry>.row{padding:17px 24px;border-bottom:1px solid var(--line)}
.content{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,2fr);gap:24px;padding:22px 24px}
.content>*,.facts>*,.row>*{min-width:0}
.evidence:only-child{grid-column:1/-1}
.opinion{line-height:1.65}
.citations{gap:7px;margin:12px 0 22px}
.citations a{color:#075953;font-weight:650;font-size:13px;background:var(--tint);border-radius:6px;padding:5px 9px;
text-decoration:underline;text-underline-offset:3px}
.citations a:hover,.citations a:focus-visible{background:var(--teal);color:white;outline:2px solid #075953}
.recommendations{padding-left:20px;font-size:15px}
.recommendations li+li{margin-top:6px}
.recommendations li::marker{color:var(--teal)}
.error-message{font-size:15px;border-radius:8px;padding:13px 15px}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,274px),1fr));gap:12px}
.fact{border:1px solid var(--line);border-radius:10px;padding:14px;background:#fbfcfc;scroll-margin:20px}
.fact:target{outline:3px solid var(--teal);outline-offset:1px;background:#eefaf7}
h4{font-size:15px;line-height:1.35;margin-bottom:10px}
h4 code{color:var(--teal);margin-right:8px}
.fact dl{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr);gap:5px 10px}
.fact dt{font-weight:450}
.fact dd{text-align:right;font-size:13px;font-weight:620;font-variant-numeric:tabular-nums}
footer{margin:20px 0;color:var(--muted);font-size:14px}
@media(max-width:940px){.content{grid-template-columns:minmax(0,1fr)}#budget div{padding:0 12px}}
@media(max-width:680px){header>div,main{padding:20px 14px}.identity{gap:9px}
#budget{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;padding:14px}
#budget div+div{border:0}#budget div{padding:0}#budget div:last-child{grid-column:1/-1}
.entry>.row,.content,.notice,#empty{padding:14px}h2{font-size:18px}.fact{padding:12px}
#omitted span{display:block;margin:4px 0 0}.entry{margin-top:16px}}
"""

_SCOPES = {
    "updates": ("Dependency updates", "Action", "action_index", "action number in the project’s plan.json"),
    "supply-chain": ("npm lockfile changes", "Event", "event_index", "event number in supply-chain.json"),
    "reachability": ("Reviewed reachability", "Finding", "finding_index", "finding number in the project’s findings.json"),
    "dependencies": ("Dependency paths", "Finding", "finding_index", "finding number in the project’s findings.json"),
}
_DEPENDENCY_FACTS = {
    "dependency_paths": ("e1", "Dependency paths", {
        "instances": "Package instances", "direct": "Direct", "transitive": "Transitive",
        "unknown": "Unknown", "max_depth": "Maximum path depth",
    }, {"alternate_parents": "Other parents recorded"}),
    "remediation_signals": ("e2", "Remediation signals", {"fix_hints": "Fix hints"},
                            {"inventory_complete": "Inventory complete", "lookup_complete": "Lookup complete"}),
    "dependency_limits": ("e3", "Dependency limits", {}, {
        "runtime_verified": "Runtime verified", "fix_verified": "Fix verified",
    }),
}
_REACH_FACTS = {
    "static_review": ("e1", "Static review"),
    "test_observation": ("e2", "Test observation"),
    "assessment_limits": ("e3", "Assessment limits"),
}
_FACTS = {
    "candidate": ("Update candidate", "ecosystem installed_version candidate_version plan_status advisory_count"),
    "inventory": ("Inventory", "provider completeness lookup_gaps inventory_gaps plain_pin direct transitive unknown"),
    "build_export": ("Build export", "roots_to_review paths_with_other_parents restore_targets compile_paths "
                     "runtime_paths provided_paths test_paths"),
    "proposal": ("Proposal", "project_status action_status blockers eligible_for_staging"),
    "open_risks": ("Open risks", "count fix_statuses mitigations"),
    "project_batch_rescan": ("Project rescan", "status removed_count remaining_count"),
    "run_batch_checks": ("Batch checks", "status before after"),
    "snapshot_selection": ("Release selection", "minimum_version selected_version boundary_count rejected_count"),
    "parent_updates": ("Parent updates", "parent_count proposed_count target_versions"),
    "unchanged_requirements": ("Unchanged npm requirements", "child_count installation_count"),
    "pnpm_graph": ("Verified pnpm graph", "incoming_requirements unchanged_children archives_verified frozen_install_verified"),
    "wheel_hashes": ("Declared wheel hashes", "update_includes_hash hashes_verified"),
    "maven_pin": ("Maven update", "managed_version release_pairs archives_verified"),
    "nuget_pin": ("NuGet package pin", "promoted_to_direct explicit_pin incoming_requirements "
                  "packages_checked archives_verified"),
    "lock_change": ("npm lock change", "kind version_relation"),
    "comparison": ("Comparison", "coverage project_gap_count compared added removed"),
    "supply_policy": ("Supply chain policy", "enabled triggered"),
}
_LABELS = {
    "maven-repository": "Local Maven repository", "managed_version": "Use dependencyManagement",
    "release_pairs": "POM and JAR pairs checked",
    "nuget": "NuGet", "maven-tree": "Maven dependency tree", "nuget-assets": "NuGet restore assets",
    "nuget-xml": "NuGet declarations", "roots_to_review": "Direct dependencies above affected packages",
    "pypi": "PyPI", "golang": "Go", "gomod": "go.mod", "go-list": "go list", "npm": "npm",
    "integrity_removed": "Strong integrity no longer confirmed", "install_script_added": "Install script added",
    "kind": "Change", "plain_pin": "Exact Python pin", "unknown": "Unknown", "fix_statuses": "Fix status",
    "advisory_count": "Advisories", "remaining_count": "Matches remaining", "removed_count": "Matches removed",
    "boundary_count": "Advisory limits", "rejected_count": "Releases rejected", "project_gap_count": "Project gaps",
}
_STEPS = {
    "review_constraints": "Review dependency constraints.",
    "check_release_metadata": "Check the release metadata.",
    "review_coverage": "Review gaps in coverage.",
    "review_rescan": "Review the rescan for remaining matches.",
    "run_isolated_tests": "Run the project tests in isolation.",
    "monitor_upstream": "Monitor upstream releases.",
    "review_mitigation": "Review the temporary mitigation.",
    "review_lock_change": "Compare the lockfile with the trusted base.",
    "verify_artifact": "Verify the package against a trusted digest.",
    "inspect_install_scripts": "Inspect the install scripts before running them.",
    "review_source": "Review the package source.",
}
_REACH_STEPS = {
    "review_advisory_conditions": "Check which runtime conditions the advisory requires.",
    "check_test_identity": "Confirm which build the tests exercised.",
    "collect_test_coverage": "Collect coverage from the relevant test run.",
    "extend_path_analysis": "Trace additional entry points to the reviewed target.",
    "verify_package_sources": "Compare the installed package sources with the reviewed artifacts.",
    "add_targeted_tests": "Add tests for the affected behavior.",
}
_DEPENDENCY_STEPS = {
    "review_direct_constraint": "Review the direct version constraint.",
    "review_parent_dependency": "Review the direct package at the start of each affected path.",
    "check_each_instance": "Check every copy of the affected dependency.",
    "compare_parent_paths": "Compare the other parent paths.",
    "collect_dependency_paths": "Collect the missing dependency paths.",
    "retry_advisory_lookup": "Repeat the incomplete advisory lookups.",
    "verify_registry_release": "Verify suggested releases against the registry.",
    "monitor_fix_hints": "Monitor upstream guidance for a fixed version.",
}
_ERRORS = {
    "missing_credentials": "Missing credentials.", "provider_http_error": "The provider returned an HTTP error.",
    "provider_unavailable": "The provider was unavailable.", "provider_refusal": "The provider declined the request.",
    "response_size_limit": "The response exceeded the size limit.",
    "incomplete_provider_response": "The provider returned an incomplete response.",
    "invalid_evidence_ids": "The evidence references could not be verified.",
    "invalid_next_steps": "The suggested steps could not be verified.",
}
_OMITTED = {"limit": "Request limit", "input_budget": "Input budget", "output_budget": "Output budget",
            "unscanned_project": "Unscanned projects", "unreviewed_finding": "Unreviewed findings"}


def _number(value):
    return str(value) if type(value) is int and 0 <= value < 10**12 else "Unknown"


def _value(value):
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, list):
        return ", ".join(_value(v) for v in value if not isinstance(v, list)) or "None reported"
    if isinstance(value, str):
        if re.fullmatch(r"v?[0-9]{1,5}(?:\.[0-9]{1,5}){0,3}", value):
            return value
        if value in _LABELS:
            return _LABELS[value]
        if re.fullmatch(r"[a-z][a-z0-9_]{0,80}", value):
            return value.replace("_", " ").capitalize()
    return _number(value)


def _capped_count(value):
    if type(value) is not int or value > 10000:
        return "Unknown"
    return "10,000+" if value == 10000 else _number(value)


def _reach_details(kind, values, ecosystem):
    status = values.get("status")
    if kind == "static_review":
        return [
            ("Ecosystem", _LABELS.get(ecosystem, "Unknown")),
            ("Status", "Reviewed static path" if status == "reviewed_static_path" else "Unknown"),
            ("Static paths", _number(values.get("paths"))),
            ("Package instances", _capped_count(values.get("instances"))),
        ]
    if kind == "test_observation":
        unit, reported, label = {
            "pypi": ("Python body lines", "body_line_reported", "Body line reported"),
            "npm": ("V8 function calls", "function_count_reported", "Function count reported"),
        }.get(ecosystem, ("Observations", "", "Unknown"))
        count = _capped_count(values.get("observations"))
        if status == "not_observed" and count == "0":
            label = "Not observed"
        elif not reported or status != reported or count in ("0", "Unknown"):
            label = "Not provided" if status == "not_provided" else "Unknown"
            count = "Unknown"
        return [("Status", label), (unit, count)]
    # A test observation cannot establish an advisory's runtime conditions.
    limits = [("Runtime proven", "runtime_proven"), ("Conditions evaluated", "conditions_evaluated"),
              ("Build identity verified", "build_identity_verified")]
    return [(label, "No" if values.get(key) is False else "Unknown") for label, key in limits] + [
        ("Runtime reachability", "Unknown")]


def _facts(entry, anchor, scope):
    rows = entry.get("evidence")
    if type(rows) is not list:
        return "", {}
    rows = [f for f in rows if isinstance(f, dict) and isinstance(f.get("kind"), str)
            and isinstance(f.get("value"), dict)]
    counts = Counter(f["id"] for f in rows if isinstance(f.get("id"), str))
    parts, links = [], {}
    if scope == "reachability":
        reviews = [f["value"] for f in rows if f["kind"] == "static_review" and f.get("id") == "e1"]
        ecosystem = reviews[0].get("ecosystem") if len(reviews) == 1 else None
        if ecosystem not in ("pypi", "npm"):
            ecosystem = None
    for number, fact in enumerate(rows, 1):
        kind, values = fact["kind"], fact["value"]
        key = fact.get("id")
        if scope == "dependencies" and kind in _DEPENDENCY_FACTS:
            expected, title, numbers, flags = _DEPENDENCY_FACTS[kind]
            details = [(label, _capped_count(values.get(k))) for k, label in numbers.items()]
            for field, label in flags.items():
                value = values.get(field)
                valid = value is False or (value is True and kind != "dependency_limits")
                details.append((label, _value(value) if valid else "Unknown"))
        elif scope == "reachability" and kind in _REACH_FACTS:
            expected, title = _REACH_FACTS[kind]
            details = _reach_details(kind, values, ecosystem)
        elif scope in ("updates", "supply-chain") and kind in _FACTS:
            expected = key
            title, fields = _FACTS[kind]
            if kind == "lock_change" and entry.get("manager") == "pnpm":
                title = "pnpm version declaration"
            details = [(_value(field), _value(values[field])) for field in fields.split() if field in values]
        else:
            continue
        if isinstance(key, str) and key == expected and re.fullmatch(r"e[1-9][0-9]?", key) and counts[key] == 1:
            target = f"{anchor}-{key}"
            links[key] = f'<a href="#{target}">{key} · {title}</a>'
        else:
            target, key = f"{anchor}-fact-{number}", "Unverified ID"
        parts.append(f'<section class="fact" id="{target}" tabindex="-1"><h4><code>{key}</code> {title}</h4><dl>')
        for label, value in details:
            parts.append(f'<dt>{label}</dt><dd>{value}</dd>')
        parts.append("</dl></section>")
    return "".join(parts), links


def _dependency_packet(entry):
    return {"scope": "dependency_paths_only", "includes_code": False, "evidence": entry.get("evidence")}


def _review(entry, links, scope):
    opinion = entry.get("opinion", {})
    if not isinstance(opinion, dict):
        return "", "invalid_explanation"
    strict = scope in ("reachability", "dependencies")
    ids = opinion.get("evidence_ids", [])
    if (not isinstance(ids, list) or not ids or not all(isinstance(k, str) and k in links for k in ids)
            or len(ids) != len(set(ids)) or (strict and len(ids) != 3)):
        return "", "invalid_evidence_ids"
    steps = opinion.get("next_steps", [])
    allowed = {"reachability": _REACH_STEPS, "dependencies": _DEPENDENCY_STEPS}.get(scope, _STEPS)
    if (not isinstance(steps, list) or len(steps) > (3 if strict else 5)
            or not all(isinstance(s, str) and s in allowed for s in steps)
            or (strict and (not steps or len(steps) != len(set(steps))))):
        return "", "invalid_next_steps"
    if scope == "dependencies":
        # Reconstruct the local text and context-dependent choices before display.
        choice = {"focus": steps[0], "next_steps": steps[1:], "evidence_ids": ids}
        try:
            expected = dependency_guidance.assessment(choice, _dependency_packet(entry))
        except ValueError as exc:
            return "", str(exc)
        if opinion != expected["opinion"]:
            return "", "invalid_explanation"
    summary = opinion.get("summary")
    if not isinstance(summary, str) or not summary.strip() or len(summary) > 1600 or not summary.isprintable():
        return "", "invalid_explanation"
    if set(re.findall(r"\be[0-9]+\b", summary, re.I)) - set(ids):
        return "", "invalid_evidence_ids"
    references = "".join(links[k] for k in ids)
    review = (f'<h3>AI explanation</h3><p class="opinion">{escape(summary)}</p>'
              f'<nav class="citations" aria-label="Cited evidence">{references}</nav>')
    if steps:
        items = "".join(f"<li>{allowed[s]}</li>" for s in dict.fromkeys(steps))
        review += f'<h3>Recommended checks</h3><ul class="recommendations">{items}</ul>'
    return review, None


_CONTINGENCIES = {
    ("dependencies", "no_hint"): "No fix hint was recorded. Check upstream guidance and trace the affected "
                                 "feature before choosing a temporary restriction.",
    ("reachability", "reviewed_path"): "If no verified update is available, check whether a feature flag can "
                                        "prevent the reviewed call under the advisory's runtime conditions.",
    ("updates", "unverified_update"): "Until an update passes verification, review whether the affected "
                                       "feature can be disabled or its inputs restricted.",
}


def _entry(entry, number, scope, preview):
    anchor = f"entry-{number}"
    facts, links = _facts(entry, anchor, scope)
    _, label, field, _ = _SCOPES[scope]
    heading = f'Project {_number(entry["project_index"])} · {label} {_number(entry[field])}'
    review, reason = "", None
    status = entry["status"]
    if status == "completed" and not preview:
        review, reason = _review(entry, links, scope)
    elif status != "preview" or not preview:
        reason = entry.get("reason") or "invalid_explanation"
    elif scope == "dependencies":
        try:
            dependency_guidance.task(_dependency_packet(entry))
        except ValueError:
            reason = "invalid_explanation"
    if reason:
        status = "error"
        message = _ERRORS.get(reason, "The explanation could not be verified.")
        review = f'<p class="error-message">{message}</p>'
    contingency = entry.get("contingency")
    if isinstance(contingency, str) and (advice := _CONTINGENCIES.get((scope, contingency))):
        review += (f'<h3>Local mitigation checklist</h3><p>{advice} Test both the restricted path and normal '
                   'behavior in isolation. Assign an owner and an expiry date. Keep the finding open and rescan '
                   'every affected installation after the repair.</p>')
    aside = f"<div>{review}</div>" if review else ""
    return (f'<article class="entry" id="{anchor}"><div class="row"><h2>{heading}</h2>'
            f'<span class="entry-status {status}">{status.capitalize()}</span></div>'
            f'<div class="content">{aside}<section class="evidence"><h3>Scanner evidence</h3>'
            f'<div class="facts">{facts}</div></section></div></article>'), status == "error"


def render(report: dict) -> str:
    """Keep the original exit code separate from the outcome of the optional review."""
    digest = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode("ascii")
    csp = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    scope, preview = report["scope"], report["dry_run"]
    title, _, _, source = _SCOPES[scope]
    if scope == "supply-chain":
        pnpm = sum(item.get("manager") == "pnpm" for item in report["entries"])
        if pnpm:
            title = ("pnpm" if pnpm == len(report["entries"]) else "npm + pnpm") + " lockfile changes"
    mode = "Request preview" if preview else "AI review"
    provider = {"openai": "OpenAI", "claude": "Claude", "deepseek": "DeepSeek"}.get(report["provider"], "")
    cards = [_entry(item, i, scope, preview) for i, item in enumerate(report["entries"], 1)]
    errors = sum(error for _, error in cards)
    omitted = report["omitted"]
    partial = report["status"] == "partial" or errors or omitted
    state = "partial" if partial else "preview" if preview else "completed"
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             f'<meta http-equiv="Content-Security-Policy" content="{csp}">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             f'<title>{title} · DepReach</title><style>{_STYLE}</style></head><body>',
             f'<header><div><div class="identity"><b>DepReach</b><span id="mode">{mode}</span>{provider}</div>',
             f'<div class="row"><h1>{title}</h1><span id="status" class="{state}">{state.capitalize()}</span></div>',
             '<p id="advisory">Advisory only. The original findings and scanner exit code are unchanged. '
             'A human reviewer decides whether to proceed.</p></div></header><main>',
             f'<dl id="budget"><div><dt>Entries</dt><dd>{len(cards)}</dd></div>',
             f'<div><dt>Errors</dt><dd>{errors}</dd></div>',
             f'<div><dt>Scanner exit code</dt><dd id="scan-exit">{_number(report["scan_exit_code"])}</dd></div>',
             f'<div><dt>Input characters</dt><dd class="input-chars">{_number(report["input_chars"])}</dd></div>',
             '<div><dt>Reserved output tokens</dt>'
             f'<dd class="output-tokens">{_number(report["reserved_output_tokens"])}</dd></div></dl>']
    if report["scan_exit_code"] == 1:
        reason = ("Review was previewed only." if preview else
                  "Some advice failed." if errors else
                  "Advice is incomplete." if partial or not cards else "Advice is optional.")
        parts.append(f'<p class="notice">Policy blocked the scan. {reason} '
                     'Discard advice from a different revision. Check each affected installation against '
                     'the original findings and rerun the same policy after changes.</p>')
    if scope == "reachability":
        parts.append('<p id="reach-limits" class="notice"><strong>Limits of this review</strong><br>'
                     'Static paths and test observations do not prove that the advisory’s runtime conditions hold. '
                     'Missing observations do not imply safety. Scanner policy is unchanged.</p>')
    if scope == "dependencies":
        parts.append('<p id="dependency-limits" class="notice"><strong>Limits of this review</strong><br>'
                     'Dependency paths do not prove runtime exposure. Fix hints require independent verification. '
                     'Scanner policy is unchanged.</p>')
    if preview:
        parts.append('<p id="preview-note" class="notice">No requests were sent. '
                     'The JSON file contains the exact request bodies.</p>')
    if omitted:
        parts.append('<p id="omitted" class="notice"><strong>Omitted</strong>')
        for key, count in omitted.items():
            parts.append(f'<span>{_OMITTED.get(key, "Other")} · {_number(count)}</span>')
        parts.append("</p>")
    if not cards:
        parts.append('<p id="empty">No entries were included in this report.</p>')
    parts.extend(card for card, _ in cards)
    parts.append(f'<footer>Find the project number in summary.json and the {source}.</footer></main></body></html>')
    return "".join(parts)
