"""Offline comparison of baseline and advisory review priorities."""
import base64
import hashlib
from html import escape
import json


_STYLE = """
:root{color-scheme:light;--text:#142f48;--muted:#516579;--line:#d6e0e5;--green:#00675e}
*{box-sizing:border-box}
body{margin:0;color:var(--text);background:#f4f6f7;font:16px/1.5 system-ui,sans-serif;overflow-wrap:anywhere}
header{background:#10273d;color:white;border-top:4px solid #7ae2c8}
.wrap,main{max-width:1120px;margin:auto;padding:30px}
h1,h2,p,dl,dd,pre{margin:0}h1{font-size:clamp(29px,4vw,43px);line-height:1.15;letter-spacing:-.03em}
header p{max-width:74ch;color:#cfdee8;margin-top:12px}
h2{font-size:22px;margin:26px 0 7px;letter-spacing:-.025em}
.tag,dt{font-weight:680;letter-spacing:.07em;text-transform:uppercase;font-size:12px}
.tag{color:#8ce5cb;margin-bottom:12px}
dl,.panel,details{border:1px solid var(--line);border-radius:14px;background:white}
dl{display:grid;grid-template-columns:repeat(4,1fr);padding:19px;gap:14px}
dd{font-size:22px;font-weight:650}dt,p,small{color:var(--muted)}
small{display:block;font-size:13px;font-weight:400}
.panel,details{margin-top:16px;padding:18px}
.item{display:grid;grid-template-columns:1fr 1.65fr 1.25fr 1fr;gap:14px;padding:18px 0;align-items:center}
.item+.item{border-top:1px solid var(--line)}.item:first-child{padding-top:0}.item:last-child{padding-bottom:0}
b{color:var(--green)}strong{display:block}code,pre{font:14px/1.5 ui-monospace,monospace}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef3f6;padding:14px;border-radius:8px;margin-top:12px}
summary{cursor:pointer;font-weight:650}summary:focus-visible{outline:3px solid #00675e;outline-offset:4px}
footer{padding-top:22px;font-size:14px;color:var(--muted)}
@media(max-width:710px){dl,.item{grid-template-columns:1fr 1fr}.wrap,main{padding:18px}dd{font-size:19px}}
@media(max-width:390px){.item{grid-template-columns:1fr}}
"""


def _text(value):
    return escape(str(value))


def _repair_details(item):
    flags = item["features"]

    def count(field):
        return "100+" if flags[field] == 100 else _text(flags[field])

    relation = "Includes transitive changes" if flags["transitive"] else "No recorded transitive changes"
    tests = "Joint run tests" if flags["joint"] else "Run tests"
    return (f'<div><strong>Run {_text(item["run_index"])} · Project {_text(item["project_index"])}</strong>'
            f'<small>{_text(flags["ecosystem"])} · Changes {count("changes")} · Instances {count("instances")}</small>'
            f'<small>{relation} · {_text(item["evidence_id"])}</small></div>'
            f'<div><strong>Remaining {count("remaining")}</strong><small>Removed {count("removed")}</small>'
            f'<small>High or critical removed {count("high")}</small></div>'
            f'<div><strong>{tests}</strong><small>Before · {_text(flags["before"].replace("_", " "))}</small>'
            f'<small>After · {_text(flags["after"].replace("_", " "))}</small></div>')


def _run_summary(runs):
    rows = ['<h2>Original scans</h2><p>Runs follow input order. Each run contributes one path per round '
            'until the comparison is full. Review gaps in the original reports.</p><div class="panel">']
    for run in runs:
        counts = run["omitted"]
        rows.append(f'<div class="item"><strong>Run {_text(run["run_index"])}</strong>'
                    f'<div>Exit code {_text(run["scan_exit_code"])}'
                    f'<small>{_text(run["candidates"])} selected</small></div>'
                    f'<div>{_text(counts.get("unconfirmed_target", 0))} unconfirmed'
                    f'<small>{_text(counts.get("unreviewed_finding", 0))} unreviewed</small></div>'
                    f'<div>{_text(counts.get("limit", 0))} over limit</div></div>')
    return "".join(rows) + "</div>"


def _unresolved_summary(runs):
    unknown = sum(run["unresolved"] for run in runs)
    findings = sum(run["findings"] for run in runs)
    expanded = " open" if len(runs) <= 3 or not unknown else ""
    rows = [f'<details{expanded}><summary>Original scans · {unknown} unknown of {findings} findings</summary>'
            '<p>Each run contributes one unresolved finding per round. '
            'Exit codes and policy decisions belong to the original scans.</p><div>']
    for run in runs:
        counts, gate = run["omitted"], run["policy"]
        kev = "off" if run["kev_triggered"] is None else "matched" if run["kev_triggered"] else "no match"
        severity = "matched" if gate["triggered"] else "no match"
        coverage = "required" if gate["require_complete"] else "optional"
        rows.append(f'<div class="item"><div><strong>Run {_text(run["run_index"])}</strong>'
                    f'<small>Exit code {_text(run["scan_exit_code"])}</small></div>'
                    f'<div><strong>{_text(run["unresolved"])} unknown of {_text(run["findings"])}</strong>'
                    f'<small>{_text(run["candidates"])} selected · {_text(counts.get("limit", 0))} over limit</small>'
                    f'<small>Severity gate · {_text(gate["fail_on"])} · {severity}</small>'
                    f'<small>KEV gate · {kev}</small><small>Complete coverage {coverage}</small></div>'
                    f'<div>Path recorded · {_text(counts.get("witnessed", 0))}'
                    f'<small>No path found · {_text(counts.get("no_path_found", 0))}</small></div>'
                    f'<div>Unsupported · {_text(counts.get("unsupported", 0))}'
                    f'<small>Inventory only · {_text(counts.get("inventory_only", 0))}</small></div></div>')
    return "".join(rows) + "</div></details>"


def _unresolved_details(item):
    flags = item["features"]
    checks = [label for key, label in (("identity", "Check target identity"), ("bounded", "Review analysis limits"),
                                       ("dispatch", "Trace indirect calls")) if flags[key]]
    if flags["partial"]:
        checks.append("Review inventory and lookup gaps")
    if not checks:
        checks.append("Inspect the recorded limitations")
    counts = ["100+" if flags[key] == 100 else _text(flags[key]) for key in ("instances", "limitations")]
    return (f'<div><strong>Run {_text(item["run_index"])} · Project {_text(item["project_index"])}</strong>'
            f'<small>Finding {_text(item["finding_index"])} · {_text(item["evidence_id"])}</small>'
            f'<small>{_text(flags["language"])} · Unknown</small></div>'
            f'<div>{"<br>".join(checks)}</div>'
            f'<div>Instances · {counts[0]}<small>Limitations · {counts[1]}</small></div>')


def render(report):
    repairs = report.get("scope") == "repair_priority"
    unresolved = report.get("scope") == "unresolved_priority"
    title = "Repair review priority" if repairs else "Review priority"
    intro = ("Compare proposed updates by findings removed, remaining findings and test results." if repairs else
             "Compare the order of entry points and reviewed targets.")
    if unresolved:
        title = "Unresolved call reviews"
        intro = "Prioritize manual checks where the analyzer recorded an unknown call result."
    scans = (("Scan runs", len(report["scan_exit_codes"])) if "scan_exit_codes" in report
             else ("Scan exit code", report["scan_exit_code"]))
    digest = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode()
    csp = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             f'<meta http-equiv="Content-Security-Policy" content="{csp}">',
             '<meta name="viewport" content="width=device-width,initial-scale=1">',
             f'<title>DepReach · {title}</title><style>{_STYLE}</style></head><body>',
             '<header><div class="wrap"><div class="tag">DepReach · Advisory comparison</div>',
             f'<h1>{title}</h1>',
             f'<p>{intro} A suggestion cannot change a finding, '
             'close a risk or authorize a repair.</p></div></header><main><dl>']
    for label, value in (("Status", report["status"]), ("Candidates", len(report["candidates"])),
                         ("Positions changed", report["positions_changed"]), scans):
        parts.append(f'<div><dt>{label}</dt><dd>{_text(value)}</dd></div>')
    parts.append('</dl>')
    messages = {
        "completed": "The proposed order passed local validation. The original scan remains unchanged.",
        "preview": "Offline preview. No request was sent. The baseline order is shown below.",
        "skipped": "No request was sent. The baseline is unchanged.",
        "abstained": "The model abstained. The baseline is unchanged.",
        "error": "The model result was unavailable or invalid. The baseline is unchanged.",
    }
    parts.append(f'<section class="panel"><p>{messages[report["status"]]}</p>')
    if "reason" in report:
        parts.append(f'<p>Reason · <code>{_text(report["reason"])}</code></p>')
    if "next_check" in report:
        parts.append(f'<p>Suggested next check · {_text(report["next_check"].replace("_", " "))}</p>')
    if unresolved:
        parts.append('<p>Only disposable IDs, the adapter, capped counts and fixed flags enter the request. '
                     'Original decisions, reason text, names and code stay local.</p></section>')
        parts.append(_unresolved_summary(report["runs"]))
        parts.append('<h2>Review queue</h2><p>Use the project and finding numbers in the original run, '
                     'starting at 1. Each row covers a finding across all its installations. '
                     'Counts marked 100+ mean 100 or more. Suggested checks do not establish a call path.</p>')
    elif repairs:
        codes = " · ".join(f'Run {i} exit code {_text(code)}' for i, code in enumerate(report["scan_exit_codes"], 1))
        parts.append('<p>Provider inputs use disposable IDs, ecosystem, capped counts, transitive changes '
                     'and run-level test results. Package names, versions, file paths and source stay local.</p>'
                     f'<p>{codes}</p></section><h2>Review queue</h2>'
                     '<p>Runs follow input order. Project numbers start at 1 within each run. '
                     'Each row groups all proposed changes for one project. Joint test results cover multiple '
                     'projects together. Counts marked 100+ mean 100 or more.</p>')
    else:
        parts.append('<p>Provider inputs are limited to disposable IDs, the adapter, path and test categories, '
                     'depth, duplicate installations and gaps. Names, file paths and source stay local.</p></section>')
        if "runs" in report:
            parts.append(_run_summary(report["runs"]))
        parts.append('<h2>Review queue</h2>'
                     '<p>Positions refer to the current candidate set. Project and finding numbers start at 1. '
                     'Each installation has its own evidence.</p>')
    index = {row["id"]: row for row in report["candidates"]}
    ranks = {item: i for i, item in enumerate(report["baseline_order"], 1)}
    if index:
        parts.append('<div class="panel">')
    for rank, key in enumerate(report["proposed_order"], 1):
        item = index[key]
        place = f"Suggested #{rank}" if report["status"] == "completed" else f"#{rank}"
        parts.append(f'<article class="item"><div><b>{place}</b>'
                     f'<small>Baseline #{ranks[key]} · {_text(key)}</small></div>')
        if repairs:
            parts.append(_repair_details(item) + '</article>')
            continue
        if unresolved:
            parts.append(_unresolved_details(item) + '</article>')
            continue
        flags = item["features"]
        witness = item["witness_index"]
        detail = f'Witness {_text(witness)}' if witness else "No recorded path"
        context = []
        if witness:
            depth = flags["depth"]
            context.append(f'{_text(depth)}{"+" if depth == 64 else ""} steps')
        if flags["gaps"]:
            context.append("Evidence gaps")
        if flags["duplicates"]:
            context.append("Multiple installations")
        notes = f'<small>{" · ".join(context)}</small>' if context else ""
        target = _text(item["target_index"]) if item["target_index"] is not None else "from witness"
        source = f'Run {_text(item["run_index"])} · ' if "run_index" in item else ""
        parts.append(f'<div><strong>{source}Project {_text(item["project_index"])} · Finding {_text(item["finding_index"])}</strong>'
                     f'<small>Entry {_text(item["entry_index"])} · Copy {_text(item["instance_index"])} · '
                     f'Target {target}</small></div><div><strong>{detail}</strong>'
                     f'<small>{_text(flags["language"])} · {_text(flags["path_status"])}</small>{notes}</div>'
                     f'<div><strong>Test evidence</strong><small>{_text(flags["test_status"].replace("_", " "))}'
                     f' · {_text(item["evidence_id"])}</small></div></article>')
    if index:
        parts.append('</div>')
    elif repairs:
        parts.append('<p class="panel">No eligible repair proposals. Check the original scan reports.</p>')
    elif unresolved:
        parts.append('<p class="panel">No eligible unknown call results. Review the coverage of each scan.</p>')
    else:
        parts.append('<p class="panel">No eligible reviewed targets. Check the original report and catalog.</p>')
    if report["omitted"]:
        parts.append('<h2>Outside this comparison</h2><ul>')
        for reason, count in sorted(report["omitted"].items()):
            parts.append(f'<li>{_text(reason.replace("_", " "))} · {_text(count)}</li>')
        parts.append('</ul>')
    if "body" in report:
        body = _text(json.dumps(report["body"], indent=2))
        parts.append(f'<details><summary>Inspect the outbound request</summary><pre>{body}</pre></details>')
    reminder = ("Review the original scan and test results before applying any update." if repairs else
                "Runtime conditions remain unverified.")
    parts.append(f'<footer>{_text(report["provider"])} · {_text(report["model"])} · '
                 f'Requests {_text(report["requests"])} · Reserved output tokens {_text(report["reserved_output_tokens"])}'
                 f' · {_text(report["elapsed_ms"])} ms<br>Policy · {_text(report["policy"])} · '
                 f'{reminder}</footer></main></body></html>')
    return "".join(parts)
