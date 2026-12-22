"""A portable, self-contained view over a CI run. All project data is plain text."""
import base64
import hashlib
import html
import json
import re
from collections import Counter
from itertools import chain, islice

from scripts.discovery import check_path
from scripts.scan_summary import atomic_output

_LIMIT = 1000
_ARTIFACT_BYTES = 8_000_000

_STYLE = """
:root{color-scheme:light;--ink:#152945;--muted:#52647b;--line:#dbe4ec;--teal:#086f6e}
*{box-sizing:border-box}body{margin:0;color:var(--ink);background:#f5f8fb;font:15px/1.5 system-ui,sans-serif}
main,header>div{max-width:1120px;padding:24px;margin:auto;overflow-wrap:anywhere}header{background:#102641;color:#fff}
header>div,.bar,.title,.filters,.row,.identity{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
header>div,.title,.row{justify-content:space-between}.brand{font-weight:750;font-size:19px;letter-spacing:-.4px}
.brand svg{vertical-align:middle;margin-right:10px}header small{color:#c9ddef}
h1,h2,p{margin:0}h1{font-size:clamp(24px,4vw,36px);letter-spacing:-1px}h2{font-size:21px;letter-spacing:-.35px}
small,.sub{color:var(--muted);font-size:13px}.stats{display:grid;grid-template-columns:repeat(4,1fr);
gap:1px;background:var(--line);border:1px solid var(--line);border-radius:14px;overflow:hidden;margin:22px 0}
.stats div{background:white;padding:18px 22px}.stats strong{font-size:28px;display:block;font-variant-numeric:tabular-nums}
.panel,details{border:1px solid var(--line);background:#fff;border-radius:12px;margin:12px 0}
.panel{padding:18px 20px}summary{cursor:pointer;padding:16px 18px;font-weight:600;overflow-wrap:anywhere}
details[open] summary{border-bottom:1px solid var(--line)}.body{padding:16px 20px;overflow-wrap:anywhere}
.tag{background:#e8eff7;color:#364f70;font-size:12px;border-radius:6px;padding:4px 8px;display:inline-block;font-weight:650}
.high,.critical,.failed,.error,.policy_failed{background:#ffe5e3;color:#9e2829}
.partial,.incomplete,.medium,.blocked,.incomplete_constraints{background:#fff1cf;color:#835010}
.passed,.complete_for_inputs,.written{background:#dcf4ef;color:#09635a}
.row{padding:10px 0}.row+.row{border-top:1px solid #e8edf2}
.bar>*,.row>*,.title>*{min-width:0}.project+.project,.project+.row{border-top:1px solid var(--line)}
.project{padding:5px 0}.proposal{border-left:3px solid #459b98;padding-left:14px;margin:6px 0 16px}
.proposal p+p,.action+.action{margin-top:5px}
.action{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}
.action code{min-width:0}.action strong{font-size:13px;color:var(--teal)}
.decision{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:12px 0}
.decision div{background:#f2f6fa;padding:10px 14px;border-radius:8px}
.decision small{display:block;margin-bottom:4px}.decision code{font-size:15px;font-weight:600}
.source+.source{margin-top:12px;border-top:1px solid var(--line);padding-top:12px}
.source code{display:block;color:var(--muted)}
.label{font-size:12px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.7px;margin:14px 0 4px}
code,.mono{font:13px/1.6 ui-monospace,Consolas,monospace;overflow-wrap:anywhere;white-space:normal}
.path{margin:5px 0;padding:8px 12px;border-left:3px solid #52b6ac;background:#eff8f8}
input,select{background:white;color:var(--ink);padding:10px 12px;border-radius:7px;border:1px solid #b6c6d6;font:inherit}
input{flex:1;min-width:180px}input:focus,select:focus,summary:focus-visible{outline:3px solid #9eddd5}
.filters{margin:14px 0}.section{margin-top:28px}summary .tag{margin:0 6px}
footer{padding:25px 0;font-size:13px;color:var(--muted)}[hidden]{display:none}
@media(max-width:640px){.stats{grid-template-columns:1fr 1fr}.stats div{padding:12px}
main,header>div{padding:16px}.filters{gap:7px}.filters>*{width:100%}.body,summary,.panel{padding:14px}
.decision{grid-template-columns:1fr;gap:5px}.action{gap:4px}.action strong{width:100%}
.proposal{padding-left:10px}.bar,.row{gap:8px}.tag{max-width:100%}}
"""
_SCRIPT = """
const search = document.getElementById('search');
const level = document.getElementById('level');
const cards = Array.from(document.querySelectorAll('.finding'), card => ({
  card, text: card.textContent.toLowerCase()
}));
function filter(){
  let count = 0;
  const query = search.value.toLowerCase().trim();
  for(const {card, text} of cards){
    const show = (!level.value || card.dataset.level===level.value) && text.includes(query);
    card.hidden = !show;
    if(show) count++;
  }
  document.getElementById('count').textContent = count + ' of ' + cards.length + ' shown';
  document.getElementById('no-match').hidden = count !== 0;
}
if(search && level){
  search.addEventListener('input', filter);
  level.addEventListener('change', filter);
  filter();
}
"""


def _text(value, limit=512):
    plain = str(value if value is not None else "unknown")
    return html.escape(plain[:limit] + ("…" if len(plain) > limit else ""))


def _words(value):
    return _text(value).replace("_", " ")


def _tag(value):
    key = str(value).lower()
    style = key if key in {"high", "critical", "failed", "error", "policy_failed", "partial", "incomplete",
                           "medium", "blocked", "incomplete_constraints", "passed", "complete_for_inputs",
                           "written", "metadata_only"} else "neutral"
    return f'<span class="tag {style}">{_words(value)}</span>'


def _hash(content):
    return base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()


def _sources(summary):
    parts = ['<details class="sources"><summary>Data sources</summary><div class="body">']
    for purpose, source in [("Advisories", summary.get("advisories", {})),
                            *(("Releases", item) for item in summary.get("releases", {}).values())]:
        name = source.get("source")
        label = {"osv": "OSV", "pypi": "PyPI", "vdb": "VDB", "npm": "npm"}.get(name, "Unknown")
        parts.append(f'<div class="source"><strong>{purpose} · {label}</strong> {_tag(source.get("mode"))}')
        if source.get("update"):
            parts.append(' Database refresh ' + _tag(source["update"]))
        if "records" in source:
            parts.append(f' · {_text(source["records"])} records')
        if "snapshot_time" in source or source.get("mode") == "snapshot":
            parts.append(f'<p>Snapshot date · {_text(source.get("snapshot_time") or "unavailable")}</p>')
        if source.get("sha256"):
            parts.append(f'<code>SHA-256 · {_text(source["sha256"])}</code>')
        parts.append('</div>')
    return "".join(parts) + '</div></details>'


def _artifact(output, directory, name):
    """Only read small, regular files from this run's generated project directories."""
    if not re.fullmatch(r"project-[0-9]{4,}", directory):
        return None
    path = output / directory / name
    try:
        check_path(path)
        if path.is_file() and path.stat().st_size <= _ARTIFACT_BYTES:
            with path.open("rb") as stream:
                raw = stream.read(_ARTIFACT_BYTES + 1)
            if len(raw) <= _ARTIFACT_BYTES:
                result = json.loads(raw)
                if isinstance(result, list if name == "open-risks.json" else dict):
                    return result
    except (OSError, ValueError, RecursionError):
        pass
    return None


def _reasons(values):
    return ", ".join(_words(item) for item in values[:10]) + ("…" if len(values) > 10 else "")


def _attempts(evidence):
    if "parent_search" in evidence or evidence.get("strategy") == "parent_upgrade":
        title, search = "Parent upgrade", evidence.get("parent_search", evidence)
    elif "alternative_search" in evidence or "attempts" in evidence:
        title, search = "Compatible release search", evidence.get("alternative_search", evidence)
    else:
        return ""
    notes = [f'<strong>{title}</strong> · Attempts {_text(search.get("attempts"))}']
    blocked = [search["reason"]] if search.get("reason") else []
    if search is not evidence:
        for action in search.get("actions", [])[:10]:
            blocked.extend(action.get("reasons", [])[:10])
    if blocked:
        notes.append(_reasons(list(dict.fromkeys(blocked))))
    counts = Counter(search.get("rejected", {}))
    counts.update(item["reason"] for item in search.get("rejections", []))
    if counts:
        notes.append("Rejected · " + ", ".join(f"{_words(k)} × {_text(v)}" for k, v in counts.most_common(10)))
    return '<p class="search">' + " · ".join(notes) + '</p>'


def _proposed(action, eligible):
    return eligible and action.get("status") == "proposed" and bool(action.get("target_purl"))


def _proposal(evidence, eligible):
    parts = ['<div class="proposal">']
    if evidence.get("verification") == "metadata_only":
        parts.append('<p>Release checks ' + _tag("metadata_only") + ' · Package archives were not verified.</p>')
    if evidence.get("reason") or evidence.get("kind"):
        parts.append(f'<p>Update stopped · {_words(evidence.get("reason") or evidence["kind"])}</p>')
    direct = evidence.get("direct_reasons", [])
    if evidence.get("direct_reason"):
        direct = [evidence["direct_reason"]]
    if direct:
        parts.append('<p>Direct update blocked · ' + _reasons(direct) + '</p>')
    parts.append(_attempts(evidence))
    constraints = evidence.get("constraints", {})
    for key in ("missing_requires_dist", "unresolved_dependencies"):
        if constraints.get(key):
            parts.append(f'<p>Incomplete constraints · {_words(key)} ({len(constraints[key])})</p>')
    actions = evidence.get("actions", [])
    for action in actions[:30]:
        role = "Parent" if action.get("role") == "parent" else "Dependency"
        parts.append(f'<div class="action"><strong>{role}</strong><code>{_text(action.get("purl"))}</code>')
        if _proposed(action, eligible):
            parts.append(f' → <code class="target">{_text(action["target_purl"])}</code>')
            if action.get("locations"):
                parts.append(f'<small>Installations · {len(action["locations"])}</small>')
        else:
            reasons = action.get("reasons", [])
            parts.append(_tag("blocked") + (" " + _reasons(reasons) if reasons else ""))
        parts.append('</div>')
    if len(actions) > 30:
        parts.append('<p>Showing 30 changes. See proposal.json for all decisions.</p>')
    rescan = evidence.get("rescan")
    if rescan:
        parts.append(f'<p class="rescan">Proposed inventory rescan {_tag(rescan["status"])}'
                     f' · {_text(rescan["versions_checked"])} versions checked'
                     f' · {len(rescan["removed"])} matches removed · {len(rescan["remaining"])} remaining</p>')
    elif actions:
        parts.append('<p class="rescan">Proposed inventory rescan ' + _tag("not_run") + '</p>')
    return "".join(parts) + '</div>'


def _project(output, project, applied, risks, proposals):
    name = project["manifest"]
    reasons = project.get("inventory_reasons", []) + project.get("lookup_issues", [])
    update = project.get("update", "failed")
    parts = [f'<article class="project"><div class="row"><div><code>{_text(name)}</code>'
             f'<p class="sub">{_reasons(reasons)}</p></div>'
             f'<div>{_tag(project.get("completeness", "error"))} {_tag(update)} '
             f'{_tag("written" if name in applied else "not_written")}</div></div>']
    if project.get("status") == "scanned":
        directory = project["artifacts"]
        if project.get("findings"):
            items = _artifact(output, directory, "open-risks.json")
            if items is None:
                parts.append('<p>Risk details unavailable. See open-risks.json.</p>')
            for item in items or []:
                for advisory in (item["advisory"], *item["aliases"]):
                    key = name, item["purl"], advisory
                    if key in risks:
                        risks[key] = item
        if update not in ("not_requested", "incomplete_inputs"):
            evidence = _artifact(output, directory, "proposal.json")
            if evidence is None:
                parts.append('<p>Update details unavailable. See proposal.json.</p>')
            else:
                eligible = update == "proposed" and evidence.get("apply_eligible") is True
                parts.append(_proposal(evidence, eligible))
                for action in evidence.get("actions", []):
                    key = name, action.get("purl")
                    if key in proposals:
                        proposals[key] = action, eligible
    return "".join(parts) + '</article>'


def _decision(row, risk, proposal, applied):
    action, eligible = proposal or ({}, False)
    hint = risk.get("candidate_version") if risk else None
    if not hint:
        for floor in action.get("advisory_floors", []):
            if floor["id"] == row.get("cve"):
                hint = floor["fixed_version"]
                break
    selected = _proposed(action, eligible)
    target = action.get("candidate_version") if selected else None
    written = "written" if selected and row["manifest"] in applied else "not_written"
    if proposal is None and row["manifest"] in applied:
        # A file-level write alone cannot identify which package changed.
        written, target = "unknown", "Unavailable"
    return ('<div class="decision">'
            f'<div><small>Advisory hint</small><code>{_text(hint or "Unavailable")}</code></div>'
            f'<div><small>Proposed version</small><code>{_text(target or "None")}</code></div>'
            f'<div><small>Checkout</small>{_tag(written)}</div></div>')


def _finding(row, risk, proposal, applied):
    level = str(row.get("severity") or "UNKNOWN").upper()
    if level not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        level = "UNKNOWN"
    title = f'{_text(row.get("package"))} <code>{_text(row.get("installed_version"))}</code>'
    body = [f'<details class="finding" data-level="{level}"><summary>{_tag(level)} {title} '
            f' · {_text(row.get("cve"))}</summary><div class="body">',
            f'<code>{_text(row["manifest"])}</code><p>{_text(row.get("description", ""), 4096)}</p>',
            '<div class="label">Open risk in original input</div>', _decision(row, risk, proposal, applied),
            '<div class="label">Dependency evidence</div>']
    paths = row.get("installation_paths", row.get("dependency_paths", []))
    for path in paths[:10]:
        steps = path.get("steps", [])
        explanation = " → ".join(_text(step["purl"], 180) for step in steps[:24]) if steps else _reasons(path["reasons"])
        if len(steps) > 24 or path.get("truncated"):
            explanation += " → …"
        body.append(f'<div class="path"><code>{explanation}</code><br>'
                    f'<small>{_text(path["component_ref"])}</small></div>')
    if not paths:
        body.append('<p>Path unavailable</p>')
    if len(paths) > 10:
        body.append('<p>Showing 10 paths. See findings.json for the full list.</p>')
    if risk:
        body.append('<div class="label">Original recommendation</div>' + _tag(risk["fix_status"]))
        body.append('<p>' + _words(risk["next_action"]["kind"]).capitalize() + '</p>')
        detail = risk.get("mitigation")
        if detail:
            body.append(f'<p>Mitigation {_tag(risk["mitigation_status"])} · {_text(detail["owner"])} '
                        f'· review by {_text(detail["review_by"])}</p>')
            body.extend(f'<p>{_text(item)}</p>' for item in detail.get("measures", [])[:10])
    body.append('</div></details>')
    return "".join(body)


def _section(parts, rows, budget, reference):
    """Keep complete, well-formed cards within a UTF-8 byte budget."""
    for index, detail in enumerate(rows):
        budget -= len(detail.encode("utf-8"))
        if index >= _LIMIT or budget < 0:
            parts.append(f'<p>Display limit reached. See {reference} for the complete list.</p>')
            break
        parts.append(detail)


def write_report(output, summary, rows):
    """Render bounded finding details. JSON remains the complete record."""
    source = summary.get("advisories", {})
    applied = set(summary["applied"])
    policy = "triggered" if summary["policy"]["triggered"] else summary["policy"]["fail_on"]
    csp = (f"default-src 'none'; script-src 'sha256-{_hash(_SCRIPT)}'; "
           f"style-src 'sha256-{_hash(_STYLE)}'; base-uri 'none'; form-action 'none'")
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             f'<meta http-equiv="Content-Security-Policy" content="{csp}">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             f'<title>DepReach · Dependency review</title><style>{_STYLE}</style></head><body>',
             '<header><div><span class="brand"><svg width="26" height="28" viewBox="0 0 28 28" aria-hidden="true">'
             '<path d="M5 5L22 14L5 23Z" stroke="#7ee0cf" fill="none" stroke-width="2"/>'
             '<g fill="#7ee0cf"><circle cx="5" cy="5" r="4"/><circle cx="22" cy="14" r="4"/>'
             '<circle cx="5" cy="23" r="4"/></g></svg>DepReach</span>',
             f'<small>{_text(source.get("source","unknown").upper())} · {_text(source.get("mode"))}</small></div></header>',
             '<main><div class="title"><h1>Dependency review</h1>',
             f'<div class="bar">{_tag(summary["status"])} {_tag(summary["coverage"])}</div></div>',
             '<p class="sub">Version matches in the original inputs. Runtime reachability was not assessed.</p>',
             '<div class="stats">']
    for label, count in (("Scanned inputs", summary["projects_scanned"]), ("Versions checked", summary["versions_checked"]),
                         ("Findings", summary["findings"]), ("Skipped inputs", len(summary["skipped"]))):
        parts.append(f'<div><small>{label}</small><strong>{_text(count)}</strong></div>')
    delivery = summary.get("delivery", {})
    draft = _tag(delivery.get("status", "not_run"))
    if "pull_request" in delivery:
        draft += f' #{_text(delivery["pull_request"])}'
    if delivery.get("reason"):
        draft += ' · ' + _words(delivery["reason"])
    parts.append(f'</div><div class="bar"><span>Policy {_tag(policy)}</span>'
                 f'<span>Application tests {_tag(summary.get("verification", "not_run"))}</span>'
                 f'<span>Files written {_tag(len(applied))}</span><span>Draft PR {draft}</span></div>')
    parts.append(_sources(summary))
    if summary.get("comparison"):
        comparison = summary["comparison"]
        parts.append('<div class="panel">Compared with base · ' + ' · '.join(
            f'{_text(comparison[key])} {_words(key)}' for key in
            ("new", "added_instances", "resolved", "unchanged", "uncertain", "coverage_regressions")) + '</div>')
    parts.append('<h2 class="section">Inventory and update status</h2><div class="panel">')
    risks = {(row["manifest"], row["purl"], row["cve"]): None for row in islice(rows, _LIMIT)}
    proposals = {(name, purl): None for name, purl, _ in risks}
    projects = (_project(output, p, applied, risks, proposals) for p in summary["projects"])
    skipped = (f'<div class="row"><code>{_text(gap["path"])}</code>{_tag(gap["reason"])}</div>'
               for gap in summary["skipped"])
    errors = (f'<div class="row">{_tag("error")} {_text(error["stage"])} · {_text(error["kind"])}</div>'
              for error in summary["errors"])
    _section(parts, chain(errors, projects, skipped), 1_500_000, "summary.json")
    if not summary["projects"] and not summary["skipped"]:
        parts.append("<p>No supported dependency inputs were scanned.</p>")
    parts.append('</div><div class="title section"><h2>Findings</h2><small id="count" aria-live="polite"></small></div>')
    if rows:
        parts.append('<p class="sub">Original risks remain open here, even after a successful proposal rescan or write.</p>'
                     '<div class="filters"><input type="search" id="search" aria-label="Search findings" '
                     'placeholder="Search by package, advisory or file"><select id="level" aria-label="Severity">'
                     '<option value="">All severities</option><option>CRITICAL</option><option>HIGH</option>'
                     '<option>MEDIUM</option><option>LOW</option><option>UNKNOWN</option></select></div>'
                     '<p id="no-match" class="panel" hidden>No displayed findings match these filters.</p>')
    elif summary["errors"] or not summary["versions_checked"]:
        parts.append('<p class="panel">No results to display. Check scan errors and coverage.</p>')
    else:
        parts.append('<p class="panel">No matches for the versions checked against this source.</p>')
    cards = (_finding(row, risks.get((row["manifest"], row["purl"], row["cve"])),
                      proposals.get((row["manifest"], row["purl"])), applied) for row in rows)
    _section(parts, cards, 6_000_000, "findings.json")
    parts.append('<footer>DepReach · See summary.json for input hashes and policy details.</footer></main>'
                 f'<script>{_SCRIPT}</script></body></html>')
    with atomic_output(output / "index.html") as temporary:
        temporary.write_bytes("".join(parts).encode("utf-8"))
