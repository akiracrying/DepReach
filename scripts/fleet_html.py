"""Portable fleet view. Report values appear only as escaped, inert text."""
import base64
import hashlib
from html import escape

from scripts.osv import LEVELS


_MAX_GROUPS = 2_000
_MAX_ROWS = 5_000
_MAX_BYTES = 8 * 1024 * 1024

_STYLE = """
:root{color-scheme:light;--ink:#152945;--muted:#50647a;--teal:#086f6e;--line:#d8e2e8;--soft:#f4f8fa}
*{box-sizing:border-box;min-width:0}
body{margin:0;color:var(--ink);font:15px/1.5 system-ui,sans-serif;background:var(--soft);overflow-wrap:anywhere}
header{background:#102641;color:#fff}
main,header>div{max-width:1340px;margin:auto;padding:24px 32px}
header>div{padding-block:14px}
.row,.brand,.tags,header>div{display:flex;align-items:center;flex-wrap:wrap;gap:8px}
.row,header>div{justify-content:space-between}
.brand{font-size:19px;letter-spacing:-.4px;font-weight:750}
header small{color:#d3e2ef}
h1,h2,p,dl,dd,ul{margin:0}
h1{font-size:clamp(28px,4vw,36px);line-height:1.2;letter-spacing:-.04em}
h2{font-size:20px;letter-spacing:-.025em}
small,.muted,footer{font-size:13px;color:var(--muted)}
code{font:13px/1.55 ui-monospace,Consolas,monospace}
small,code,bdi{display:block}
.tag{display:inline-block;font-size:12px;line-height:1.5;font-weight:670;background:#e8eff6;color:#344d69;
border-radius:6px;padding:3px 8px;max-width:100%}
.positive,[data-status=complete] .tag{background:#d9f3ed;color:#075c55}
.warning,[data-status=partial] .tag,[data-level=MEDIUM] .level{background:#ffefd0;color:#7a4900}
.danger,.kev,[data-status=unavailable] .tag,[data-level=HIGH] .level{color:#982b28;background:#ffe6e3}
[data-level=CRITICAL] .level{background:#9e252d;color:white}
[data-level=LOW] .level{color:#15508c;background:#deeeff}
#metrics{background:white;border:1px solid var(--line);border-radius:12px;display:grid;
grid-template-columns:repeat(5,1fr);margin:18px 0;padding:16px 0}
#metrics div{padding:0 20px}#metrics div+div{border-left:1px solid var(--line)}
dt{font-size:13px;font-weight:550;color:var(--muted)}
dd{font-size:27px;font-weight:700;line-height:1.25;font-variant-numeric:tabular-nums}
.alert{border-radius:9px;padding:11px 15px;background:#fff2da;border:1px solid #efd6ab;color:#714200;
font-size:14px;margin-bottom:16px}
.layout{display:grid;grid-template-columns:minmax(0,1fr) clamp(270px,24vw,325px);gap:22px;align-items:start}
#queue{grid-area:1/1}
#services{grid-area:1/2}
#services,.group,.tools,#no-match{background:white;border:1px solid var(--line);border-radius:12px}
.tools{padding:14px 18px;margin-bottom:12px}
.filters{display:grid;align-items:end;grid-template-columns:minmax(165px,1fr) auto auto auto auto;gap:10px;margin-top:12px}
label,button{color:var(--muted);font-size:13px;font-weight:600}
input,select,button{background:white;color:var(--ink);font:inherit;font-weight:450;
border:1px solid #aebfcc;border-radius:7px;min-height:40px;padding:7px 9px;width:100%;margin-top:4px}
select,button,summary,.check{cursor:pointer}
input,select,button{font-size:14px}
button{font-weight:620;color:var(--teal);background:#eff9f7;border-color:#accfcb}
button:hover{background:#e2f2ef}
.check{display:flex;align-items:center;gap:6px;min-height:40px;color:var(--ink)}
#kev-only{min-height:0;width:17px;height:17px;margin:0;accent-color:var(--teal)}
:focus-visible{outline:3px solid #078882;outline-offset:2px}
.tools p{margin-top:12px}
summary{list-style:none;padding:16px 18px;display:grid;align-items:center;gap:14px;border-radius:12px}
summary::-webkit-details-marker{display:none}
summary::after{content:"";width:8px;height:8px;margin-right:3px;border:solid var(--teal);
border-width:0 2px 2px 0;transform:rotate(45deg)}
details[open]>summary::after{transform:rotate(225deg)}
summary:hover{background:#f2faf9}
#services summary{grid-template-columns:1fr auto}
#services summary b{font-size:17px}
#services ul{list-style:none;padding:0;max-height:58vh;overflow:auto}
.service{padding:13px 18px;border-top:1px solid var(--line)}
.service small,.service p{margin-top:4px}
.reason,.limited{font-size:13px;color:#834508}
.limited{padding:9px 16px;background:#fff2da}
.group+.group{margin-top:8px}
.group summary{grid-template-columns:74px minmax(0,1fr) auto auto;gap:12px}
.group .level{text-align:center}
.issue bdi{font-weight:700}
.issue code{color:var(--teal);margin-top:3px}
.impact{text-align:right;font-size:14px}
.tags{font-size:13px;color:var(--muted);gap:6px;margin-top:5px}
.occurrence{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:18px;
border-top:1px solid var(--line);padding:14px 18px;font-size:14px}
.occurrence code{margin-top:3px;color:var(--muted)}
.occurrence[data-state=unconfirmed]{background:#fffbf3}
.occurrence:last-child{border-radius:0 0 12px 12px}
#no-match{padding:20px}
footer{margin:20px 0}
[hidden]{display:none}
@media(min-width:861px) and (min-height:720px){.tools,#services{position:sticky;top:8px;z-index:1}
.group{scroll-margin-top:265px}}
@media(max-width:1090px){.filters{grid-template-columns:1fr 1fr auto auto}
.filters .query{grid-column:1/-1}.layout{gap:16px}#metrics div{padding:0 13px}}
@media(max-width:860px){.layout{grid-template-columns:1fr}#services,#queue{grid-area:auto}
#services ul{max-height:220px}main,header>div{padding:16px}}
@media(max-width:630px){main,header>div{padding:14px}.tools,summary,.service,.occurrence,#no-match{padding:13px}
#metrics{grid-template-columns:repeat(2,1fr);gap:12px;padding:14px}
#metrics div{padding:0}#metrics div+div{border:0}#metrics div:first-child{grid-column:1/-1}
dd{font-size:23px}.filters{grid-template-columns:1fr 1fr;gap:8px}input,select{font-size:16px}
.group summary{grid-template-columns:1fr auto;gap:10px}.level{justify-self:start}
.issue{grid-area:2/1/3/-1}.impact{grid-area:3/1/4/-1;text-align:left}.impact small{display:inline;margin-left:8px}
.occurrence{grid-template-columns:1fr;gap:8px}summary::after{grid-area:1/2}}
"""

_SCRIPT = """
const byId = id => document.getElementById(id);
const search = byId('search'), level = byId('level'), state = byId('state'), kev = byId('kev-only');
const groups = Array.from(document.querySelectorAll('#queue .group'), card => ({
  card, terms: Array.from(card.querySelectorAll('.term'), el => el.textContent.toLowerCase())
}));
function filter() {
  const query = search.value.trim().toLowerCase();
  let visible = 0;
  for (const {card, terms} of groups) {
    const data = card.dataset;
    const show = (!level.value || data.level === level.value)
      && (!state.value || data.state === state.value || data.state === 'mixed')
      && (!kev.checked || data.kev === 'listed')
      && (!query || terms.some(term => term.includes(query)));
    card.hidden = !show;
    if (show) visible++;
  }
  byId('count').textContent = visible + ' of ' + groups.length + ' groups shown';
  byId('no-match').hidden = visible > 0;
}
search.addEventListener('input', filter);
for (const el of [level, state, kev]) el.addEventListener('change', filter);
byId('reset').addEventListener('click', () => {
  search.value = level.value = state.value = '';
  kev.checked = false;
  filter();
  search.focus();
});
filter();
"""


def _hash(content):
    return base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()


def _text(value):
    return escape(str(value)) if isinstance(value, (str, int)) else "Unknown"


def _words(value):
    return _text(value).replace("_", " ")


def _level(row):
    value = row.get("severity")
    return value if value in LEVELS else "UNKNOWN"


def _count(number, noun):
    return f'{_text(number)} {noun}{"s" if number != 1 else ""}'


def _signals(row):
    tags = '<span class="tag kev">KEV</span>' if row.get("kev") is True else ""
    score = row.get("epss")
    if type(score) in (float, int) and 0 <= score <= 1:
        value = "&lt;0.01%" if 0 < score < 0.0001 else f"{score:.2%}"
        tags += f'<span>EPSS {value}</span>'
    return tags


def _overview(report):
    csp = (f"default-src 'none'; script-src 'sha256-{_hash(_SCRIPT)}'; style-src 'sha256-{_hash(_STYLE)}'; "
           "base-uri 'none'; form-action 'none'")
    counts, policy = report["counts"], report["policy"]
    tone = {"policy_failed": "danger", "error": "danger", "incomplete": "warning"}.get(report["status"], "")
    coverage = {"complete_for_inputs": "Complete for inputs", "partial": "Partial coverage"}.get(
        report["coverage"], "Unknown coverage")
    metrics = "".join(f'<div><dt>{label}</dt><dd>{_text(counts[key])}</dd></div>' for label, key in (
        ("Current findings", "findings"), ("Unconfirmed", "unconfirmed"), ("Advisory groups", "groups"),
        ("Critical groups", "critical"), ("KEV groups", "kev")))
    threshold = policy["fail_on"]
    severity = "Severity policy off" if threshold == "never" else "Fail on " + _words(threshold)
    scope = "Complete coverage required" if policy["require_complete"] else "Complete coverage optional"
    gate = "Policy triggered" if policy["triggered"] else "Policy not triggered"
    alert = ""
    if counts["unavailable"] or counts["partial"]:
        alert = (f'<p class="alert" id="incomplete"><strong>Coverage gaps</strong> · '
                 f'{_text(counts["unavailable"])} unavailable · {_text(counts["partial"])} partial. '
                 'Counts cover available reports. Check service health before closing a finding.</p>')
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<title>DepReach · Fleet overview</title><style>{_STYLE}</style></head><body>'
        '<header><div><span class="brand"><svg width="26" height="28" viewBox="0 0 28 28" aria-hidden="true">'
        '<path d="M5 5L22 14L5 23Z" stroke="#7ee0cf" fill="none" stroke-width="2"/>'
        '<g fill="#7ee0cf"><circle cx="5" cy="5" r="4"/><circle cx="22" cy="14" r="4"/>'
        '<circle cx="5" cy="23" r="4"/></g></svg>DepReach</span><small>Saved reports · Offline</small></div></header>'
        '<main><div class="row"><h1>Fleet overview</h1><div class="tags">'
        f'<span class="tag {tone}" id="status">{_words(report["status"]).capitalize()}</span>'
        f'<span id="coverage">{coverage}</span> · Exit {_text(report["exit_code"])}</div></div>'
        f'<p class="muted">{_count(counts["services"], "service")} · {_count(counts["projects"], "project")} · '
        f'{severity} · {scope} · {gate}</p>'
        f'<dl id="metrics">{metrics}</dl>{alert}'
    )


def _service(service):
    status = service["status"] if service["status"] in ("complete", "partial") else "unavailable"
    source = {"ci": "CI", "watch": "Watch"}.get(service.get("source"))
    info = ""
    if source:
        info = (f'<small>{source} · Exit {_text(service["exit_code"])} · {_count(service["projects"], "project")}'
                f'</small><small>{_text(service["findings"])} current · {_text(service["unconfirmed"])} unconfirmed</small>')
        if verified := service.get("verified_risk_sha256"):
            names = " and ".join(key.upper() for key in ("kev", "epss") if key in verified)
            info += f'<small>Reproduced {names} evidence from the original snapshots.</small>'
        if source == "CI":
            info += (f'<small>Tests · {_words(service.get("verification", "not_run"))} · '
                     f'Draft · {_words(service.get("draft", "not_run"))}</small>')
    reasons = [_words(r) for r in service.get("reasons", []) if r != "applied_requires_rescan"]
    if service.get("applied") or "applied_requires_rescan" in service.get("reasons", []):
        reasons.insert(0, "Update applied. Rescan to replace the original inventory.")
    if reasons:
        info += '<p class="reason">' + " · ".join(reasons) + '</p>'
    return (f'<li class="service" data-status="{status}"><div class="row"><bdi>{_text(service["name"])}</bdi>'
            f'<span class="tag">{status.capitalize()}</span></div>{info}</li>')


def _occurrence(row):
    pending = row["state"] == "unconfirmed"
    state = "unconfirmed" if pending else "current"
    severity = ("Last severity " if pending else "") + _level(row).capitalize()
    candidate = row.get("candidate_version")
    hint = f'<code>Candidate {_text(candidate)}</code>' if candidate else ""
    return (
        f'<div class="occurrence" data-state="{state}"><div><bdi class="term">{_text(row["service"])}</bdi>'
        f'<code class="term">{_text(row["manifest"])}</code>'
        f'<div class="tags">{state.capitalize()} · {_count(row["instances"], "instance")} · {severity} '
        f'{_signals(row)}</div></div><div>Fix · {_words(row.get("fix_status"))}{hint}'
        f'<small>Mitigation · {_words(row.get("mitigation_status"))}</small></div></div>'
    )


def _summary(group):
    current, pending = group["findings"], group["unconfirmed"]
    state = "mixed" if current and pending else "current" if current else "unconfirmed"
    level = _level(group)
    kev = "listed" if group["kev"] is True else "unknown"
    signals = _signals(group)
    tags = f'<span class="tags">{signals}</span>' if signals else ""
    return (
        f'<details class="group" data-state="{state}" data-level="{level}" data-kev="{kev}">'
        f'<summary><span class="tag level">{level.capitalize()}</span>'
        f'<span class="issue"><bdi class="term">{_text(group["advisory"])}</bdi>'
        f'<code class="term">{_text(group["purl"])}</code>{tags}</span>'
        f'<span class="impact"><b>{_count(len(group["services"]), "service")}</b>'
        f'<small>{_text(current)} current · {_text(pending)} unconfirmed</small></span></summary>'
    )


def _cards(groups, budget):
    """Reserve closing tags and keep each occurrence intact, even in a very large group."""
    cards = []
    remaining = _MAX_ROWS
    # At most one group can end partway through its occurrence list.
    budget -= 120
    for group in groups[:_MAX_GROUPS]:
        if not remaining:
            break
        heading = _summary(group)
        budget -= len(heading.encode()) + len("</details>")
        rows = []
        for item in group["occurrences"][:remaining]:
            detail = _occurrence(item)
            budget -= len(detail.encode())
            if budget < 0:
                break
            rows.append(detail)
        if not rows:
            break
        remaining -= len(rows)
        size = len(group["occurrences"])
        if len(rows) < size:
            heading += f'<p class="limited">{len(rows)} of {size} entries shown. See fleet.json for all entries.</p>'
        cards.append(heading + "".join(rows) + "</details>")
        if len(rows) < size:
            return cards, True
    return cards, len(cards) != len(groups)


def _tools(n):
    levels = "".join(f'<option value="{level}">{level.capitalize()}</option>' for level in reversed(LEVELS))
    empty = "No groups match these filters." if n else "No advisory groups to display from available reports."
    return (
        '<div class="tools"><div class="row"><h2 id="queue-title">Advisory queue</h2>'
        f'<small id="count" aria-live="polite">{n} of {n} groups shown</small></div>'
        '<div class="filters"><label class="query">Search<input id="search" type="search" autocomplete="off" '
        'placeholder="Service, package or advisory"></label>'
        f'<label>Severity<select id="level"><option value="">All levels</option>{levels}</select></label>'
        '<label>Status<select id="state"><option value="">All states</option>'
        '<option value="current">Current</option><option value="unconfirmed">Unconfirmed</option></select></label>'
        '<label class="check"><input type="checkbox" id="kev-only">KEV only</label>'
        '<button type="button" id="reset">Reset</button></div>'
        '<p class="muted">Each group pairs one package version with one advisory. '
        'Severity and KEV use current findings. Expand a group to review its services and projects.</p></div>'
        f'<p id="no-match"{" hidden" if n else ""}>{empty}</p>'
    )


def render(report: dict) -> str:
    """Show fleet totals independently of queue filters and the HTML display limits."""
    counts = report["counts"]
    head = (_overview(report) + '<div class="layout"><details open id="services"><summary><span>'
            f'<b>Service health</b><small>{_text(counts["available"])} of {_text(counts["services"])} reports available'
            '</small></span></summary><ul tabindex="0" aria-label="Services">')
    tail = ('</section></div><footer>KEV and EPSS reflect data recorded at scan time. '
            'Unconfirmed findings remain open. Reports with applied updates show the original inventory. '
            'Review live service state before making changes.</footer></main>'
            f'<script>{_SCRIPT}</script></body></html>')
    middle = '</ul></details><section id="queue" aria-labelledby="queue-title">'
    notice = ('<p class="alert" id="truncated">Display limit reached. Filters cover displayed entries only. '
              'See fleet.json for the full list and all service details.</p>')
    tools_size = max(len(_tools(n).encode()) for n in (0, _MAX_GROUPS))
    budget = _MAX_BYTES - len((head + middle + notice + tail).encode()) - tools_size
    services = []
    for service in sorted(report["services"], key=lambda s: {"unavailable": 0, "partial": 1}.get(s["status"], 2)):
        item = _service(service)
        budget -= len(item.encode())
        if budget < 0:
            break
        services.append(item)
    cards, clipped = _cards(report["groups"], budget)
    limited = clipped or len(services) != len(report["services"])
    return (head + "".join(services) + middle + (notice if limited else "") + _tools(len(cards))
            + "".join(cards) + tail)
