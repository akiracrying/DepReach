"""Self-contained, searchable guide to the capabilities of this CLI."""
import base64
import hashlib
from html import escape
import re


_STYLE = """
*{box-sizing:border-box}
:root{--ink:#172e42;--muted:#4b6175;--line:#d6e0e9;--teal:#08665d}
body{background:#f4f7fa;color:var(--ink);font:16px/1.5 system-ui,sans-serif;margin:0}
main,header>div{max-width:1120px;padding:24px 32px;margin:auto}
header{background:#132d42;color:white;border-bottom:4px solid #31b6a4}
header>div{padding-block:32px}
header p{max-width:75ch;color:#d9e8f4;margin:0}
header strong{color:#82e2d6;letter-spacing:1.7px;font-size:13px;text-transform:uppercase}
h1{font-size:clamp(29px,4vw,40px);margin:4px 0 8px;line-height:1.2;letter-spacing:-.03em}
input,button{font:inherit;color:inherit}
input[type=search],button{padding:9px 13px;border:1px solid #9cadbe;border-radius:7px;background:white}
input[type=search]{width:100%;margin-top:5px}
button,summary,label{cursor:pointer}
button:hover,summary:hover{background:#edf5fa}
:focus-visible{outline:3px solid #15776e;outline-offset:3px}
.controls,.bar,.toggles{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.controls{align-items:flex-end;gap:12px 24px}
.search{min-width:min(100%,260px);flex:1;font-weight:650}
.search input{font-weight:400}
.toggles label{display:flex;align-items:center;gap:7px;padding:8px 0}
input[type=checkbox]{accent-color:var(--teal);height:18px;width:18px;margin:0}
.bar{justify-content:space-between;margin:16px 0 12px;color:var(--muted)}
.bar button{font-size:14px;padding:6px 12px}
details,#empty{border:1px solid var(--line);border-radius:11px;background:white;margin-bottom:10px}
summary{list-style:none;border-radius:10px;display:grid;align-items:center;gap:16px;
grid-template-columns:1.2fr 2fr 130px 130px 16px;padding:16px 20px;overflow-wrap:anywhere}
summary::-webkit-details-marker{display:none}
summary:after{content:"";width:8px;height:8px;border:solid var(--muted);border-width:0 2px 2px 0;
transform:rotate(45deg);justify-self:center}
details[open] summary:after{transform:rotate(225deg)}
details[open]{border-color:#90bdbb}
details[open] summary{border-radius:10px 10px 0 0;background:#eff8f6}
.inputs{display:flex;gap:4px 12px;flex-wrap:wrap;color:var(--muted);min-width:0}
summary strong code{display:block;color:var(--teal);font-size:13px;font-weight:600}
code{font:14px/1.55 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.badge{font-size:13px;font-weight:650;color:var(--muted);background:#eff3f7;border-radius:6px;padding:4px 8px;
text-align:center}
.yes{background:#dbf3ee;color:var(--teal)}
dl{display:grid;grid-template-columns:minmax(135px,1fr) 4fr;gap:10px 20px;padding:20px;margin:0;
border-top:1px solid var(--line);overflow-wrap:anywhere}
dt{font-weight:650;color:var(--muted)}dd{margin:0;min-width:0}
dd code{display:inline-block;background:#ecf2f7;border-radius:4px;padding:2px 6px;margin:0 4px 4px 0;
max-width:100%}
.limits{border-left:3px solid #d08b37;padding-left:12px}
a{color:var(--teal);text-underline-offset:3px}
#empty{padding:24px;text-align:center}
footer{margin-top:22px;font-size:14px;color:var(--muted)}
[hidden]{display:none}
@media(max-width:820px){
  main,header>div{padding:20px 16px}
  .search{flex-basis:100%}
  summary{grid-template-columns:1fr 1fr 18px;gap:10px;padding:14px}
  summary strong,.inputs{grid-column:1/3}
  summary:after{grid-column:3;grid-row:1}
  dl{grid-template-columns:1fr;padding:14px;gap:3px}
  dd+dt{margin-top:10px}
}
"""

_SCRIPT = """
const byId = id => document.getElementById(id);
const search = byId('search'), calls = byId('calls'), repair = byId('repair');
const rows = Array.from(document.querySelectorAll('details'), el => ({
  el, text: (el.dataset.id + ' ' + el.textContent).toLowerCase()
}));
const expand = byId('expand');
function update() {
  const words = search.value.toLowerCase().trim().split(/\\s+/);
  let count = 0, closed = 0;
  for (const {el, text} of rows) {
    el.hidden = (calls.checked && el.dataset.calls !== 'yes')
      || (repair.checked && el.dataset.repair !== 'yes') || !words.every(word => text.includes(word));
    if (!el.hidden) {
      count++;
      if (!el.open) closed++;
    }
  }
  byId('status').textContent = count + ' of ' + rows.length + ' shown';
  byId('empty').hidden = count !== 0;
  expand.disabled = count === 0;
  expand.textContent = closed || !count ? 'Expand shown' : 'Collapse shown';
}
search.addEventListener('input', update);
for (const input of [calls, repair]) input.addEventListener('change', update);
for (const {el} of rows) el.addEventListener('toggle', update);
byId('clear').addEventListener('click', () => {
  search.value = '';
  calls.checked = repair.checked = false;
  update();
  search.focus();
});
expand.addEventListener('click', () => {
  const open = rows.some(({el}) => !el.hidden && !el.open);
  for (const {el} of rows) if (!el.hidden) el.open = open;
  update();
});
update();
byId('controls').hidden = expand.hidden = false;
"""


def _digest(text):
    return base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def _row(row):
    calls = "yes" if row["calls"] else "no"
    repair = "yes" if row["repair"] else "no"
    inputs = " ".join(f"<code>{escape(item)}</code>" for item in row["inputs"])
    flags = " ".join(f"<code>{escape(item)}</code>" for item in row["review_flags"])
    parts = [
        f'<details data-id="{escape(row["id"])}" data-calls="{calls}" data-repair="{repair}">',
        f'<summary><strong>{escape(row["ecosystem"])} <code>{escape(row["id"])}</code></strong>'
        f' <span class="inputs">{inputs}</span>',
        f'<span class="badge {calls}">{"Call review" if row["calls"] else "No call review"}</span>',
        f'<span class="badge {repair}">{"Repair" if row["repair"] else "No repair"}</span></summary>',
        f'<dl><dt>Dependency paths</dt><dd>{escape(row["paths"])}</dd>',
        f'<dt>Call review</dt><dd>{escape(row["calls"] or "Unavailable for this input.")}</dd>',
    ]
    if flags:
        parts.append(f'<dt>Review flags</dt><dd>{flags}</dd>')
    if row["extra"]:
        parts.append(f'<dt>Python extra</dt><dd><code>depreach[{escape(row["extra"])}]</code></dd>')
    parts.extend((
        f'<dt>Repair</dt><dd>{escape(row["repair"] or "Unavailable for this input.")}</dd>',
        f'<dt>Runtime</dt><dd>{escape(row["runtime"])}</dd>',
        f'<dt>Limits</dt><dd class="limits">{escape(row["limits"])}</dd>',
    ))
    guide = row["guide"]
    if re.fullmatch(r"docs/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.md(?:#[A-Za-z0-9_-]+)?", guide):
        parts.append('<dt>Documentation</dt><dd><a rel="noreferrer" '
                     f'href="https://github.com/akiracrying/DepReach/blob/main/{guide}">'
                     f'{escape(row["ecosystem"])} guide on GitHub</a></dd>')
    return "\n".join(parts) + "</dl></details>"


def render(rows):
    """Keep the complete selection readable even when scripts are disabled."""
    entries = [_row(row) for row in rows]
    csp = ("default-src 'none'; base-uri 'none'; form-action 'none'; "
           f"style-src 'sha256-{_digest(_STYLE)}'; script-src 'sha256-{_digest(_SCRIPT)}'")
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta http-equiv="x-dns-prefetch-control" content="off">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dependency support · DepReach</title>
<style>{_STYLE}</style></head>
<body><header><div>
<strong>DepReach · Development CLI</strong>
<h1>Dependency support</h1>
<p>Choose an input to see which paths DepReach can trace, what evidence it needs
and which repairs it can prepare.</p>
</div></header>
<main>
<div class="controls" id="controls" hidden>
<label class="search">Find an adapter
<input type="search" id="search" autocomplete="off" placeholder="Language, lockfile or CLI flag"></label>
<div class="toggles">
<label><input id="calls" type="checkbox">Call review</label>
<label><input id="repair" type="checkbox">Repair</label>
<button id="clear" type="button">Clear filters</button>
</div></div>
<div class="bar"><span id="status" role="status">{len(entries)} of {len(entries)} shown</span>
<button id="expand" type="button" hidden>Expand shown</button></div>
<div id="empty"{" hidden" if entries else ""}>No matches. Try a different term or clear the filters.</div>
{''.join(entries)}
<footer>Static paths alone cannot establish exploitability. Repair support ranges from a preview to a tested change.
The guide links open the online documentation.</footer>
</main><script>{_SCRIPT}</script></body></html>
"""
