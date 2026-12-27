"""Explore the actual inventory and call assertions without external assets."""
from collections import defaultdict
from html import escape

from scripts import capability_html
from scripts.capability_data import CAPABILITIES
from scripts.ci_html import _hash


_STYLE = capability_html._STYLE + """
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.cards>div,.table{background:white;border:1px solid var(--line);border-radius:10px}
.cards>div{padding:14px 18px;font-size:.93rem;color:var(--muted)}
.cards b{display:block;color:var(--ink);font-size:1.55rem;font-variant-numeric:tabular-nums}
select{display:block;font:inherit;color:inherit;padding:9px;border:1px solid #9cadbe;
  border-radius:7px;background:white;max-width:100%;margin-top:5px}
dd p{margin:0 0 6px}
dt span{display:inline-block;margin-top:8px}
.bad{background:#ffe5e2;color:#933223}
.gap{background:#fdf0cd;color:#79460b}
.note{color:var(--muted)}
.table{overflow:auto}table{border-collapse:collapse;text-align:left;width:100%;font-variant-numeric:tabular-nums}
th,td{padding:9px;border-bottom:1px solid var(--line);white-space:nowrap}thead{background:#ebf1f5}
@media(max-width:600px){.cards{grid-template-columns:1fr 1fr}.cards>div{padding:12px}}
"""
_SCRIPT = """
(() => {
  const form=document.querySelector('form');
  const rows=Array.from(document.querySelectorAll('details'));
  function update() {
    const words=form.elements.query.value.toLowerCase().trim().split(/\\s+/);
    const filter=form.elements.view.value;
    let visible=0;
    for(const row of rows) {
      const match=words.every(word=>row.textContent.toLowerCase().includes(word));
      row.hidden=!(match && (!filter || row.dataset.filters.split(' ').includes(filter)));
      if(!row.hidden) visible++;
    }
    document.getElementById('count').textContent=visible+' of '+rows.length+' profiles shown';
  }
  form.addEventListener('input',update);
  form.addEventListener('change',update);
  form.addEventListener('submit',event=>event.preventDefault());
  document.getElementById('clear').addEventListener('click',()=>{
    form.reset(); update(); form.elements.query.focus();
  });
  form.hidden=false;
  update();
})();
"""


def _badge(value):
    kind = {"passed": "yes", "failed": "bad", "errors": "bad", "missing": "gap",
            "skipped": "gap", "incomplete": "bad", "abstentions": "gap"}.get(value, "")
    return f'<span class="badge {kind}">{escape(value)}</span>'


def _case(row):
    expected = row["expected"]
    fields = expected if isinstance(expected, dict) else {"call": expected}
    values = " · ".join(f'{escape(label.title())} <b>{escape(value.replace("_", " "))}</b>'
                        for label, value in fields.items())
    label = ("Inventory" if isinstance(expected, dict) else "Call") + " · " + row["input"]
    return (f'<dl><dt>{escape(label)}<br>{_badge(row["outcome"])}</dt>'
            f'<dd><p>{escape(row["description"])}</p><p>{values}</p><code>{escape(row["test"])}</code></dd></dl>')


def _profile(profile, rows, calls):
    filters = []
    passed = all(row["outcome"] == "passed" for row in rows)
    if calls:
        filters.append("calls")
        passed &= all(row["outcome"] in ("decisions", "abstentions", "excluded") for row in calls)
    if not passed:
        filters.append("failures")
    for row in rows:
        if row["outcome"] == "passed":
            for key, value in row["expected"].items():
                if value in ("withheld", "unknown", "unsupported", "transitive", "rejected"):
                    filters.append(key + "-" + value)
    inputs = "".join(f"<code>{escape(item)}</code>" for item in profile["inputs"])
    body = "".join(map(_case, rows + calls))
    return (f'<details data-filters="{escape(" ".join(filters))}"><summary>'
            f'<strong>{escape(profile["ecosystem"])}<code>{escape(profile["id"])}</code></strong>'
            f'<span class="inputs">{inputs}</span>{_badge("passed" if passed else "incomplete")}'
            f'{_badge(str(len(calls)) + " call checks" if calls else "Inventory only")}</summary>'
            f'{body}<dl><dt>Limits</dt><dd class="limits">{escape(profile["limits"])}</dd></dl></details>')


def render(report):
    grouped, calls = defaultdict(list), defaultdict(list)
    for row in report["controls"]:
        grouped[row["adapter"]].append(row)
    if report["calls"]:
        for row in report["calls"]["controls"]:
            calls[row["adapter"]].append(row)
    cases = "".join(_profile(p, grouped[p["id"]], calls[p["id"]]) for p in CAPABILITIES)
    native = report["native"]
    rows = []
    for key, row in native.items():
        numbers = "".join(f'<td>{int(row[k])}</td>' for k in ("passed", "failed", "skipped", "errors"))
        rows.append(f'<tr><th scope="row">{escape(key)}</th><td>{escape(row["platform"] or "–")}</td>'
                    f'<td>{_badge(row["status"])}</td>{numbers}</tr>')
    totals = report["totals"]
    axes = report["axes"]
    count = sum(item["status"] == "passed" for item in native.values())
    status = "Passed" if report["passed"] else "Incomplete or failed"
    review = "Call controls were not requested."
    if report["calls"]:
        review = ("Separate call controls · {denominator} cases · {decisions} decisions · "
                  "{abstentions} abstentions · {excluded} exclusions · {failed} failed · "
                  "{errors} errors · {skipped} skipped").format(**report["calls"]["totals"])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'; style-src 'sha256-{_hash(_STYLE)}'; script-src 'sha256-{_hash(_SCRIPT)}'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DepReach · Inventory checks</title><style>{_STYLE}</style></head>
<body><header><div><strong>DepReach · {escape(report["platform"])} · {status}</strong>
<h1>Inventory checks</h1>
<p>Inspect what each test establishes about a version, advisory, dependency path or call.
These examples measure regression coverage on authored projects only.</p></div></header>
<main><div class="cards">
<div><b>{totals["passed"]} / {totals["denominator"]}</b>Inventory checks passed</div>
<div><b>{axes["advisory"]["withheld"]}</b>Advisory matches withheld</div>
<div><b>{axes["path"]["unknown"]}</b>Unknown dependency paths</div>
<div><b>{count} / {len(native)}</b>Native suites passed</div></div>
<p class="note">{totals["failed"]} failed · {totals["errors"]} errors · {totals["skipped"]} skipped ·
pytest exit {report["pytest_exit"]}. Only passing checks contribute to the inventory evidence counts.</p>
<h2>Explore by input</h2>
<p>{review}</p>
<p class="note">Each row shows the expected result and the test outcome. “Not checked” means the
test makes no assertion on that field. A dependency path alone cannot confirm a call.</p>
<form class="controls" hidden><label class="search">Search inputs and checks
<input type="search" name="query" placeholder="Composer, Julia, lock…"></label>
<label>Show profiles<select name="view">
<option value="">All profiles</option><option value="path-transitive">Transitive paths</option>
<option value="path-unknown">Unknown paths</option><option value="advisory-withheld">Withheld matches</option>
<option value="version-rejected">Rejected inputs</option><option value="call-unsupported">Unsupported calls</option>
<option value="calls">With call controls</option><option value="failures">Failed or incomplete tests</option>
</select></label><button type="button" id="clear">Clear</button></form>
<p id="count" role="status"></p>{cases}
<h2>Native checks</h2><p>Separate runs of selected toolchain tests.
Missing means no result was supplied for that suite.</p>
<div class="table" tabindex="0" role="region" aria-label="Native check results"><table>
<thead><tr><th>Suite</th><th>Platform</th><th>Status</th><th>Passed</th>
<th>Failed</th><th>Skipped</th><th>Errors</th></tr></thead><tbody>{"".join(rows)}</tbody>
</table></div></main><script>{_SCRIPT}</script></body></html>
"""
