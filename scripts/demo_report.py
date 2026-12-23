"""One local entry point to the synthetic end-to-end examples."""
import json

from scripts.ci_html import _hash
from scripts.demo_extended import control_is_preview
from scripts.discovery import check_path, declaration_bytes
from scripts.scan_summary import atomic_output


_STYLE = """
:root{color-scheme:light;--ink:#132942;--teal:#086760;--muted:#4e6478;--line:#d6e0e9}
*{box-sizing:border-box}body{margin:0;color:var(--ink);background:#f4f7fa;font:15px/1.5 system-ui,sans-serif}
main,header>div{max-width:1072px;margin:auto;padding:20px 28px}header{background:#102641;color:#fff}
header>div,.row,.row2,.links{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}
.brand{font-size:20px;font-weight:750;letter-spacing:-.4px}.brand svg{vertical-align:middle;margin-right:10px}
header small{color:#a7eadc;font-weight:600;letter-spacing:.02em}h1,h2,h3,p{margin:0}
main{padding-top:34px;padding-bottom:50px}h1{font-size:clamp(28px,4vw,40px);line-height:1.15;letter-spacing:-.04em}
h2{font-size:21px;letter-spacing:-.03em}h3{font-size:16px;margin-bottom:6px}p{color:var(--muted);max-width:76ch}
h1+p,.row+p{margin-top:10px}.panel{background:#fff;border:1px solid var(--line);border-radius:16px;
padding:24px;margin-top:18px;overflow-wrap:anywhere}.kicker{color:var(--teal);font-size:11px;letter-spacing:.1em;
font-weight:750;text-transform:uppercase;display:block;margin-bottom:7px}.stats{display:grid;grid-template-columns:repeat(4,1fr);
gap:1px;background:var(--line);border:1px solid var(--line);border-radius:14px;overflow:hidden;margin:22px 0}
.stats div{background:white;padding:17px 20px;font-size:13px;color:var(--muted)}
.stats b{display:block;color:var(--ink);font:700 29px/1.3 system-ui;font-variant-numeric:tabular-nums}
.stats div:nth-child(2) b,.fixed{color:#0a7062}.stats div:nth-child(3) b,.open{color:#985010}
.sub{font-size:13px;color:var(--muted)}.track{display:flex;height:8px;gap:4px;margin:20px 0 16px}
.track i{flex:1;background:#178876;border-radius:4px}.track i.open{background:#d48527}
.row2{display:grid;grid-template-columns:1fr 1.4fr 1fr;gap:8px;padding:12px 0;border-bottom:1px solid var(--line)}
.row2 b{text-align:right}.row2 code{justify-self:start}
code{font:13px/1.5 ui-monospace,Consolas,monospace;color:#29486b;background:#eef3f8;border-radius:5px;padding:3px 6px}
.links{justify-content:flex-start;gap:12px;margin-top:18px}
a{color:var(--teal);font-weight:650;text-underline-offset:3px}a:hover{color:#122942}
a:focus-visible,summary:focus-visible{outline:3px solid #2079b7;outline-offset:3px}
a.button{text-decoration:none;display:inline-block;background:#086760;padding:10px 14px;border-radius:8px;color:white}
a.button:hover{background:#07564f}a.outline{color:#183e63;background:#f3f7fa;border:1px solid var(--line)}
a.outline:hover{background:#e5edf6}.split{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.pill{display:inline-block;padding:4px 10px;background:#fff0d4;color:#814814;font-weight:650;border-radius:6px;font-size:12px}
.pill.ok{color:#146559;background:#e1f4ef}.split p{margin:12px 0}
.route{display:flex;align-items:center;flex-wrap:wrap;gap:7px;background:#f6fafb;border:1px solid #dfece7;
border-radius:10px;padding:14px;margin:10px 0}.route b{font-size:14px}.route code{background:#dff2ed;color:#08544c}
summary{cursor:pointer;margin-top:14px;font-weight:600;color:var(--teal)}
footer{margin-top:22px;color:var(--muted);font-size:13px}
@media(max-width:750px){.split{display:block}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}
main,header>div{padding:17px}.panel{padding:17px}.row2{grid-template-columns:1fr}.row2 b{text-align:left}}
"""


def _facts(root):
    def read(rel):
        return json.loads((root / rel).read_bytes())

    before, after = [read(side + "/summary.json") for side in ("before", "after")]
    events = read("watch/watch.json")["events"]
    rust_before, rust_after = [read(side + "/summary.json") for side in ("rust-before", "rust-after")]
    migration = read("migration/migration.json")
    numbers = (before["findings"], len(before["applied"]), after["findings"], len(events),
               rust_before["findings"], len(rust_before["applied"]), rust_after["findings"],
               len(migration["edits"]))
    # The narrative describes fixed, authored examples. Avoid publishing it for a different outcome.
    if numbers != (3, 2, 1, 1, 1, 1, 0, 1) or migration["status"] != "preview" or not control_is_preview(root):
        raise ValueError("Unexpected demo outcome")
    for filename in ("index.html", "fleet.json"):
        path = root / "fleet" / filename
        check_path(path)
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("Unexpected demo outcome")
    fleet = read("fleet/fleet.json")
    if (fleet["status"] != "observed" or fleet["coverage"] != "partial" or fleet["exit_code"] != 0
            or fleet["counts"] != {"services": 4, "available": 4, "unavailable": 0, "partial": 4, "projects": 6,
                                   "findings": 4, "unconfirmed": 0, "groups": 4, "kev": 1, "critical": 0}):
        raise ValueError("Unexpected demo outcome")
    return numbers


def _review_panel(root):
    """Only show the authored example when its actual preview matches the narrative."""
    for name in ("original/index.html", "dependency-review.html", "dependency-review.json"):
        path = root / name
        check_path(path)
        if not path.is_file() or path.lstat().st_nlink != 1 or not path.lstat().st_size:
            raise ValueError("Missing offline review")
    report = json.loads(declaration_bytes(root / "dependency-review.json"))
    if (report["scope"] != "dependencies" or report["status"] != "preview"
            or report["dry_run"] is not True or report["includes_code"] is not False
            or report["scan_unchanged"] is not True or report["advisory_only"] is not True):
        raise ValueError("Unexpected review outcome")
    totals = []
    for item in report["entries"]:
        evidence, = [e for e in item["evidence"] if e["kind"] == "dependency_paths"]
        counts = evidence["value"]
        totals.append((item["project_index"], counts["direct"], counts["transitive"], counts["unknown"]))
    if sorted(totals) != [(1, 0, 0, 1), (2, 0, 2, 0), (3, 1, 0, 0)]:
        raise ValueError("Unexpected dependency paths")
    return """<section class="panel"><div class="row"><div><span class="kicker">AI review · Offline preview</span>
<h2>What would a model receive?</h2></div><span class="pill ok">Nothing sent</span></div>
<p>Inspect three example requests from the scan before updates. Each request uses counts and
coverage limits. Package names, file paths and source code stay out of the request.</p>
<div class="stats"><div>Findings<b>3</b></div><div>Direct copies<b>1</b></div>
<div>Transitive copies<b>2</b></div><div>Unknown path<b>1</b></div></div>
<p>The npm finding covers two copies. The Go module is direct. The Python pin alone
cannot identify its parent. These paths say how a package enters the project.</p>
<nav class="links" aria-label="Offline AI preview">
<a class="button" href="dependency-review.html">Review the evidence →</a>
<a href="dependency-review.json">Request bodies (JSON)</a>
<a href="original/index.html">Compare with the scan</a></nav></section>"""


def write_overview(root, *, ai_preview=False):
    initial, files, still_open, events, rust, _, left, edits = _facts(root)
    review = _review_panel(root) if ai_preview else ""
    csp = f"default-src 'none'; style-src 'sha256-{_hash(_STYLE)}'; base-uri 'none'; form-action 'none'"
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DepReach · Offline walkthrough</title><style>{_STYLE}</style></head>
<body><header><div><span class="brand"><svg width="26" height="28" viewBox="0 0 28 28" aria-hidden="true">
<path d="M5 5L22 14L5 23Z" stroke="#7ee0cf" fill="none" stroke-width="2"/>
<g fill="#7ee0cf"><circle cx="5" cy="5" r="4"/><circle cx="22" cy="14" r="4"/>
<circle cx="5" cy="23" r="4"/></g></svg>DepReach</span><small>Offline demo · Synthetic advisories</small></div></header>
<main><h1>From a finding to an update</h1>
<p>Explore four scenarios, including what happens when no fixed version is available. Each report was generated locally.
The demo checks dependency metadata and rescans the edited files. Application tests did not run.</p>
{review}
<section class="panel"><div class="row"><div><span class="kicker">Fleet overview</span>
<h2>4 services · 6 projects · 4 current findings</h2></div><span class="pill">Partial coverage</span></div>
<p>Compare the latest SBOM recheck for <code>storefront</code>, the Rust rescan for <code>inventory</code>
and the Python previews for <code>converter</code> and <code>renderer</code>.
Filter by KEV to find the proposed API migration.</p>
<nav class="links" aria-label="Fleet reports"><a class="button" href="fleet/index.html">Open fleet overview →</a>
<a href="fleet/fleet.json">Fleet report (JSON)</a></nav>
<details><summary>Rebuild this view offline</summary>
<p>From the demo directory, run <code>depreach fleet services -o fleet-review</code> with a new output directory.</p>
</details></section>
<section class="panel"><div class="row"><div><span class="kicker">01 · Python, npm and Go</span>
<h2>One repository, three dependency trees</h2></div><span class="pill">Partial coverage</span></div>
<div class="stats"><div>Initial findings<b>{initial}</b></div><div>Files updated<b>{files}</b></div>
<div>Still open<b>{still_open}</b></div><div>New advisories<b>{events}</b></div></div>
<div class="track" aria-hidden="true"><i></i><i></i><i class="open"></i></div>
<div class="row2"><span>Python API</span><code>demo-client 1.0.0 → 1.0.1</code><b class="fixed">Updated pin</b></div>
<div class="row2"><span>npm frontend</span><code>demo-leaf 2.0.0 → 2.1.0</code><b class="fixed">Updated both copies</b></div>
<div class="row2"><span>Go worker</span><code>example.org/helper v1.0.0</code><b class="open">No fix supplied</b></div>
<details><summary>Why are two copies listed as one finding?</summary>
<p>The same advisory affects the same version under two direct dependencies. Both paths
need to select the new version before the rescan can clear the finding.</p>
<div class="route"><b>web</b> → <code>demo-charts</code> → <code>demo-leaf</code></div>
<div class="route"><b>web</b> → <code>demo-export</code> → <code>demo-leaf</code></div></details>
<nav class="links" aria-label="Repository reports"><a class="button" href="before/index.html">Inspect original scan →</a>
<a class="button outline" href="after/index.html">After updates</a><a href="watch/index.html">Recheck saved SBOM</a></nav>
</section>
<div class="split">
<section class="panel"><div class="row"><span class="kicker">02 · Rust</span>
<span class="pill ok">Rescan passed</span></div><h2>Update a transitive crate</h2>
<p>DepReach checked the parent constraint and changed the leaf version and checksum in Cargo.lock.</p>
<div class="route"><b>app</b> → <code>outer</code> → <code>leaf 1.2.1</code></div>
<p class="sub">{rust} finding before · {left} after · No build performed</p>
<nav class="links" aria-label="Rust reports"><a href="rust-before/index.html">See proposal</a>
<a href="rust-after/index.html">See rescan</a></nav></section>
<section class="panel"><div class="row"><span class="kicker">03 · Python API</span>
<span class="pill">Preview only</span></div><h2>Adapt a changed call</h2>
<p>A reviewed rule matches the proposed release and source digest. Applying it requires isolated tests.</p>
<div class="route"><code>demo.old(x)</code> → <code>demo.new(x)</code></div>
<p class="sub">{edits} edit suggested · No application files changed</p>
<nav class="links" aria-label="Migration evidence"><a href="migration/index.html">Review API change</a>
<a href="migration/migration.json">Edit coordinates</a></nav></section>
</div>
<section class="panel"><div class="row"><div><span class="kicker">04 · No fixed release</span>
<h2>Propose a temporary control</h2></div><span class="pill">Risk open</span></div>
<p>No fix is available for <code>demo-render 1.0.0</code>. A reviewed rule proposes turning off document previews.
Applying the change requires isolated tests before and after the edit. The risk remains open.</p>
<div class="route"><b>Document previews</b><code>on → off</code><span class="pill">Proposed only</span></div>
<p class="sub">Project unchanged · Tests not run · Effect unverified</p>
<nav class="links" aria-label="Temporary control evidence">
<a class="button" href="control/index.html">Review the proposal →</a>
<a href="control/mitigation-control.json">Change details</a>
<a href="control/project-0001/open-risks.json">Open risk record</a></nav></section>
<footer>These are fictional packages and examples. A clean rescan covers the supplied advisories only.
The reports make no claim about runtime exploitability.</footer>
</main></body></html>"""
    with atomic_output(root / "index.html") as path:
        path.write_bytes(page.encode("utf-8"))
