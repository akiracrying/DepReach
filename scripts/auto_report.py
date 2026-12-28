"""Offline report for application call sites, kept separate from scanner findings."""
from html import escape


_LABEL = {"package_call": "Possible package API call", "parent_call": "Call to a parent package",
          "unknown": "No conclusive call evidence", "unsupported": "Unsupported input"}


def render(brief):
    counts = brief["counts"]
    scan = brief["application_calls"]
    projects = {p["project_index"]: p for p in scan["projects"]}
    page = ['''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>DepReach · Application calls</title>
<style>
body{background:#f3f6f7;color:#192f3e;font:16px/1.5 system-ui;margin:auto;max-width:62rem;padding:1.6rem;overflow-wrap:anywhere}
header,article,footer{background:white;border:1px solid #d5e0e5;border-radius:12px;padding:1rem 1.4rem;margin:1rem 0}
h1,h2,p{margin:.5rem 0}h2{font-size:1.1rem}a,strong{color:#075d5a}code{font-size:.92em}
header{border-top:5px solid #08786d}small{color:#405664}b{color:#8f3919}li{margin:.45rem 0}
</style><main><a href="index.html">DepReach scan</a> · <a href="sca-brief.json">Agent brief</a>
<header><h1>Application calls</h1>''',
            f'<p><b>{"Policy triggered" if brief["policy_triggered"] else "Policy not triggered"}</b>'
            f' · Scan exit {brief["scan_exit_code"]} · {counts["affected_instances"]} affected instances</p>',
            f'<p>{counts["package_call"]} with a possible package call · {counts["parent_call"]} with a parent call'
            f' · {counts["critical_with_path"]} Critical with a reviewed path</p>',
            '<p>These are syntactic matches, including code that may never run. An import name may resolve elsewhere. '
            'A call to a parent does not establish a call to its child. Missing sites cannot establish safety.</p>',
            '<small>Workflow revision · ' + escape(scan["workflow_revision"] or "unavailable") + '</small></header>']
    for item in brief["entries"]:
        application = item["application"]
        manifest = projects[item["project_index"]]["manifest"]
        page += ['<article><small>' + escape(item["severity"]) + ' · ' + escape(item["advisory"]) + '</small>',
                 '<h2>' + escape(item["purl"]) + '</h2><code>' + escape(manifest) + ' · '
                 + escape(item["component_ref"]) + '</code>',
                 '<p><strong>' + _LABEL[application["kind"]] + '</strong> · Target review · '
                 + escape(item["status"]) + '</p>']
        for site in application["sites"]:
            page.append('<p><code>' + escape(site["file"]) + f':{site["line"]} → '
                        + escape(site["symbol"]) + '</code></p>')
        page.append('<p>' + escape(brief["guidance"][item["action"]]) + '</p></article>')
    page.append(f'<footer><h2>Coverage</h2><p>{brief["omitted"]} instances omitted. '
                'Up to five matching sites per instance, relative to each manifest directory.</p><ul>')
    for project in projects.values():
        gaps = ", ".join(project["gaps"]) or "No additional gaps reported"
        page.append('<li><code>' + escape(project["manifest"]) + f'</code> · {project["files"]} files · '
                    + escape(gaps) + '</li>')
    page.append('</ul></footer></main></html>')
    return "\n".join(page)
