"""Offline report for application call sites, kept separate from scanner findings."""
from html import escape


_LABEL = {"package_call": "Possible package API call", "parent_call": "Call to a parent package",
          "unknown": "No conclusive call evidence", "unsupported": "Unsupported input"}


# Keep every distinct gap visible. Group related causes so a long list of
# parser diagnostics does not repeat the same recommendation.
_CHECKS = {
    "revision_unavailable": "Verify the checkout and its full commit SHA before retrying.",
    "inputs_changed": "Rescan a fresh checkout of the same revision without concurrent edits.",
    "ambiguous_python_inputs": "Identify the requirements file used by the deployed service.",
    "workspace_resolution": "Check the workspace package and its resolved installation in the lockfile.",
    "node_path_alias": "Check which module the matching paths rule selects in the deployed build.",
    "node_config_unresolved": "Review malformed or inherited settings before attributing calls to packages.",
    "custom_resolution_unchecked": "Review path aliases and module resolution in the project configuration.",
    "nested_project_skipped": "Check the nested project against its own manifest.",
    "unsupported_manifest": "Inspect the installation path and review source for this inventory format separately.",
    "selection_ambiguous": "Match the component reference to its installation and direct dependencies in the SBOM.",
    "no_application_sources": "Verify that the service sources are present under the manifest directory.",
    "source_unavailable": "Check that the job can read the original inputs and source files.",
    "node_parser_unavailable": "Verify the JavaScript and TypeScript grammars in the trusted scanner image.",
    "node_source_invalid": "Check source syntax and the selected JavaScript or TypeScript grammar.",
    "node_projection_unsupported": "Check how the TypeScript build resolves CommonJS imports.",
    "python_local_module": "Check whether a local module shadows the installed package.",
    "python_invalid_encoding": "Check Python source encoding and the encoding declaration.",
    "python_invalid_source_span": "Compare the spelling and normalization of Python identifiers.",
    "project_limit": "Review the remaining affected projects in separate scans.",
    "match_limit": "Check unmatched installations in the full report and SBOM.",
    "directory_limit": "Review the affected service in a smaller checkout with its original inputs.",
    "file_limit": "Inspect oversized inputs separately and check their size against the capture limits.",
    "source_limit": "Check the source count and total size for this project.",
    "path_limit": "Check path length, depth and characters in the checkout.",
}
for _codes, _check in (
    (("unsafe_file", "unsafe_path", "linked_entry"),
     "Check for redirected paths or linked files in the checkout before retrying."),
    (("python_parse_error", "python_invalid_python"),
     "Verify Python syntax against the scanner interpreter version."),
    (("node_syntax_limit", "python_source_limit", "python_call_limit", "node_call_limit"),
     "Review skipped syntax or additional calls beyond the analysis limits."),
    (("node_dynamic_import", "node_binding_ambiguous", "node_call_unresolved"),
     "Trace the module specifier and local binding at the JavaScript or TypeScript call."),
    (("python_star_import", "python_indirect_import", "python_unsupported_symbol", "python_nested_definition",
      "python_nested_expression", "python_shadowed_binding", "python_dynamic_call", "python_unresolved_call",
      "python_dynamic_binding"),
     "Trace the import and local name binding at the Python call."),
):
    _CHECKS.update(dict.fromkeys(_codes, _check))


def _coverage(gaps):
    if not gaps:
        return "No additional gaps reported"
    codes = dict.fromkeys(gaps)
    checks = dict.fromkeys(_CHECKS.get(code, "Review the unresolved gap in the original job evidence.")
                           for code in codes)
    return (escape(", ".join(codes)) + "<p><strong>Next checks</strong> · "
            + " ".join(list(checks)[:3]) + "</p>")


_CONTROL_REVIEW = """<section id="control-review"><h2>Review a temporary restriction</h2>
<p>For each linked installation without an upstream fix, keep the risk open.</p>
<ol>
<li>Identify the affected feature and a reversible control that restricts access to it.</li>
<li>In isolation, record baseline behavior for the affected case and normal use.</li>
<li>Repeat both checks with the control in place. Roll back on regression or ineffective protection.</li>
<li>Ask the owner to confirm the results and set a UTC review date.</li>
<li>Rescan every affected copy on that date or sooner if the advisory changes or a release appears.</li>
</ol></section>"""


def _call_summary(entries):
    installations = set()
    packages, parents, gaps = set(), set(), set()
    reviewed = reachable = unknown = no_path = 0
    for item in entries:
        key = (item["project_index"], item["component_ref"])
        installations.add(key)
        kind = item["application"]["kind"]
        if kind == "package_call":
            packages.add(key)
        elif kind == "parent_call":
            parents.add(key)
        else:
            gaps.add(key)
        reviewed += item["status"] == "reviewed_static_path"
        reachable += item["status"] == "reachable"
        no_path += item["status"] == "no_path_found"
        unknown += item["status"] in ("unknown", "unsupported")
    return (f"<p>Shown installations ({len(installations)}): possible package calls {len(packages)}, "
            f"parent calls {len(parents)}, unknown or unsupported observations {len(gaps)}. Categories can overlap. "
            f"Shown advisory rows ({len(entries)}): reviewed static paths {reviewed}, "
            f"reachable {reachable}, unknown or unsupported targets {unknown}, no modeled path {no_path}.</p>")


def render(brief):
    counts = brief["counts"]
    scan = brief["application_calls"]
    projects = {p["project_index"]: (n, p) for n, p in enumerate(scan["projects"], 1)}
    page = ['''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>DepReach · Application calls</title>
<style>
body{background:#f3f6f7;color:#192f3e;font:16px/1.5 system-ui;margin:auto;max-width:62rem;padding:1.6rem;overflow-wrap:anywhere}
header,article,footer{background:white;border:1px solid #d5e0e5;border-radius:12px;padding:1rem 1.4rem;margin:1rem 0}
h1,h2,p{margin:.5rem 0}h2{font-size:1.1rem}a,strong{color:#075d5a}code{font-size:.92em}
header{border-top:5px solid #08786d}small{color:#405664}b{color:#8f3919}li{margin:.45rem 0}
li:target{outline:2px solid #08786d;outline-offset:4px;scroll-margin:1rem}
</style><main><a href="index.html">DepReach scan</a> · <a href="sca-brief.json">Agent brief</a>
<header><h1>Application calls</h1>''',
            f'<p><b>{"Policy triggered" if brief["policy_triggered"] else "Policy not triggered"}</b>'
            f' · Scan exit {brief["scan_exit_code"]} · {counts["affected_instances"]} affected instances</p>',
            f'<p>{counts["package_call"]} with a possible package call · {counts["parent_call"]} with a parent call'
            f' · {counts["critical_with_path"]} Critical with a reviewed path</p>',
            _call_summary(brief["entries"]),
            '<p>These are syntactic matches, including code that may never run. An import name may resolve elsewhere. '
            'A call to a parent does not establish a call to its child. Missing sites cannot establish safety.</p>',
            '<small>Workflow revision · ' + escape(scan["workflow_revision"] or "unavailable") + '</small></header>']
    review_control = False
    for item in brief["entries"]:
        application = item["application"]
        number, project = projects[item["project_index"]]
        gaps = len(set(project["gaps"]))
        label = "1 reported gap" if gaps == 1 else f"{gaps} reported gaps"
        page += ['<article><small>' + escape(item["severity"]) + ' · ' + escape(item["advisory"]) + '</small>',
                 '<h2>' + escape(item["purl"]) + '</h2><code>' + escape(project["manifest"]) + ' · '
                 + escape(item["component_ref"]) + '</code>',
                 f'<p><a href="#{number}">Project coverage · {label}</a></p>',
                 '<p><strong>' + _LABEL[application["kind"]] + '</strong> · Target review · '
                 + escape(item["status"]) + '</p>']
        if "dotnet_review_target" in item:
            page.append('<p>The negative IL result covers only <code>'
                        + escape(item["dotnet_review_target"]) + '</code>. Other targets remain inconclusive.</p>')
        if "gradle_review_ref" in item:
            page.append('<p>Selected Gradle runtime installation.</p>'
                        if item["gradle_review_ref"] == item["component_ref"]
                        else '<p>Outside the reviewed classpath. Check this installation separately.</p>')
        for site in application["sites"]:
            page.append('<p><code>' + escape(site["file"]) + f':{site["line"]} → '
                        + escape(site["symbol"]) + '</code></p>')
        if (item["action"] == "contain" and item["fix_status"] == "no_fix_available"
                and item["candidate_version"] is None):
            page.append('<p><a href="#control-review">Review a temporary restriction</a></p>')
            review_control = True
        else:
            page.append('<p>' + escape(brief["guidance"][item["action"]]) + '</p>')
        page.append('</article>')
    if review_control:
        page.append(_CONTROL_REVIEW)
    page.append(f'<footer><h2>Coverage</h2><p>Omitted instances · {brief["omitted"]}. '
                'Up to five matching sites per instance, relative to each manifest directory. '
                'Up to three next checks per project.</p><ul>')
    for number, project in projects.values():
        files = "1 file" if project["files"] == 1 else f'{project["files"]} files'
        page.append(f'<li id="{number}"><code>' + escape(project["manifest"]) + f'</code> · {files} · '
                    + _coverage(project["gaps"]) + '</li>')
    page.append('</ul></footer></main></html>')
    return "\n".join(page)
