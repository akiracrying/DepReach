"""Offline scan report totals distinguish advisory rows from installed copies."""
import json
from pathlib import Path

from scripts import ci_html
from tests.test_ci_ui import fixture


def test_overview_keeps_manifest_and_installation_identity(tmp_path):
    page = fixture(tmp_path)
    summary = json.loads((page.parent / "summary.json").read_bytes())
    original = json.loads((page.parent / "findings.json").read_bytes())[0]
    paths = [
        {"component_ref": "root", "status": "resolved", "steps": [{"purl": original["purl"]}]},
        {"component_ref": "child", "status": "resolved", "steps": [{"purl": "parent"}, {"purl": original["purl"]}]},
        {"component_ref": "other", "status": "unknown", "steps": [], "reasons": ["missing_edge"]},
    ]
    first = dict(original, severity="HIGH", component_refs=["root", "child", "other"], dependency_paths=paths)
    repeated = dict(first, cve="OTHER-1", severity="CRITICAL")
    separate = dict(first, manifest="<script>evil</script>", component_refs=["root"], dependency_paths=paths[:1])
    rows = [first, repeated, separate]
    summary["findings"] = len(rows)
    before = json.dumps(rows)
    ci_html.write_report(page.parent, summary, rows)
    html = page.read_text(encoding="utf-8")
    assert before == json.dumps(rows)
    assert "Affected installations</h2><strong>4</strong>" in html
    assert "2 direct · 1 transitive · 1 unknown" in html
    assert "Critical <b>1</b>" in html and "High <b>2</b>" in html
    assert "Check parent updates" in html and "&lt;script&gt;evil" in html
    assert html.index('class="finding"') < html.index('<details class="technical">')
    assert "Runtime reachability was not assessed" in html
    logo = Path(__file__).resolve().parents[1] / "docs/brand/depreach-crown-dark.svg"
    assert logo.read_text(encoding="utf-8").strip() in html


def test_incomplete_and_conflicting_paths_preserve_uncertainty():
    summary = dict(coverage="partial", versions_checked=1, skipped=[], errors=[])
    row = dict(manifest="lock", component_refs=["a"], severity="other")
    one = dict(component_ref="a", status="resolved", steps=[{}])
    two = dict(one, steps=[{}, {}])
    rows = [dict(row, installation_paths=[one]), dict(row, installation_paths=[two])]
    assert "0 direct · 0 transitive · 1 unknown" in ci_html._overview(summary, rows)
    assert "Unknown <b>2</b>" in ci_html._overview(summary, rows)
    assert ci_html._installations(dict(row, installation_paths=[dict(one, truncated=True)])) == {"a": None}
    assert "Unknown</strong>" in ci_html._overview(summary, [dict(row, component_refs=[])])
    assert "restore missing scan data" in ci_html._overview(summary, [])


def test_compact_rows_distinguish_advisory_status_and_installation_paths(tmp_path):
    page = fixture(tmp_path)
    summary = json.loads((page.parent / "summary.json").read_bytes())
    original = json.loads((page.parent / "findings.json").read_bytes())[0]
    direct = dict(component_ref="copy", status="resolved", steps=[{"purl": original["purl"]}])
    transitive = dict(direct, component_ref="child", steps=[{"purl": "parent"}, *direct["steps"]])
    known = dict(original, component_refs=["copy", "child"], installation_paths=[direct, transitive])
    # A proposal on the same package is not evidence that a different advisory has a fix.
    other = dict(known, cve="TEST-new", installation_paths=[dict(direct, truncated=True)])
    ci_html.write_report(page.parent, summary, [known, other])
    html = page.read_text(encoding="utf-8")
    head, first, second = html.split('<details class="finding"')
    assert head.count('<p class="next">') == 1
    assert '<div class="filters" hidden>' in head
    assert 'id="relation"' in head and 'id="fix"' in head
    assert 'data-relation="mixed" data-fix="candidate"' in first
    assert 'data-relation="unknown" data-fix="unknown"' in second
    compact, detail = first.split("</summary>", 1)
    assert original["package"] in compact and original["installed_version"] in compact
    assert original["cve"] in compact and original["manifest"] not in compact
    assert original["manifest"] in detail and "1 direct · 1 transitive" in detail


def test_lockfile_scope_is_not_a_maven_scope():
    def render(purl, scope, ref):
        path = dict(component_ref=ref, status="resolved", scope=scope, steps=[{"purl": purl}])
        row = dict(manifest="test", purl=purl, component_refs=[ref], dependency_paths=[path])
        return ci_html._finding(row, None, None, set())

    npm = render("pkg:npm/demo@1.2", "npm_lockfile", "npm-instance:node_modules/demo")
    visible, identifiers = npm.split('<details class="identifiers">')
    assert "npm lockfile" in visible and "Maven" not in npm
    assert "<code>demo@1.2</code>" in visible and "node_modules/demo" in visible
    for marker in ("pkg:npm/demo@1.2", "npm-instance:node_modules/demo", "npm_lockfile"):
        assert marker not in visible and marker in identifiers
    maven = render("pkg:maven/org.example/demo@1.2", "runtime", "copy")
    assert "Maven scope · runtime" in maven and "npm lockfile" not in maven
    other = render("pkg:generic/demo@1.2", "<test>", "copy")
    assert "Scope · &lt;test&gt;" in other and "Maven" not in other


def test_risk_identity_is_local_and_unambiguous():
    key = ci_html._risk_key
    gh = key("lock", "pkg:npm/A@1", "GHSA-abcd-efgh-ijkl")
    other = key("lock", "pkg:npm/A@1", "Test-1")
    path = key("Lock", "pkg:npm/A@1", "GHSA-abcd-efgh-ijkl")
    package = key("lock", "pkg:npm/a@1", "GHSA-abcd-efgh-ijkl")
    risks = dict.fromkeys((gh, other, path, package))
    risk = dict(purl=gh[1], advisory="TEST-1", aliases=[gh[2]])
    ci_html._link_risks("lock", [risk], risks)
    assert risks == {gh: risk, other: None, path: None, package: None}
    ci_html._link_risks("lock", [risk, dict(risk, advisory="TEST-2")], risks)
    assert risks[gh] is None


def test_usage_filter_keeps_original_states():
    for state in ("unknown", "unsupported", "reachable", "no_path_found"):
        row = dict(manifest="lock", component_refs=["copy"], status=state)
        assert ci_html._usage(row, ("other", "copy")) == "missing"
        assert ci_html._usage(row, ("lock", "copy")) == "package"
        assert ci_html._usage(dict(row, reviewed_static_evidence={"witnesses": [{}]}), None) == "reviewed"
        assert row["status"] == state


def test_usage_dom(tmp_path):
    import os
    import subprocess
    import pytest

    modules = os.environ.get("NODE_PATH")
    if not modules or not (Path(modules) / "jsdom").is_dir():
        pytest.skip("Set NODE_PATH to the trusted report DOM tools directory")
    page = fixture(tmp_path)
    summary = json.loads((page.parent / "summary.json").read_bytes())
    rows = json.loads((page.parent / "findings.json").read_bytes())
    rows[0]["package"] = "LongName" + "x" * 450 + "<img onerror=bad>"
    ci_html.write_report(page.parent, summary, rows)
    subprocess.run(["node", "-e", """
const assert = require('node:assert/strict');
const w = require('./tests/ci_dom_check.cjs').openReport(process.argv[1]);
const d = w.document, usage = d.getElementById('usage'), search = d.getElementById('search');
assert.equal(usage.tabIndex, 0);
usage.focus();
assert.equal(d.activeElement, usage);
usage.value = 'reviewed';
usage.dispatchEvent(new w.Event('change'));
assert.equal(d.querySelectorAll('.finding:not([hidden])').length, 0);
d.getElementById('clear').click();
assert.equal(d.activeElement, search);
assert.equal(usage.value, '');
search.value = 'longname';
search.dispatchEvent(new w.Event('input'));
assert.equal(d.querySelectorAll('.finding:not([hidden])').length, 1);
assert.ok(d.body.textContent.includes('<img onerror=bad>'));
assert.match(d.querySelector('style').textContent, /overflow-wrap:anywhere/);
w.close();
""", str(page), "unused", modules], check=True, cwd=Path(__file__).resolve().parents[1])


def test_unsupported_adapter_keeps_findings(tmp_path):
    page = fixture(tmp_path)
    summary = json.loads((page.parent / "summary.json").read_bytes())
    rows = json.loads((page.parent / "findings.json").read_bytes())
    warning = "Automatic import-call assessment skipped."
    assert warning not in page.read_text(encoding="utf8")
    summary["projects"][0]["provider"] = "other"
    ci_html.write_report(page.parent, summary, rows)
    html = page.read_text(encoding="utf8")
    assert warning in html and "Review the dependency path" in html
    assert html.count('class="finding"') == len(rows)


def test_deep_parent_call_stops_at_first_unverified_edge():
    ref = "npm-instance:node_modules/demo"
    steps = [{"to": value} for value in ("A", "B", "node_modules/demo")]
    row = dict(manifest="lock", component_refs=[ref], installation_paths=[
        dict(component_ref=ref, status="resolved", steps=steps)])
    context = dict(manifest="lock", installation_id="hash", component_ref=ref,
                   counts=dict(parent_only=1, direct=0),
                   files=[dict(downstream_refs=["hash"], file_id="id", source_sha256="digest")])
    detail = ci_html._selected_path(row, context)
    assert "top-level dependency <code>A" in detail and "First unverified call · <code>A → B" in detail
    assert "parent <code>A" not in detail


def test_skipped_input_guidance_links_to_exact_inventory_entry(tmp_path):
    page = fixture(tmp_path)
    summary = json.loads((page.parent / "summary.json").read_bytes())
    rows = json.loads((page.parent / "findings.json").read_bytes())
    summary["skipped"] = [{"path": "service/package.json", "reason": "unsupported_or_missing_lock"},
                          {"path": "<img>", "reason": "new<script>"}]
    before = json.dumps(summary)
    ci_html.write_report(page.parent, summary, rows)
    html = page.read_text(encoding="utf-8")
    assert json.dumps(summary) == before
    assert "Partial scan" in html and "Provide a supported lockfile" in html
    assert 'href="#skipped-input-0"' in html and 'id="skipped-input-0"><code>service/package.json' in html
    assert "unsupported_or_missing_lock" in html and "new&lt;script&gt;" in html
    assert "&lt;img&gt;" in html and "Review this input" in html


def test_policy_trigger_is_independent_of_partial_coverage(tmp_path):
    page = fixture(tmp_path)
    summary = json.loads((page.parent / "summary.json").read_bytes())
    rows = json.loads((page.parent / "findings.json").read_bytes())
    summary.update(coverage="partial", exit_code=3, status="incomplete")
    summary["policy"].update(fail_on="high", triggered=True)
    ci_html.write_report(page.parent, summary, rows)
    html = page.read_text(encoding="utf8")
    assert "Optional AI advice cannot clear this block" in html
    assert "Policy triggered" in html and "Severity blockers: 1" in html and "Exit code 3" in html
    assert 'href="#first-blocker"' in html and 'href="#scan-decision"' in html
    summary["policy"]["new_only"] = True
    ci_html.write_report(page.parent, summary, rows)
    html = page.read_text(encoding="utf8")
    assert "Blocking finding unavailable" in html and 'id="first-blocker"' not in html
    summary["policy"].update(fail_on="never", triggered=False)
    ci_html.write_report(page.parent, summary, rows)
    assert "Observation only" in page.read_text(encoding="utf8")
    summary["risk"] = {"fail_on_kev": True, "triggered": False}
    assert ci_html._policy_outcome(summary) == "No policy trigger recorded"
    summary["risk"]["triggered"] = True
    assert ci_html._policy_outcome(summary) == "Policy triggered"


def test_parent_hint_does_not_inherit_review_from_same_version_sibling():
    direct = "npm-instance:node_modules/demo"
    child = "npm-instance:node_modules/wrapper/node_modules/demo"
    row = dict(manifest="package-lock.json", installed_version="1.0.0", component_refs=[direct, child],
               installation_paths=[dict(component_ref=child, status="resolved", steps=[
                   {"to": "node_modules/wrapper"}, {"to": child}])],
               reviewed_static_evidence={"witnesses": [{"component_ref": direct}]},
               reachability={"status": "unsupported", "is_reachable": None})
    context = dict(manifest=row["manifest"], installation_id="child", component_ref=child, status="partial",
                   counts=dict(parent_only=1, direct=0), files=[
                       dict(downstream_refs=["child"], file_id="id", source_sha256="digest")])
    detail = ci_html._selected_path(row, context)
    assert "Selected copy <code>node_modules/wrapper/node_modules/demo" in detail
    assert "first unverified edge" in detail and "Coverage is limited" in detail
    assert "separate reviewed path" not in detail
    row["reviewed_static_evidence"]["witnesses"].append({"component_ref": child})
    assert "separate reviewed path" in ci_html._selected_path(row, context)
    assert row["reachability"] == {"status": "unsupported", "is_reachable": None}
    row["installation_paths"][0]["truncated"] = True
    assert "First unverified call" not in ci_html._selected_path(row, context)


def test_delivery_does_not_echo_unrecognized_failure_text(tmp_path):
    page = fixture(tmp_path)
    summary = json.loads((page.parent / "summary.json").read_bytes())
    rows = json.loads((page.parent / "findings.json").read_bytes())
    summary.update(delivery={"status": "blocked", "reason": "private_failure"},
                   errors=[{"stage": "delivery", "kind": "private_failure"}])
    ci_html.write_report(page.parent, summary, rows)
    html = page.read_text(encoding="utf8")
    assert "Draft delivery blocked" in html and "private_failure" not in html and "private failure" not in html
    note = ci_html._delivery_note
    assert "reused" in note({"delivery": {"status": "unchanged"}})
    assert "Rescan" in note({"delivery": {"status": "blocked", "reason": "base_changed_rescan_required"}})
    assert "checks" in note({"verification": "failed"})
    assert note({"verification": "passed"}) == ""


def test_offline_decision_journey(tmp_path):
    import os
    import subprocess
    import pytest

    page = fixture(tmp_path)
    summary = json.loads((page.parent / "summary.json").read_bytes())
    rows = json.loads((page.parent / "findings.json").read_bytes())
    summary.update(coverage="partial", exit_code=3, status="incomplete")
    summary["policy"].update(fail_on="high", triggered=True)
    row = next(r for r in rows if r["severity"] == "HIGH")
    refs = ["node_modules/lib", "node_modules/parent/node_modules/lib"]
    row.update(component_refs=refs, installation_paths=[
        dict(component_ref=refs[0], status="resolved", steps=[dict(to=refs[0], purl=row["purl"])]),
        dict(component_ref=refs[1], status="resolved", steps=[
            dict(to="node_modules/parent", purl="pkg:npm/parent@1"), dict(to=refs[1], purl=row["purl"])])])
    row["cve"] = "A</textarea><img>"
    ci_html.write_report(page.parent, summary, rows)
    source = page.read_text(encoding="utf8")
    assert "A&lt;/textarea&gt;&lt;img&gt;" in source and "<textarea readonly" in source
    assert "Installation: node_modules/lib" in source
    assert "Installation and path unavailable" in ci_html._finding_note({}, {}, None)
    modules = os.environ.get("NODE_PATH")
    if not modules or not (Path(modules) / "jsdom").is_dir():
        pytest.skip("Set NODE_PATH to the trusted report DOM tools directory")
    subprocess.run(["node", "-e", """
const harness = require('./tests/ci_dom_check.cjs');
const w = harness.openReport(process.argv[1]);
harness.checkDecision(w);
w.close();
""", str(page), "unused", modules], check=True, cwd=Path(__file__).resolve().parents[1])


def test_note_prioritizes_the_selected_copy_beyond_the_display_limit():
    names = ["parent/" * 50 + str(i) for i in range(6)]
    row = dict(manifest="lock", cve="CVE-EXAMPLE", purl="pkg:npm/demo@1")
    note = ci_html._finding_note(row, dict.fromkeys(names), ("lock", names[-1]))
    assert note.index("/5 (shortened") < note.index("/0 (shortened")
    assert "2 additional installations in findings.json" in note
    assert note.count("Package call hint") == 1
    assert "Package call hint" not in ci_html._finding_note(row, dict.fromkeys(names), ("other", names[-1]))


def test_mitigation_review_matches_advisory_alias_and_exact_copies():
    from datetime import date

    rows, risks = [], {}
    for i, deadline in enumerate(("2028-01-01", None, "2020-01-01", "2027-01-02", "2025-01-01")):
        row = dict(manifest="lock", purl=f"pkg:npm/lib{i}@1", cve="TEST-1", component_refs=["one", "two"])
        risk = dict(status="open", purl=row["purl"], advisory="OTHER", aliases=["TEST-1"],
                    component_refs=["two", "one"], mitigation=dict(advisory="OTHER", review_by=deadline),
                    mitigation_status="superseded" if i == 4 else "active")
        rows.append(row)
        risks[ci_html._risk_key("lock", row["purl"], "TEST-1")] = risk
    assert ci_html._review_matches(row, risk)
    assert not ci_html._review_matches(dict(row, component_refs=["other"]), risk)
    assert not ci_html._review_matches(dict(row, cve="unrelated"), risk)
    assert not ci_html._review_matches(row, dict(risk, mitigation=None))
    assert not ci_html._review_matches(row, dict(risk, mitigation=dict(advisory="different")))
    page = ci_html._review_queue(rows + [row], risks, date(2027, 1, 2))
    assert "expired 2, due today 2, upcoming 2, missing 2, superseded 2" in page
    assert page.index("2020-01-01") < page.index("2028-01-01")
    assert "10 installation and advisory pairs" in page


def test_review_link_requires_the_same_installation(tmp_path):
    page = fixture(tmp_path)
    row = json.loads((page.parent / "findings.json").read_bytes())[0]
    row["component_refs"] = ["copy"]
    risk = dict(status="open", purl=row["purl"], advisory=row["cve"], aliases=[],
                component_refs=["copy"], fix_status="no_fix_available", mitigation_status="active",
                next_action={"kind": "verify_mitigation"},
                mitigation=dict(advisory=row["cve"], owner="review-team"))
    card = ci_html._finding(row, risk, None, set())
    assert "Review temporary protection" in card and "review-team" in card
    for other in (dict(risk, component_refs=["elsewhere"]), dict(risk, mitigation=None)):
        card = ci_html._finding(row, other, None, set())
        assert "Keep the risk open" in card and "review-team" not in card and "Verify mitigation" not in card
