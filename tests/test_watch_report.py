"""Generate an offline saved-inventory fixture for report and DOM checks."""
import json
from pathlib import Path

from scripts import ci, ci_html, watch


def _write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def _read(path):
    return json.loads(path.read_bytes())


def _advisory(name, level, *, fixed=None):
    events = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": fixed})
    return {"id": "TEST-" + name, "database_specific": {"severity": level},
            "summary": 'Example </script><img src=x onerror="bad()">',
            "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


def _policy(date):
    return {"schema_version": 1, "mitigations": [{
        "advisory": "TEST-client", "purl": "pkg:pypi/client@1.0", "review_by": date,
        "owner": "private-reviewer", "upstream": "unknown", "measures": ["private-measure"],
        "reference": "https://private-link.invalid/advisory",
    }]}


def fixture(root):
    source = root / "example"
    source.mkdir(parents=True)
    (source / "requirements.txt").write_bytes(b"client==1.0\nbridge==2.0\nwaiting==1.0\n")
    records = [_advisory("client", "LOW"), _advisory("waiting", "HIGH")]
    snapshot = _write(root / "db.json", records)
    original = _write(root / "original.json", records)
    policy = _write(root / "policy.json", _policy("2099-12-31"))
    initial = root / "scan"
    options = ["--offline", "--advisories", snapshot, "--mitigations", policy]
    assert ci.main([str(source), *options, "-o", str(initial)]) == 0
    source.rename(root / "removed-example")
    _write(root / "db.json", [_advisory("client", "HIGH", fixed="1.1"), _advisory("bridge", "LOW")])
    _write(root / "policy.json", _policy("2001-01-01"))
    registry = _write(root / "registry.json", {
        "info": {"name": "client", "version": "1.1", "requires_dist": [], "yanked": False},
        "urls": [{"filename": "client-1.1-py3-none-any.whl", "packagetype": "bdist_wheel", "yanked": False}],
    })
    out = root / "output"
    assert watch.main([str(initial), *options, "--previous-advisories", original,
                       "--releases", registry, "-o", str(out)]) == 0
    _write(root / "db.json", [])
    assert watch.main([str(out), *options, "-o", str(root / "missing")]) == 0
    assert watch.main([str(root / "missing"), *options, "-o", str(root / "still-open")]) == 0
    return out / "index.html"


def test_recheck_delivers_all_changes_and_current_sarif_only(tmp_path):
    html = fixture(tmp_path).read_text(encoding="utf-8")
    assert "<h1>Saved SBOM recheck</h1>" in html and 'id="watch-scope"' in html
    assert "checkout was not scanned or changed" in html and "no pull requests were created or updated" in html
    assert "Open risk in original input" not in html and "Proposed version" not in html
    assert html.count('class="row watch-event"') == 6 and html.count('class="row unconfirmed-finding"') == 1
    assert html.count('class="finding"') == 2 and 'id="watch-current"' in html
    assert "Example &lt;/script&gt;&lt;img" in html and html.count("<script>") == 1 and "<img" not in html
    assert "default-src 'none'" in html and "unsafe-inline" not in html
    out = tmp_path / "output"
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "| 1 | 3 | 2 | 6 | 1 |" in summary and "Unconfirmed findings remain open" in summary
    assert not any(raw in summary for raw in ("TEST-", "private-", "<img", "requirements.txt", "client", ":", ";"))
    catalog = {kind: label for kind, label in ci_html.WATCH_LABELS.items() if kind != "go_import_match"}
    assert set(catalog) == {e["kind"] for e in _read(out / "watch.json")["events"]}
    for kind, label in catalog.items():
        assert html.count(f'class="row watch-event" data-kind="{kind}"') == 1
        assert label in html and label + " · 1" in summary
    run, = _read(out / "results.sarif")["runs"]
    assert {row["ruleId"] for row in run["results"]} == {"TEST-client", "TEST-bridge"}
    assert all(row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "requirements.txt"
               for row in run["results"])
    assert "TEST-waiting" not in json.dumps(run)
    assert "private-" not in json.dumps(run)


def test_persistent_unconfirmed_risks_never_render_as_clean(tmp_path):
    fixture(tmp_path)
    out = tmp_path / "still-open"
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Unconfirmed findings still open" in html and "unconfirmed findings remain open" in html
    assert html.count('class="row unconfirmed-finding"') == 3 and 'class="row watch-event"' not in html
    assert "No matches for" not in html and "No results to display" not in html
    assert 'id="search"' not in html and 'class="finding"' not in html
    assert _read(out / "results.sarif")["runs"][0]["results"] == []
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "| 1 | 3 | 0 | 0 | 3 |" in summary and "remain open" in summary


def test_watch_policy_marks_each_selected_event_and_surfaces_gaps(tmp_path):
    assert 'id="watch-policy"' not in fixture(tmp_path).read_text(encoding="utf-8")
    options = [str(tmp_path / "output"), "--offline", "--advisories", str(tmp_path / "db.json"),
               "--mitigations", str(tmp_path / "policy.json"), "--fail-on-event", "advisory_unconfirmed"]
    for code, extra in [(1, []), (3, ["--require-complete"])]:
        out = tmp_path / f"gated-{code}"
        assert watch.main([*options, *extra, "-o", str(out)]) == code
        html = (out / "index.html").read_text(encoding="utf-8")
        assert 'id="watch-policy"' in html and 'Advisory no longer confirmed · <strong>2 matched' in html
        assert html.count(">Policy match<") == 2
        assert ("Check incomplete." in html) == (code == 3)
        assert ("CI stopped on the marked changes." in html) == (code == 1)


def test_event_values_are_inert_and_text_is_bounded_even_for_large_summaries(tmp_path):
    report = fixture(tmp_path)
    out = report.parent
    summary = _read(out / "summary.json")
    state = _read(out / "watch.json")
    findings = _read(out / "findings.json")
    raw = '"><img src=x onerror=bad()></script><script>unexpected()</script>'
    event = next(e for e in state["events"] if e["kind"] == "fix_hints_changed")
    event.update(cve=raw, manifest=raw, purl=raw, previous_fix_hints=[raw], fix_hints=[raw] * 200)
    state["events"] = [dict(event, kind=raw)] + [event] * 1400
    summary["unconfirmed"] = [dict(summary["unconfirmed"][0], cve=raw, manifest="😀" * 800)] * 1400
    ci_html.write_report(out, summary, findings, watch=state)
    html = report.read_text(encoding="utf-8")
    assert 'data-kind="other"' in html and "<img" not in html and html.count("<script>") == 1
    assert "&lt;script&gt;unexpected()" in html and "unexpected" not in watch._markdown(summary, state)
    assert html.count("Display limit reached") == 2 and report.stat().st_size < 8_000_000
    assert html.count("<article ") == html.count("</article>") and html.endswith("</body></html>")

    match = next(e for e in _read(out / "watch.json")["events"] if e["kind"] == "mitigation_expired")
    state["events"].append(match)
    state["event_policy"] = {"fail_on_event": ["mitigation_expired"], "matched": {"mitigation_expired": 1},
                             "require_complete": False, "coverage_blocked": False}
    ci_html.write_report(out, summary, findings, watch=state)
    html = report.read_text(encoding="utf-8")
    assert html.index("Policy match") < html.index("Display limit reached")


def test_incomplete_recheck_keeps_artifacts_and_original_exit(tmp_path):
    fixture(tmp_path)
    record = _advisory("client", "LOW")
    record["affected"][0]["ranges"][0]["type"] = "GIT"
    snapshot = _write(tmp_path / "db.json", [record])
    out = tmp_path / "partial"
    assert watch.main([str(tmp_path / "scan"), "--offline", "--advisories", snapshot,
                       "--mitigations", str(tmp_path / "policy.json"), "-o", str(out)]) == 3
    assert _read(out / "watch.json")["status"] == "incomplete"
    assert "Coverage is partial" in (out / "summary.md").read_text(encoding="utf-8")
    assert "Coverage is partial" in (out / "index.html").read_text(encoding="utf-8")
    assert _read(out / "results.sarif")["runs"][0]["results"] == []


def test_export_failure_never_commits_a_reusable_success_summary(tmp_path, monkeypatch):
    fixture(tmp_path)

    def fail(*args, **kwargs):
        raise OSError("private-error")

    monkeypatch.setattr(ci_html, "write_report", fail)
    out = tmp_path / "failed"
    assert watch.main([str(tmp_path / "scan"), "--offline", "--advisories", str(tmp_path / "db.json"),
                       "--mitigations", str(tmp_path / "policy.json"), "-o", str(out)]) == 4
    state = _read(out / "watch.json")
    assert state["error"]["stage"] == "export" and not state["events"]
    assert "private-error" not in json.dumps(state)
    assert not (out / "summary.json").exists() and not (out / "summary.md").exists()


if __name__ == "__main__":
    import sys
    print(fixture(Path(sys.argv[1])))
