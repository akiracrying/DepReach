"""Replay a chain of saved reports through the public watch CLI without a checkout."""
from collections import Counter
import hashlib

import pytest
from packaging.markers import default_environment

from scripts import ci, ci_html, watch
from tests.test_ci_risk import _dist, _epss, _project
from tests.test_watch import read, write
from tests.test_watch_events import _day, _scan, _severity, GHSA


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    # Cache marker defaults before blocking the Windows host probe as well.
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("A saved SBOM recheck cannot invoke a provider, package manager or external process")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)


def _records(*, fix=False, severity="LOW"):
    events = [{"introduced": "0"}]
    if fix:
        events.append({"fixed": "1.1.0"})
    return [{"id": "TEST-private-advisory", "summary": "<private-description>",
             "database_specific": {"severity": severity},
             "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
                           "ranges": [{"type": "SEMVER", "events": events}]}]}]


def _initial(folder, records):
    source = folder / "checkout"
    _project(source, nested=True)
    snapshot = write(folder / "osv.json", records)
    out = folder / "initial"
    assert ci.main([str(source), "--offline", "--advisories", str(snapshot), "-o", str(out)]) == 0
    assert read(out / "summary.json")["coverage"] == "complete_for_inputs"
    source.rename(folder / "removed-example")
    return out


def _digests(root):
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in root.rglob("*") if path.is_file()}


def _watch(previous, name, records, capsys, *, kinds=(), strict=False, options=(), expected=0, matched=None,
           blocked=False, events=()):
    out = previous.parent / name
    snapshot = write(previous.parent / "osv.json", records)
    args = [str(previous), "--offline", "--advisories", str(snapshot), "-o", str(out), *options]
    if strict:
        args.append("--require-complete")
    for kind in kinds:
        args += ["--fail-on-event", kind]
    before = _digests(previous)
    capsys.readouterr()
    code = watch.main(args)
    stdout, stderr = capsys.readouterr()
    assert _digests(previous) == before
    state = read(out / "watch.json")
    assert code == state["exit_code"] == expected, state
    summary = read(out / "summary.json")
    assert state["previous_summary_sha256"] == before["summary.json"]
    assert code == summary["exit_code"] and summary["status"] == state["status"]
    assert summary["inventory_reused"] and not summary["applied"] and not summary["errors"]
    assert not read(out / "diff.json")["resolved"]
    assert Counter(row["kind"] for row in state["events"]) == Counter(events)
    assert len({row["id"] for row in state["events"]}) == len(events)
    markdown = (out / "summary.md").read_text(encoding="utf-8")
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Saved SBOM recheck" in html and "Saved SBOM recheck" in markdown
    assert html.count('class="row watch-event"') == len(events)
    findings = read(out / "findings.json")
    sarif, = read(out / "results.sarif")["runs"]
    assert summary["findings"] == len(findings) == len(sarif["results"])
    assert state["unconfirmed"] == len(summary["unconfirmed"])
    assert f"{len(events)} events" in stdout
    assert not any(token in stdout + stderr + markdown for token in (
        "private-", "<private", "TEST-", "GHSA-", "requirements.txt", "package-lock.json", "pkg:", str(previous),
    ))
    if expected in (1, 3):
        assert state["status"] == ("policy_failed" if expected == 1 else "incomplete")
    if kinds or strict:
        policy = {"fail_on_event": sorted(set(kinds)), "require_complete": strict,
                  "matched": matched or {}, "coverage_blocked": blocked}
        assert state["event_policy"] == summary["event_policy"] == policy
        count = sum(policy["matched"].values())
        result = "blocked" if blocked else "passed" if strict else "off"
        counters = f"{count} matched {'event' if count == 1 else 'events'}"
        assert 'id="watch-policy"' in html and f"<strong>{count} matched</strong>" in html
        assert html.count(">Policy match</small>") == count
        assert f"**Event policy** · {counters} · coverage gate {result}" in markdown
        assert f"| {counters} | coverage gate {result}" in stdout
    else:
        assert "event_policy" not in state and "event_policy" not in summary
        assert "matched events" not in stdout + markdown and 'id="watch-policy"' not in html
    for kind, count in Counter(events).items():
        assert f"{ci_html.WATCH_LABELS[kind]} · {count}" in markdown
    return out, state


def test_new_advisory_fix_hint_publication_and_repeat_each_reuse_a_failed_report(tmp_path, capsys):
    start = _initial(tmp_path, [])
    releases = write(tmp_path / "releases.json", [])
    options = ["--npm-releases", str(releases)]
    kinds = ("release_metadata_available", "new_advisory", "fix_hints_changed", "new_advisory")
    opened, state = _watch(start, "opened", _records(), capsys, kinds=kinds, strict=True, options=options,
                           expected=1, matched={"new_advisory": 1}, events=["new_advisory"])
    assert not state["release_checks"]
    finding, = read(opened / "findings.json")
    assert len(finding["component_refs"]) == 2
    hint, state = _watch(opened, "hint", _records(fix=True, severity="HIGH"), capsys, kinds=kinds, strict=True,
                         options=options, expected=1, matched={"fix_hints_changed": 1},
                         events=["fix_hints_changed", "severity_changed"])
    check, = state["release_checks"]
    assert check["status"] == "release_not_found" and check["target_purl"] == "pkg:npm/demo@1.1.0"
    write(releases, [{"name": "demo", "version": "1.1.0", "dist": _dist("demo", "1.1.0")}])
    published, state = _watch(hint, "published", _records(fix=True, severity="HIGH"), capsys, kinds=kinds, strict=True,
                              options=options, expected=1, matched={"release_metadata_available": 1},
                              events=["release_metadata_available"])
    event, = state["events"]
    assert event["target_purl"] == check["target_purl"] and event["verification"] == "not_run"
    repeat, state = _watch(published, "repeat", _records(fix=True, severity="HIGH"), capsys, kinds=kinds,
                           strict=True, options=options)
    assert state["release_checks"][0]["status"] == "available"
    assert read(repeat / "findings.json") == read(published / "findings.json")
    assert read(repeat / "summary.json")["reported_releases"] == [event["id"]]
    risk, = read(repeat / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["candidate_version"] == "1.1.0"


def test_expiry_counts_projects_once_and_renewal_does_not_repeat_an_event(tmp_path, monkeypatch, capsys):
    initial, _, options = _scan(tmp_path, monkeypatch, projects=2)
    (tmp_path / "source").rename(tmp_path / "removed-projects")
    _day(monkeypatch, 2)
    kinds = ("mitigation_expired",)
    current = [_severity("HIGH", aliases=[GHSA])]
    expired, state = _watch(initial, "expired", current, capsys, kinds=kinds, options=options, expected=1,
                            matched={"mitigation_expired": 2}, events=["severity_changed", "mitigation_expired"] * 2)
    assert state["coverage"] == "partial"
    assert {row["manifest"] for row in state["events"]} == {"0/requirements.txt", "1/requirements.txt"}
    assert "private-" not in str(state["events"])
    repeat, _ = _watch(expired, "repeat", current, capsys, kinds=kinds, options=options)
    for project in ("project-0001", "project-0002"):
        risk, = read(repeat / project / "open-risks.json")
        assert risk["status"] == "open" and risk["mitigation_status"] == "expired"
    policy = read(tmp_path / "policy.json")
    policy["mitigations"][0]["review_by"] = "2031-02-28"
    write(tmp_path / "policy.json", policy)
    renewed, _ = _watch(repeat, "renewed", current, capsys, kinds=("any",), options=options)
    assert read(renewed / "project-0001/open-risks.json")[0]["mitigation_status"] == "active"


def test_strict_coverage_keeps_an_unconfirmed_risk_open_even_with_complete_inventory(tmp_path, capsys):
    initial = _initial(tmp_path, _records())
    vanished, state = _watch(initial, "vanished", [], capsys, kinds=("any",), strict=True, blocked=True,
                             expected=3, matched={"advisory_unconfirmed": 1}, events=["advisory_unconfirmed"])
    assert state["coverage"] == "complete_for_inputs" and state["unconfirmed"] == 1
    repeated, state = _watch(vanished, "still-missing", [], capsys, strict=True, blocked=True, expected=3)
    assert state["unconfirmed"] == 1 and not read(repeated / "findings.json")
    assert read(repeated / "project-0001/open-risks.json")[0]["status"] == "open"
    _, state = _watch(repeated, "restored", _records(), capsys, kinds=("any",), strict=True)
    assert state["unconfirmed"] == 0


def test_stale_risk_source_is_visible_even_without_a_finding_or_inventory_gap(tmp_path, capsys):
    initial = _initial(tmp_path, [])
    stale = _epss(tmp_path, age=20)
    blocked, state = _watch(initial, "blocked", [], capsys, strict=True, options=("--epss", str(stale)),
                            expected=3, blocked=True)
    assert state["coverage"] == "complete_for_inputs" and not state["unconfirmed"]
    summary = read(blocked / "summary.json")
    assert summary["risk"]["coverage"] == "partial" and summary["findings"] == 0
    html = (blocked / "index.html").read_text(encoding="utf-8")
    assert 'id="risk-summary"' in html and "EPSS snapshot is stale" in html and "FIRST EPSS" in html
    assert summary["risk"]["sources"]["epss"]["sha256"] in html
    assert "stale" in (blocked / "summary.md").read_text(encoding="utf-8")
    current = _epss(tmp_path)
    refreshed, _ = _watch(blocked, "refreshed", [], capsys, strict=True, options=("--epss", str(current)))
    assert "EPSS snapshot is stale" not in (refreshed / "index.html").read_text(encoding="utf-8")


def test_require_complete_precedes_an_event_policy_for_a_partial_inventory(tmp_path, monkeypatch, capsys):
    initial, records, options = _scan(tmp_path, monkeypatch)
    _day(monkeypatch, 2)
    blocked, state = _watch(initial, "blocked", records, capsys, kinds=("any",), strict=True, options=options,
                            expected=3, blocked=True, matched={"mitigation_expired": 1}, events=["mitigation_expired"])
    assert state["coverage"] == "partial" and not state["unconfirmed"]
    _, state = _watch(blocked, "default", records, capsys, options=options)
    assert state["coverage"] == "partial" and not state["events"]


def test_policy_is_optional_and_a_nonmatching_filter_leaves_other_changes_visible(tmp_path, capsys):
    initial = _initial(tmp_path, [])
    report, state = _watch(initial, "visible", _records(), capsys, kinds=("mitigation_expired",), events=["new_advisory"])
    assert state["status"] == "observed"
    _, state = _watch(report, "default", _records(severity="HIGH"), capsys, events=["severity_changed"])
    assert state["status"] == "observed"


def test_incomplete_lookup_takes_priority_over_a_policy_hit_without_the_strict_flag(tmp_path, capsys):
    initial = _initial(tmp_path, [])
    gap = _records()[0]
    gap["id"] = "TEST-private-gap"
    gap["affected"][0]["ranges"][0]["type"] = "GIT"
    report, state = _watch(initial, "gap", [gap, *_records()], capsys, kinds=("new_advisory",),
                           expected=3, matched={"new_advisory": 1}, events=["new_advisory"])
    assert state["coverage"] == "partial" and not state["event_policy"]["coverage_blocked"]
    assert read(report / "summary.json")["projects"][0]["lookup_issues"] == ["osv_range_unresolved"]
    assert len(read(report / "findings.json")) == 1
    _, state = _watch(report, "recovered", _records(), capsys, kinds=("any",), strict=True)
    assert state["coverage"] == "complete_for_inputs"
