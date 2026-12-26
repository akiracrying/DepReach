"""Watch policy applies to this recheck's events, independent of CI findings."""
from argparse import Namespace

import pytest

from scripts import ci_html, watch
from tests.test_ci_risk import _epss, _kev, _scan, _SCORES, _watch, repo
from tests.test_watch import advisory, previous, read, recheck, write


_PRIVATE = "private-advisory-fixture"
_KINDS = tuple(ci_html.WATCH_LABELS)


def _options(*kinds):
    return [arg for kind in kinds for arg in ("--fail-on-event", kind)]


@pytest.mark.parametrize("selected", [*_KINDS, "any"])
def test_each_event_kind_counts_only_the_requested_changes(selected):
    report = {"coverage": "complete_for_inputs", "unconfirmed": [], "status": "observed", "exit_code": 0}
    events = [{"kind": kind, "id": f"{kind}-{i}"} for kind in _KINDS for i in range(2)]
    args = Namespace(fail_on_event=[selected, selected], require_complete=False)
    watch._event_policy(report, events, args)
    wanted = _KINDS if selected == "any" else (selected,)
    assert (report["status"], report["exit_code"]) == ("policy_failed", 1)
    assert report["event_policy"] == {"fail_on_event": [selected], "require_complete": False,
                                      "matched": {kind: 2 for kind in wanted}, "coverage_blocked": False}


@pytest.mark.parametrize("selection,counts", [
    (["new_advisory", "new_advisory"], {"new_advisory": 2}),
    (["new_advisory", "any", "any"], {"new_advisory": 2, "fix_hints_changed": 1}),
    (["new_advisory", "fix_hints_changed", "new_advisory"], {"new_advisory": 2, "fix_hints_changed": 1}),
    (["severity_changed", "mitigation_expired"], {}),
])
def test_repeatable_cli_ignores_duplicate_and_overlapping_selectors(previous, selection, counts, capsys):
    capsys.readouterr()
    records = [advisory(fix="1.1"), advisory(_PRIVATE), advisory("TEST-extra")]
    output, state = recheck(previous, records, options=_options(*selection), code=int(bool(counts)))
    summary = read(output / "summary.json")
    assert state["event_policy"] == summary["event_policy"] == {
        "fail_on_event": sorted(set(selection)), "require_complete": False, "matched": counts,
        "coverage_blocked": False,
    }
    assert len(state["events"]) == 3 and summary["findings"] == 3
    assert summary["status"] == state["status"] == ("policy_failed" if counts else "observed")
    stdout = capsys.readouterr().out
    markdown = (output / "summary.md").read_text(encoding="utf-8")
    assert f"{sum(counts.values())} matched events | coverage gate off" in stdout
    assert f"{sum(counts.values())} matched events · coverage gate off" in markdown
    assert not any(token in stdout + markdown for token in (_PRIVATE, "requirements.txt", "pkg:pypi/"))


def test_saved_failure_and_old_events_cannot_reapply_or_enable_last_runs_policy(previous):
    records = [advisory(), advisory(_PRIVATE)]
    first, state = recheck(previous, records, options=_options("any"), code=1)
    assert state["status"] == "policy_failed"
    # watch.json is an export. Rechecks use the validated inventory and finding history.
    write(first / "watch.json", {"events": [{"kind": "new_advisory"}] * 3})
    again, state = recheck(first, records[::-1], "replayed", options=_options("any"))
    assert not state["events"] and state["event_policy"]["matched"] == {}
    assert state["status"] == "observed"
    legacy, state = recheck(again, [*records, advisory("TEST-extra")], "without-policy")
    assert [event["kind"] for event in state["events"]] == ["new_advisory"]
    assert "event_policy" not in state and "event_policy" not in read(legacy / "summary.json")
    assert "Event policy" not in (legacy / "summary.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("options,blocked", [([], False), (["--require-complete"], True)])
def test_lookup_failure_keeps_exit_three_over_policy_hit(previous, options, blocked):
    record = advisory()
    record["affected"][0]["ranges"][0]["type"] = "GIT"
    output, state = recheck(previous, [record], options=[*_options("any"), *options], code=3)
    summary = read(output / "summary.json")
    assert summary["status"] == state["status"] == "incomplete"
    assert state["event_policy"] == summary["event_policy"] == {
        "fail_on_event": ["any"], "require_complete": blocked, "coverage_blocked": blocked,
        "matched": {"advisory_unconfirmed": 1},
    }
    assert summary["projects"][0]["lookup_issues"] == ["osv_range_unresolved"]


@pytest.mark.parametrize("flags,expected", [
    ("current", 1), ("stale_kev", 3), ("stale_epss", 3), ("missing_alias", 3),
])
def test_strict_gate_covers_requested_risk_snapshots_even_with_full_inventory(repo, flags, expected):
    initial, _ = _scan(repo)
    snapshot = repo.parent / "osv.json"
    record, = read(snapshot)
    record["database_specific"]["severity"] = "HIGH"
    write(snapshot, [record])
    kev = _kev(repo.parent, age=20 if flags == "stale_kev" else 0)
    epss = _epss(repo.parent, age=20 if flags == "stale_epss" else 0,
                 rows=_SCORES[:1] if flags == "missing_alias" else _SCORES)
    args = ["--kev", kev, "--epss", epss]
    output, state = _watch(initial, "strict", *args, "--require-complete", *_options("any"), expect=expected)
    summary = read(output / "summary.json")
    assert summary["coverage"] == state["coverage"] == "complete_for_inputs"
    assert summary["risk"]["coverage"] == ("partial" if expected == 3 else "complete_for_findings")
    assert summary["event_policy"] == state["event_policy"] == {
        "fail_on_event": ["any"], "require_complete": True, "coverage_blocked": expected == 3,
        "matched": {"severity_changed": 1},
    }
    assert summary["status"] == ("incomplete" if expected == 3 else "policy_failed")
    # Missing or stale scores never generate an event themselves.
    _, repeat = _watch(output, "same", *args, *_options("any"))
    assert not repeat["events"] and repeat["event_policy"]["coverage_blocked"] is False
    _, strict = _watch(output, "strict-repeat", *args, "--require-complete", expect=3 if expected == 3 else 0)
    assert strict["event_policy"] == {"fail_on_event": [], "require_complete": True,
                                       "matched": {}, "coverage_blocked": expected == 3}


@pytest.mark.parametrize("stage", ["previous_report", "export"])
@pytest.mark.parametrize("strict", [True, False])
def test_errors_take_priority_and_never_report_unexported_hits(previous, stage, strict, monkeypatch, capsys):
    capsys.readouterr()
    if stage == "previous_report":
        write(previous / "findings.json", [])
    else:
        def fail(*args, **kwargs):
            raise RuntimeError(_PRIVATE)

        monkeypatch.setattr(ci_html, "write_report", fail)
    flags = _options("new_advisory")
    if strict:
        flags.append("--require-complete")
    output, state = recheck(previous, [advisory(), advisory("TEST-new")], options=flags, code=4)
    assert state["status"] == "error" and state["error"]["stage"] == stage
    assert state["coverage"] == "unknown" and not state["events"]
    assert state["event_policy"] == {"fail_on_event": ["new_advisory"], "require_complete": strict,
                                      "matched": {}, "coverage_blocked": strict}
    assert not (output / "summary.json").exists()
    assert _PRIVATE not in capsys.readouterr().out + (output / "watch.json").read_text(encoding="utf-8")


@pytest.mark.parametrize("flags", [["--fail-on-event"], ["--fail-on-event", "unknown"], ["--fail-on", "any"]])
def test_unknown_event_or_abbreviated_option_fails_before_output(previous, flags):
    output = previous.parent / "invalid"
    with pytest.raises(SystemExit) as exc:
        watch.main([str(previous), "--offline", "-o", str(output), *flags])
    assert exc.value.code == 2 and not output.exists()
