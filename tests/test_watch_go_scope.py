"""Observe a changed advisory on the same saved Go build, without a checkout or network."""
import json

import pytest

from scripts import ci
from tests import test_ci_go_list as go
from tests.test_ci import read, write
from tests.test_ci_go_list import offline as offline
from tests.test_ci_go_scope import _CVE, _KEY, _OTHER, _check, _results, _scoped
from tests.test_watch_action import _replay, runner as runner
from tests.test_watch_event_cli import _watch


_EVENT = "go_import_match"


def _start(tmp_path, old, *, partial=False, unresolved=()):
    root = tmp_path / "checkout"
    records = go._records()
    records[-1]["Imports"].append(go._PUBLIC)
    records[-1]["Deps"].append(go._PUBLIC)
    if partial:
        records[-1]["Imports"].append("example.org/missing/library")
    records.append(go._package(go._PUBLIC, version="v1.2.3"))
    go._save(root, records)
    out, summary, _ = go._scan(root, advisories=[old, *unresolved])
    assert summary["coverage"] == ("partial" if partial or unresolved else "complete_for_inputs")
    root.rename(tmp_path / "retired")
    row, = _results(out)
    return out, row


def _match(run, state, *, count, advisory, manifest=go._FILE):
    event, = [item for item in state["events"] if item["kind"] == _EVENT]
    assert event["manifest"] == manifest and event["purl"] == go._LEAF and event["cve"] == advisory
    assert event["status"] == "open" and event["previous_import_count"] == 0 and event["import_count"] == count
    assert type(event["previous_import_count"]) is type(event["import_count"]) is int
    html = (run / "index.html").read_text(encoding="utf-8")
    card = html.split(f'data-kind="{_EVENT}"', 1)[1].split("</article>", 1)[0]
    assert "New Go import match" in card and f"Matching packages · 0 → {count}" in card
    for private in (go._PUBLIC, go._CODEC, _OTHER, "go-import:", "HiddenCodecEntry", "freebsd", "riscv64"):
        assert private not in json.dumps(event) and private not in card
    assert f"New Go import match · 1" in (run / "summary.md").read_text(encoding="utf-8")


def test_alias_and_multiple_new_package_matches_raise_one_policy_event_then_settle(tmp_path, capsys):
    old = {**_scoped(_OTHER), "aliases": ["GHSA-2222-3333-4444"]}
    start, previous = _start(tmp_path, old)
    _check(previous, "not_in_export", [_OTHER])
    current = {**_scoped(go._CODEC, limited=True), "id": _CVE, "aliases": old["aliases"]}
    imports = current["affected"][0]["ecosystem_specific"]["imports"]
    imports.extend([{"path": go._PUBLIC}, {"path": go._PUBLIC}, {"path": _OTHER}])
    changed, state = _watch(start, "changed", [current], capsys, kinds=(_EVENT,), strict=True,
                            expected=1, matched={_EVENT: 1}, events=[_EVENT])
    _match(changed, state, count=2, advisory=_CVE)
    row, = _results(changed)
    _check(row, "imported", [go._PUBLIC, go._CODEC, _OTHER], [go._PUBLIC, go._CODEC], limited=True)
    assert row["dependency_paths"] == previous["dependency_paths"] and state["unconfirmed"] == 0
    repeat, _ = _watch(changed, "again", [current], capsys, kinds=(_EVENT,), strict=True)
    assert _results(repeat) == [row]


@pytest.mark.parametrize("kinds", [(), ("new_advisory",), (_EVENT,), ("any",)])
def test_scope_and_fix_and_severity_changes_are_independent(tmp_path, capsys, kinds):
    start, _ = _start(tmp_path, _scoped(_OTHER))
    current = _scoped(go._CODEC, interval=True)
    current["database_specific"]["severity"] = "CRITICAL"
    events = [_EVENT, "severity_changed", "fix_hints_changed"]
    matched = {kind: 1 for kind in events if kind in kinds or "any" in kinds}
    out, state = _watch(start, "updated", [current], capsys, kinds=kinds, expected=int(bool(matched)),
                        matched=matched, events=events)
    _match(out, state, count=1, advisory=current["id"])
    row, = _results(out)
    _check(row, "imported", [go._CODEC], [go._CODEC])
    assert row["severity"] == "CRITICAL"


def test_new_advisory_is_not_a_change_to_a_known_import_scope(tmp_path, capsys):
    old = _scoped(_OTHER)
    start, _ = _start(tmp_path, old)
    introduced = {**_scoped(go._CODEC), "id": "TEST-GO-2"}
    out, state = _watch(start, "new", [introduced, old], capsys, kinds=(_EVENT,), strict=True,
                        events=["new_advisory"])
    event, = state["events"]
    assert event["cve"] == introduced["id"] and not state["event_policy"]["matched"]
    rows = {item["cve"]: item for item in _results(out)}
    _check(rows[old["id"]], "not_in_export", [_OTHER])
    _check(rows[introduced["id"]], "imported", [go._CODEC], [go._CODEC])


@pytest.mark.parametrize("change", ["no_prior_scope", "no_current_scope", "partial_prior", "partial_current",
                                     "already_imported", "reverse", "partial_graph"])
def test_only_a_complete_negative_to_positive_transition_qualifies(tmp_path, capsys, change):
    old, current = _scoped(_OTHER), _scoped(go._CODEC)
    if change == "no_prior_scope":
        old = go._advisory()
    elif change == "no_current_scope":
        current = go._advisory()
    elif change in ("partial_prior", "partial_current"):
        record = old if change == "partial_prior" else current
        record["affected"][0]["ecosystem_specific"]["imports"].append({"path": "../invalid"})
    elif change == "already_imported":
        old = _scoped(go._PUBLIC)
    elif change == "reverse":
        old, current = current, old
    partial = change == "partial_graph"
    start, before = _start(tmp_path, old, partial=partial)
    out, _ = _watch(start, "recheck", [current], capsys, kinds=(_EVENT,), strict=True,
                    expected=3 if partial else 0, blocked=partial)
    after, = _results(out)
    if change == "no_prior_scope":
        assert _KEY not in before
    elif change in ("already_imported", "reverse"):
        previous = go._PUBLIC if change == "already_imported" else go._CODEC
        _check(before, "imported", [previous], [previous])
    elif change == "partial_prior" or partial:
        _check(before, "unknown", [_OTHER], complete=False)
    else:
        _check(before, "not_in_export", [_OTHER])
    if change == "no_current_scope":
        assert _KEY not in after
    elif change == "reverse":
        _check(after, "not_in_export", [_OTHER])
    else:
        _check(after, "imported", [go._CODEC], [go._CODEC], complete=not partial and change != "partial_current")


@pytest.mark.parametrize("side", ["old", "new"])
def test_incomplete_catalog_comparison_never_confirms_first_match(tmp_path, capsys, side):
    gap = {**go._advisory(interval=True), "id": "TEST-GO-UNRESOLVED"}
    gap["affected"][0]["ranges"][0]["type"] = "GIT"
    start, previous = _start(tmp_path, _scoped(_OTHER), unresolved=[gap] if side == "old" else [])
    _check(previous, "not_in_export", [_OTHER])
    records = [_scoped(go._CODEC)]
    if side == "new":
        records.append(gap)
    out, state = _watch(start, "recheck", records, capsys, kinds=(_EVENT,), strict=True,
                        expected=3 if side == "new" else 0, blocked=side == "new")
    assert not state["events"]
    row, = _results(out)
    _check(row, "imported", [go._CODEC], [go._CODEC])


def test_reappearance_after_unconfirmed_is_not_a_confirmed_scope_transition(tmp_path, capsys):
    start, _ = _start(tmp_path, _scoped(_OTHER))
    gap, state = _watch(start, "missing", [], capsys, kinds=(_EVENT,), strict=True,
                        blocked=True, expected=3, events=["advisory_unconfirmed"])
    assert state["unconfirmed"] == 1
    pending, = read(gap / "summary.json")["unconfirmed"]
    assert _KEY not in pending and "go_import_count" not in pending
    risk, = read(gap / "project-0001/open-risks.json")
    assert risk["status"] == "open" and not read(gap / "findings.json")
    restored, state = _watch(gap, "restored", [_scoped(go._CODEC)], capsys, kinds=(_EVENT,), strict=True)
    assert state["unconfirmed"] == 0
    row, = _results(restored)
    _check(row, "imported", [go._CODEC], [go._CODEC])


def test_shared_module_and_advisory_are_compared_per_saved_build(tmp_path, capsys):
    root = tmp_path / "checkout"
    root.mkdir()
    go._save(root / "one", go._records())
    go._save(root / "two", [
        go._package(go._APP, [go._PUBLIC], root=True),
        go._package(go._PUBLIC, version="v1.2.3"),
    ])
    db = write(tmp_path / "old.json", [_scoped(_OTHER)])
    start = tmp_path / "initial"
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--require-complete", "-o", str(start)]) == 0
    root.rename(tmp_path / "retired")
    current = _scoped(go._CODEC)
    out, state = _watch(start, "updated", [current], capsys, kinds=(_EVENT,), strict=True,
                        expected=1, matched={_EVENT: 1}, events=[_EVENT])
    _match(out, state, count=1, advisory=current["id"], manifest="one/go-deps.json")
    rows = {row["manifest"]: row for row in _results(out)}
    _check(rows["one/go-deps.json"], "imported", [go._CODEC], [go._CODEC])
    _check(rows["two/go-deps.json"], "not_in_export", [go._CODEC])


def test_watch_action_reports_go_counts_and_keeps_failed_report_reusable(runner, monkeypatch):
    start, _ = _start(runner, _scoped(_OTHER))
    current = _scoped(go._CODEC, limited=True)
    write(runner / "alerts.json", [current])
    options = dict(fail_on_event=_EVENT, require_complete="true")
    alert = _replay(runner, monkeypatch, previous=start, code=1, events=1, **options)
    _match(alert, read(alert / "watch.json"), count=1, advisory=current["id"])
    job_summary = (runner / "summary").read_text(encoding="utf-8")
    assert not any(token in job_summary for token in (_OTHER, go._CODEC, "HiddenCodecEntry", go._LEAF))
    repeat = _replay(runner, monkeypatch, previous=alert, **options)
    assert _results(alert) == _results(repeat)
    assert read(repeat / "watch.json")["event_policy"]["matched"] == {}
