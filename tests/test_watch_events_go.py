"""A newly documented import in one saved Go build is a separate watch event."""
from copy import deepcopy
import hashlib
import json

import pytest

from scripts import ci_diff, go_scope, watch_events


_CVE = "CVE-2099-0999"
_GO = "GO-2099-0999"
_MODULE = "example.org/demo"
_PURL = f"pkg:golang/{_MODULE}@v1.2.3"
_ONE = _MODULE + "/private-codec"
_TWO = _MODULE + "/private-reader"
_OTHER = _MODULE + "/private-inactive"
_REFS = ["go-import:" + name for name in (_ONE, _TWO)]
_KIND = "go_import_match"


def _row(advisory=_GO, *, aliases=(), purl=_PURL, manifest="go-deps.json"):
    row = {"manifest": manifest, "purl": purl, "cve": advisory, "aliases": list(aliases),
           "component_refs": _REFS.copy(), "severity": "LOW"}
    row["fingerprint"] = ci_diff.fingerprint(row)
    return row


def _previous(count=0, **kwargs):
    return {**_row(**kwargs), "go_import_count": count}


def _current(paths=(_ONE, _TWO, _OTHER), *, inventory=True, scoped=True, **kwargs):
    row = _row(**kwargs)
    row["dependency_paths"] = [{"component_ref": ref, "status": "resolved",
                                "steps": [{"to": ref, "purl": row["purl"]}]} for ref in row["component_refs"]]
    scope = {"paths": sorted(paths), "complete": scoped, "reasons": [] if scoped else ["go_osv_imports_missing"],
             "platform_restricted": True, "symbols_declared": True}
    row["go_package_evidence"] = go_scope.compare(row, scope, inventory_complete=inventory)
    return row


def _compare(before, after, *, pending=None, old_complete=True, complete=True):
    pending = [] if pending is None else pending
    inputs = deepcopy((before, after, pending))
    events, risks, missing = watch_events.compare_project(
        before, after, pending, {}, previous={}, policy=None, today="2030-01-01",
        old_complete=old_complete, complete=complete)
    assert inputs == (before, after, pending)
    assert all(risk["status"] == "open" for risk in risks)
    assert all(key not in json.dumps((events, risks, missing))
               for key in ("go_import_count", "go_package_evidence", "go_import_scope"))
    assert "private-" not in json.dumps(events)
    return events, missing


@pytest.mark.parametrize("manifest", ["go-deps.json", "services/api/go-deps.json"])
@pytest.mark.parametrize("paths,count", [([_ONE], 1), ([_TWO, _ONE, _OTHER], 2)])
def test_first_confirmed_intersection_has_a_stable_count_only_event(manifest, paths, count):
    old = _previous(manifest=manifest, aliases=["GHSA-aa-bb-cc"])
    row = _current(paths, manifest=manifest, advisory=_CVE, aliases=["ghsa-aa-bb-cc"])
    assert row["go_package_evidence"]["complete"]
    row["component_refs"].reverse()
    events, missing = _compare([old], [row])
    key = [_KIND, row["fingerprint"], 0, count]
    identity = hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()
    assert not missing and events == [{
        "id": identity, "kind": _KIND, "cve": _CVE, "manifest": manifest, "purl": _PURL,
        "status": "open", "previous_import_count": 0, "import_count": count,
    }]
    assert _compare([old], [row])[0] == events
    repeat = _previous(count, manifest=manifest, advisory=_CVE)
    assert _compare([repeat], [row]) == ([], [])


def test_fix_and_severity_events_are_independent():
    row = {**_current(), "severity": "HIGH", "osv_fix_versions": ["1.2.5"]}
    events, _ = _compare([_previous()], [row])
    assert len({event["id"] for event in events}) == 3
    assert {event["kind"] for event in events} == {_KIND, "severity_changed", "fix_hints_changed"}
    assert next(event["fix_hints"] for event in events if event["kind"] == "fix_hints_changed") == ["v1.2.5"]


@pytest.mark.parametrize("prior", [None, False, True, 0.0, "0", -1, 1, 2, 128, [], {}])
def test_missing_unknown_or_any_prior_import_is_not_a_new_match(prior):
    assert _compare([_previous(prior)], [_current()]) == ([], [])


def test_legacy_observation_with_no_prior_scope_cannot_produce_a_transition():
    assert _compare([_row()], [_current()]) == ([], [])


@pytest.mark.parametrize("old_complete,complete", [(False, False), (True, False), (False, True), (1, True), (True, 1)])
def test_incomplete_lookups_do_not_raise_import_alerts(old_complete, complete):
    assert _compare([_previous()], [_current()], old_complete=old_complete, complete=complete) == ([], [])


@pytest.mark.parametrize("inventory,scoped", [(False, False), (True, False), (False, True)])
def test_even_an_imported_path_needs_complete_source_and_inventory(inventory, scoped):
    row = _current(inventory=inventory, scoped=scoped)
    assert row["go_package_evidence"]["status"] == "imported"
    assert _compare([_previous()], [row]) == ([], [])


@pytest.mark.parametrize("data", [
    None, [], {}, {"status": "not_in_export"}, {"status": "unknown"}, {"complete": False}, {"complete": 1},
    {"reasons": ["go_build_export_incomplete"]}, {"imported_refs": []}, {"imported_refs": 1},
    {"imported_refs": [_REFS[0]]}, {"imported_refs": [_REFS[0], _REFS[0]]},
    {"imported_refs": ["go-import:" + _OTHER]}, {"affected_packages": [_ONE, _TWO, _TWO]},
    {"affected_packages": [None]}, {"affected_packages": [_MODULE + "2"]}, {"affected_packages": []},
    {"affected_packages": [_ONE] * 129}, {"affected_packages": [_ONE, _TWO, "https://private-url.invalid"]},
    {"calls_evaluated": True}, {"is_reachable": False}, {"runtime_proven": True},
    {"platform_evaluated": True}, {"platform_restricted": "yes"}, {"symbols_declared": 1},
])
def test_unknown_or_contradictory_current_evidence_is_not_a_transition(data):
    row = _current()
    if data == {}:
        row.pop("go_package_evidence")
    elif type(data) is dict:
        row["go_package_evidence"].update(data)
    else:
        row["go_package_evidence"] = data
    assert _compare([_previous()], [row]) == ([], [])


@pytest.mark.parametrize("where", ["old", "new", "both"])
def test_component_identity_is_checked_even_when_module_identity_agrees(where):
    old, new = _previous(), _current()
    if where in ("old", "both"):
        old["component_refs"] = [_REFS[0], _REFS[0]]
    if where in ("new", "both"):
        new["component_refs"] = [_REFS[0], _REFS[0]]
    assert _compare([old], [new]) == ([], [])
    assert _compare([{**_previous(), "component_refs": [_REFS[0]]}], [_current()]) == ([], [])


def test_missing_and_pending_advisories_leave_no_stale_import_count():
    prior = {**_previous(), "go_package_evidence": {"prior": 1}, "go_import_scope": {"unsafe": True}}
    events, missing = _compare([prior], [])
    assert [event["kind"] for event in events] == ["advisory_unconfirmed"]
    assert missing == [_row()]
    assert _compare([], [], pending=[prior]) == ([], missing)
    assert _compare([], [_current()], pending=missing) == ([], [])
    assert _compare([], [_current()], pending=[prior]) == ([], [])
    assert _compare([_previous()], [_current()], pending=[prior]) == ([], [])
    assert _compare([_previous()], [{**_current(), "pending": True}]) == ([], [])


def test_new_disjoint_advisories_or_different_modules_do_not_trigger():
    assert [e["kind"] for e in _compare([], [_current()])[0]] == ["new_advisory"]
    for row in (_current(advisory=_CVE), _current(manifest="nested/go-deps.json"),
                _current(purl=_PURL.replace("1.2.3", "1.2.4"))):
        events, missing = _compare([_previous()], [row])
        assert {e["kind"] for e in events} == {"new_advisory", "advisory_unconfirmed"}
        assert missing == [_row()]


@pytest.mark.parametrize("manifest,purl", [
    ("go.mod", _PURL), ("other-go-deps.json", _PURL), ("go-deps.json", "pkg:npm/demo@1.2.3"),
    ("go-deps.json", _PURL + "?qualifier=unsupported"), ("go-deps.json", _PURL + "#codec"),
])
def test_only_the_go_export_and_exact_module_coordinate_are_supported(manifest, purl):
    old = _previous(manifest=manifest, purl=purl)
    row = _current(manifest=manifest, purl=purl)
    row["go_package_evidence"] = _current()["go_package_evidence"]
    assert _compare([old], [row]) == ([], [])


def test_ambiguous_merges_or_splits_are_not_single_advisory_transitions():
    first, second = _previous(), _previous(1, advisory="GO-OTHER")
    joined = _current(advisory=_CVE, aliases=[_GO, "GO-OTHER"])
    assert _compare([first, second], [joined]) == ([], [])
    assert _compare([first, first], [joined]) == ([], [])
    assert _compare([first], [joined, joined]) == ([], [])
    old = _previous(advisory=_CVE, aliases=[_GO, "GO-OTHER"])
    assert _compare([old], [_current(), _current(advisory="GO-OTHER")]) == ([], [])


def test_one_confirmed_transition_does_not_depend_on_an_unrelated_advisory():
    row = _current(advisory="GO-NEW")
    events, _ = _compare([_previous(), _previous(1, advisory=_CVE)],
                         [row, _current(advisory=_CVE), _current(paths=[_OTHER])])
    assert [e["kind"] for e in events] == ["new_advisory"]
    events, _ = _compare([_previous(), _previous(1, advisory=_CVE)],
                         [row, _current(advisory=_CVE), _current()])
    assert {(e["kind"], e["cve"]) for e in events} == {("new_advisory", "GO-NEW"), (_KIND, _GO)}


def test_previously_imported_in_another_version_does_not_merge_aliases():
    newer = _PURL.replace("v1.2.3", "v1.2.4")
    events, _ = _compare([_previous(), _previous(1, purl=newer, aliases=[_CVE])],
                         [_current(purl=newer, advisory=_CVE), _current(advisory=_CVE, aliases=[_GO])])
    assert [(event["kind"], event["purl"]) for event in events] == [(_KIND, _PURL)]
