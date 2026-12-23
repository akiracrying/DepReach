"""Rehash altered supply evidence to test the saved report contract independently of CI."""
from collections import Counter
import json

import pytest

from scripts import ci_explain, supply_explain
from tests.test_ci import read, write
from tests.test_ci_supply import _DIRECT, _GATE, _LOCK as NPM, _checkout, _compare, _inputs, offline
from tests.test_pnpm_profile import _LOCK, _SRI, _project
from tests.test_supply_explain import _comparison, _lock, _reject, _save, reports


_PNPM = "private-user/web/pnpm-lock.yaml"
_PEER = "pkg:npm/%40private-scope/plugin@1.2.3"
_SHARED = "pkg:npm/private-lib@2.0.0"
_OLD = "pkg:npm/private-host@1.0.0"
_NEW = "pkg:npm/private-host@1.0.1"
_BOTH = "npm_multiple_managers"


def _event(kind, purl=_PEER):
    return {"manifest": _PNPM, "kind": kind, "purl": purl, "previous_purl": purl, "location": purl}


def _sample(r, *, mixed=False, path=_PNPM):
    if not mixed:
        r.base["projects"].clear()
        r.head["projects"].pop()  # Keep the unrelated Python project in slot 1.
        r.supply.update(projects=[], events=[])
    overlap = mixed and path == _PNPM
    if overlap:
        r.supply["projects"][0]["gaps"] = [_BOTH]
    for side, version in ((r.base, _OLD), (r.head, _NEW)):
        # Two peer-specific installations share the same declaration.
        lock = _lock(path, len(side["projects"]) + 1, [_PEER, _SHARED, version], 4)
        side["projects"].append({**lock, "provider": "pnpm"})
    r.supply["projects"].append(_comparison(path, path, 2, 1, 1, [_BOTH] if overlap else []))
    for kind in ("integrity_changed", "source_changed"):
        r.supply["events"].append({**_event(kind), "manifest": path})


def _store(r, provider="pnpm", **kwargs):
    return _save(r, override={"provider": provider, **kwargs})


@pytest.mark.parametrize("mixed", [False, True])
def test_offline_preview_uses_each_saved_managers_policy_and_its_own_html_label(tmp_path, capsys, mixed):
    for side in ("base", "head"):
        root = tmp_path / side
        lock = _LOCK if side == "base" else _LOCK.replace(_SRI[2], _SRI[1])
        _project(root / "private-pnpm", lock=lock)
        if mixed:
            _checkout(root / "private-npm")
            if side == "head":
                path = root / "private-npm" / NPM
                data = read(path)
                data["packages"][_DIRECT]["integrity"] = _SRI[2]
                write(path, data)
    run, _, _ = _compare(tmp_path, capsys, _GATE, expected=1)
    before = _inputs(run)
    for side in ("base", "head"):
        (tmp_path / side).rename(tmp_path / ("retired-" + side))
    output, html = tmp_path / "preview.json", tmp_path / "preview.html"
    assert ci_explain.main([str(run), "--scope", "supply-chain", "--provider", "openai", "--model", "offline",
                            "--dry-run", "--output", str(output), "--html", str(html)]) == 0
    preview, page = read(output), html.read_text(encoding="utf-8")
    assert before == _inputs(run) and preview["scan_exit_code"] == 1 and preview["scan_unchanged"] is True
    assert preview["status"] == "preview" and "No requests were sent." in page
    assert len(preview["entries"]) == (2 if mixed else 1)
    for index, entry in enumerate(preview["entries"], 1):
        pnpm = not mixed or index == 2
        assert entry["project_index"] == entry["event_index"] == index
        if pnpm:
            assert entry["manager"] == "pnpm"
        else:
            assert "manager" not in entry
        body = entry["body"]
        packet = json.loads(body["input"])
        assert packet["scope"] == ("pnpm_supply_chain_only" if pnpm else "npm_supply_chain_only")
        allowed = body["text"]["format"]["schema"]["properties"]["next_steps"]["items"]["enum"]
        assert ("inspect_install_scripts" in allowed) != pnpm
    label = "npm + pnpm" if mixed else "pnpm"
    assert f"<h1>{label} lockfile changes</h1>" in page and "pnpm version declaration" in page
    assert all(value not in page + json.dumps(preview) for value in ("private-", "pkg:npm/", "sha512-", "1.0.0"))


def test_exact_release_counts_are_independent_of_peer_contexts_and_do_not_disclose_identifiers(reports):
    _sample(reports)
    reports.head["exit_code"] = 1
    root = _store(reports, fail_on=True, triggered=True)
    code, entries, omitted = supply_explain.packets(root, 2)
    assert code == 1 and not omitted
    assert [(project, event) for project, event, _ in entries] == [(2, 1), (2, 2)]
    for (_, _, packet), kind in zip(entries, ("integrity_changed", "source_changed")):
        assert packet == {"scope": "pnpm_supply_chain_only", "includes_code": False, "evidence": [
            {"id": "e1", "kind": "lock_change", "value": {"kind": kind, "version_relation": "same_version"}},
            {"id": "e2", "kind": "comparison", "value": {
                "coverage": "complete_for_inputs", "project_gap_count": 0, "compared": 2, "added": 1, "removed": 1}},
            {"id": "e3", "kind": "supply_policy", "value": {"enabled": True, "triggered": True}},
        ]}
    assert supply_explain.packets(root, 1) == (1, entries[:1], Counter(limit=1))


@pytest.mark.parametrize("overlap", [True, False])
def test_mixed_reports_retain_manager_order_and_independent_scopes(reports, overlap):
    _sample(reports, mixed=True, path=_PNPM if overlap else "z/pnpm-lock.yaml")
    _, entries, omitted = supply_explain.packets(_store(reports, "mixed"), 4)
    assert omitted == Counter(limit=1)
    assert [(p, i, data["scope"]) for p, i, data in entries] == [
        (2, 1, "npm_supply_chain_only"), (2, 2, "npm_supply_chain_only"),
        (2, 3, "npm_supply_chain_only"), (3, 4, "pnpm_supply_chain_only")]
    expected = "partial" if overlap else "complete_for_inputs"
    assert all(packet["evidence"][1]["value"]["coverage"] == expected for _, _, packet in entries)
    assert "private" not in json.dumps(entries)


@pytest.mark.parametrize("reason", ["pnpm_package_metadata_missing", "pnpm_source_unmodeled", "npm_identity_invalid"])
def test_partial_capture_retains_positive_pairs_without_claiming_unmatched_versions(reports, reason):
    _sample(reports)
    project = reports.supply["projects"][0]
    project.update(added=0, removed=0, compared=1, gaps=sorted([reason, "pnpm_inventory_incomplete"]))
    reports.head["projects"][-1]["completeness"] = "partial"
    reports.head["exit_code"] = 3
    code, entries, _ = supply_explain.packets(_store(reports, fail_on=True, triggered=True), 2)
    assert code == 3 and len(entries) == 2
    assert entries[1][2]["evidence"][1]["value"] == {
        "coverage": "partial", "project_gap_count": 2, "compared": 1, "added": 0, "removed": 0,
    }
    reports.supply["events"].append(_event("source_changed", _SHARED))
    _reject(_store(reports))  # Two distinct releases cannot fit one compared pair.


def test_integrity_removal_requires_a_specific_gap(reports):
    _sample(reports)
    reports.supply["events"][0]["kind"] = "integrity_removed"
    row = reports.supply["projects"][0]
    row["gaps"] = ["npm_integrity_incomparable"]
    _reject(_store(reports))
    row["gaps"] = ["npm_strong_integrity_missing"]
    _, entries, _ = supply_explain.packets(_store(reports), 1)
    assert entries[0][2]["evidence"][0]["value"]["kind"] == "integrity_removed"


@pytest.mark.parametrize("change", [
    {"location": "node_modules/private"}, {"location": _SHARED}, {"previous_purl": None},
    {"previous_purl": _OLD}, {"kind": "install_script_added"}, {"kind": "integrity_changed"},
    {"kind": "integrity_removed"}, {"manifest": "private-user/web/package-lock.json"},
    {"purl": _NEW, "previous_purl": _NEW, "location": _NEW},
])
def test_even_omitted_events_must_belong_to_one_pair_in_both_pnpm_locks(reports, change):
    _sample(reports)
    reports.supply["events"][-1].update(change)
    _reject(_store(reports))


@pytest.mark.parametrize("change", [
    {"compared": 3}, {"compared": 1}, {"compared": True}, {"added": 2}, {"removed": 2},
    {"compared": 3, "added": 0, "removed": 0}, {"gaps": ["pnpm_inventory_incomplete"]},
    {"gaps": [_BOTH]}, {"gaps": ["pnpm_private"]}, {"gaps": ["pnpm_source_unmodeled"]},
    {"gaps": ["npm_inventory_invalid"]}, {"gaps": ["npm_supply_limit"], "added": 0},
    {"compared": 1, "added": 0, "removed": 0, "gaps": ["pnpm_inventory_incomplete"]},
])
def test_neither_a_version_change_nor_an_extra_peer_is_an_exact_comparison(reports, change):
    _sample(reports)
    reports.supply["projects"][0].update(change)
    _reject(_store(reports))


@pytest.mark.parametrize("problem", [
    "npm_gap", "pnpm_gap", "npm_count", "other_provider", "wrong_manifest", "order", "reversed_events", "hidden_pnpm",
])
def test_parallel_managers_cannot_be_substituted_after_rehashing(reports, problem):
    _sample(reports, mixed=True)
    projects, events = reports.supply["projects"], reports.supply["events"]
    provider = "mixed"
    if problem == "npm_gap":
        projects[0]["gaps"].clear()
    elif problem == "pnpm_gap":
        projects[1]["gaps"].clear()
    elif problem == "npm_count":
        projects[0]["removed"] = 0
    elif problem == "other_provider":
        provider = "pnpm"
    elif problem == "wrong_manifest":
        reports.base["projects"][-1]["provider"] = "npm"
    elif problem == "order":
        projects.reverse()
    elif problem == "reversed_events":
        events[:] = events[3:] + events[:3]
    else:
        projects.pop()
        projects[0]["gaps"].clear()
        del events[3:]
        provider = "npm"
    _reject(_store(reports, provider))
