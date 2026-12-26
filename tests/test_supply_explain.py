"""Rehashed synthetic reports exercise structural validation beyond the file digests."""
import hashlib
import json
import stat
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import supply_explain as explain


_BASE = "private-user/web/package-lock.json"
_HEAD = "private-user/web/npm-shrinkwrap.json"
_OLD = "pkg:npm/private-package@1.2.3-beta.1"
_NEW = "pkg:npm/private-package@4.5.6"
_FRESH = "pkg:npm/%40private-scope/module@7.8.9"
_OTHER = "pkg:npm/private-other@4.5.6"


def _lock(manifest, index, packages, instances):
    return {"manifest": manifest, "artifacts": f"project-{index:04d}", "status": "scanned",
            "provider": "npm", "packages": sorted(packages), "instances": instances}


def _comparison(head=_HEAD, base=_BASE, compared=1, added=2, removed=1, gaps=()):
    return {"manifest": head or base, "head_manifest": head, "base_manifest": base,
            "gaps": list(gaps), "compared": compared, "added": added, "removed": removed}


def _event(location, kind, current, previous):
    return {"kind": kind, "manifest": _HEAD, "location": "node_modules/" + location,
            "purl": current, "previous_purl": previous}


@pytest.fixture
def reports(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The packet reader needs only the supplied JSON documents")

    for api in ("requests.Session.request", "socket.socket.connect", "subprocess.Popen"):
        monkeypatch.setattr(api, forbidden)
    (tmp_path / "base").mkdir()
    common = {"format": "depreach.ci", "schema_version": 1, "exit_code": 0, "skipped": []}
    base = {**common, "projects": [_lock(_BASE, 1, [_OLD], 2)]}
    head = {**common, "projects": [
        {"manifest": "private-user/requirements.txt", "status": "scanned", "provider": "pinned_requirements"},
        _lock(_HEAD, 2, [_OLD, _NEW, _FRESH], 3),
    ]}
    supply = {"format": "depreach.supply-chain", "schema_version": 1, "projects": [_comparison()], "events": [
        _event("private-alias", "integrity_changed", _OLD, _OLD),
        _event("private-upgrade", "source_changed", _NEW, _OLD),
        _event("z-wrapper/node_modules/@private-scope/module", "install_script_added", _FRESH, None),
    ]}
    return SimpleNamespace(root=tmp_path, head=head, base=base, supply=supply)


def _write(path, document):
    raw = json.dumps(document, indent=2).encode("utf-8")
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _save(r, *, coverage=None, gaps=None, override=None):
    # Let structural mismatches pass both digest checks. An event beyond the
    # requested limit must still invalidate the whole comparison.
    events, projects = r.supply["events"], r.supply["projects"]
    if gaps is None:
        gaps = sorted({reason for project in projects for reason in project["gaps"]})
    summary = {"provider": "npm", "projects": len(projects), "gaps": gaps, "events": len(events),
               "coverage": coverage or ("partial" if gaps else "complete_for_inputs"),
               "counts": dict(Counter(e["kind"] for e in events)),
               "fail_on": False, "triggered": False, **(override or {})}
    r.supply["summary"] = r.head["supply_chain"] = summary
    r.head["supply_chain_sha256"] = _write(r.root / "supply-chain.json", r.supply)
    r.head["supply_base_sha256"] = _write(r.root / "base/summary.json", r.base)
    _write(r.root / "summary.json", r.head)
    return r.root


def _reject(root, limit=1):
    with pytest.raises(ValueError, match="^invalid_supply_evidence$"):
        explain.packets(root, limit)


def test_shrinkwrap_replacement_alias_and_nested_new_installation(reports):
    root = _save(reports)
    code, entries, omitted = explain.packets(root, 3)
    assert code == 0 and omitted == Counter()
    assert [(project, event) for project, event, _ in entries] == [(2, 1), (2, 2), (2, 3)]
    for (_, _, packet), (kind, relation) in zip(entries, [
        ("integrity_changed", "same_version"), ("source_changed", "different_version"),
        ("install_script_added", "no_previous_version"),
    ]):
        assert packet == {"scope": "npm_supply_chain_only", "includes_code": False, "evidence": [
            {"id": "e1", "kind": "lock_change", "value": {"kind": kind, "version_relation": relation}},
            {"id": "e2", "kind": "comparison", "value": {
                "coverage": "complete_for_inputs", "project_gap_count": 0, "compared": 1, "added": 2, "removed": 1,
            }},
            {"id": "e3", "kind": "supply_policy", "value": {"enabled": False, "triggered": False}},
        ]}
    assert explain.packets(root, 1) == (0, entries[:1], Counter(limit=2))


def test_a_moved_exact_copy_can_supply_evidence_without_a_same_slot_comparison(reports):
    reports.supply["projects"] = [_comparison(compared=0, added=3, removed=2)]
    reports.supply["events"] = reports.supply["events"][:1]
    _, entries, _ = explain.packets(_save(reports), 50)
    assert entries[0][2]["evidence"][0]["value"]["version_relation"] == "same_version"


def test_repeated_purl_is_valid_across_distinct_slots(reports):
    reports.supply["events"] = [
        _event("alpha/node_modules/private-package", "source_changed", _OLD, _OLD),
        _event("beta/node_modules/private-package", "source_changed", _OLD, _OLD),
    ]
    reports.head["projects"][1]["packages"] = [_OLD]
    _, entries, _ = explain.packets(_save(reports), 2)
    assert entries[0][2] == entries[1][2] and entries[0][1] == 1 and entries[1][1] == 2


def test_added_script_with_a_historical_source_at_the_same_release(reports):
    reports.supply["events"] = [
        _event("private-slot", "install_script_added", _OLD, None),
        _event("private-slot", "source_changed", _OLD, _OLD),
    ]
    _, entries, _ = explain.packets(_save(reports), 50)
    assert [entry[2]["evidence"][0]["value"]["version_relation"] for entry in entries] == [
        "no_previous_version", "same_version",
    ]


@pytest.mark.parametrize("case", ["changed_slot", "added_count", "compared_count", "gap", "gate"])
def test_cross_event_and_coverage_invariants(reports, case):
    if case == "changed_slot":
        reports.supply["events"] = [
            _event("slot", "install_script_added", _NEW, None),
            _event("slot", "source_changed", _NEW, _OLD),
        ]
    elif case in ("added_count", "compared_count"):
        previous = None if case == "added_count" else _OLD
        reports.supply["events"] = [_event(key, "install_script_added", _OLD, previous)
                                    for key in ("first", "second", "third")]
    elif case == "gap":
        reports.head["projects"][1]["completeness"] = "partial"
    override = {"fail_on": True, "triggered": True} if case == "gate" else {}
    _reject(_save(reports, override=override))


def test_partial_coverage_and_counts_are_bounded_without_raw_reasons(reports):
    reports.base["projects"][0]["instances"] = reports.head["projects"][1]["instances"] = 20_000
    reports.head["exit_code"] = 3
    reports.supply["projects"] = [_comparison(compared=15_000, added=1, removed=2,
                                               gaps=["npm_non_remote_source", "npm_source_redacted"])]
    code, entries, _ = explain.packets(_save(reports, override={"fail_on": True, "triggered": True}), 1)
    assert code == 3
    comparison, policy = entries[0][2]["evidence"][1:]
    assert comparison["value"] == {"coverage": "partial", "added": 1, "removed": 2,
                                    "compared": 10_000, "project_gap_count": 2}
    assert policy["value"] == {"enabled": True, "triggered": True}
    text = json.dumps(entries)
    for token in ("npm_non_remote_source", "npm_source_redacted", "private", "1.2.3", "15000"):
        assert token not in text


def test_skipped_and_removed_projects_need_no_head_index_or_packet(reports):
    reports.base["projects"].append(_lock("z/package-lock.json", 2, [_OTHER], 1))
    reports.head["skipped"] = [{"path": "x/package.json", "reason": "unsupported_or_missing_lock"}]
    reports.supply["projects"].extend([
        _comparison("x/package.json", None, 0, 0, 0, ["npm_inventory_invalid"]),
        _comparison(None, "z/package-lock.json", 0, 0, 1),
    ])
    code, entries, omitted = explain.packets(_save(reports), 20)
    assert code == 0 and len(entries) == 3 and not omitted
    assert entries[0][2]["evidence"][1]["value"]["coverage"] == "partial"


def test_no_active_npm_locks_cannot_produce_a_packet(reports):
    reports.base["projects"] = reports.head["projects"] = []
    reports.supply.update(projects=[], events=[])
    reports.head["exit_code"] = 3
    root = _save(reports, coverage="unsupported", gaps=["npm_lock_required"], override={"fail_on": True})
    assert explain.packets(root, 2) == (3, [], Counter())
    _reject(_save(reports, coverage="complete_for_inputs"))


@pytest.mark.parametrize("changes", [
    {"location": "node_modules/../private"}, {"location": "not-an-install"},
    {"location": None}, {"purl": _OTHER}, {"purl": None},
    {"kind": "private-hook"}, {"kind": "source_changed"}, {"kind": "integrity_changed"},
    {"manifest": _BASE}, {"manifest": None}, {"previous_purl": _NEW}, {"previous_purl": _OLD},
    {"event_index": 1}, {"extra": "private-command"},
])
def test_even_the_last_event_is_checked_before_limit(reports, changes):
    reports.supply["events"][-1].update(changes)
    _reject(_save(reports))


@pytest.mark.parametrize("case", ["duplicate", "order", "different_identity", "both_integrity_signals",
                                   "different_integrity_version", "no_added", "no_compared"])
def test_event_invariants_beyond_global_counts(reports, case):
    events = reports.supply["events"]
    if case == "duplicate":
        events.append(events[-1])
    elif case == "order":
        events.reverse()
    elif case == "different_identity":
        events[1]["location"] = events[0]["location"]
    elif case == "both_integrity_signals":
        events.insert(1, {**events[0], "kind": "integrity_removed"})
        reports.supply["projects"][0]["gaps"] = ["npm_strong_integrity_missing"]
    elif case == "different_integrity_version":
        events[1]["kind"] = "integrity_changed"
    elif case == "no_added":
        reports.base["projects"][0]["instances"] = 3
        reports.supply["projects"] = [_comparison(compared=3, added=0, removed=0)]
    elif case == "no_compared":
        reports.supply["projects"] = [_comparison(compared=0, added=3, removed=2)]
    _reject(_save(reports))


def test_previous_must_belong_to_same_directory_even_if_in_another_npm_lock(reports):
    reports.base["projects"][0]["packages"] = [_OTHER]
    reports.base["projects"].append(_lock("z/package-lock.json", 2, [_OLD], 1))
    reports.supply["projects"].append(_comparison(None, "z/package-lock.json", 0, 0, 1))
    _reject(_save(reports))


@pytest.mark.parametrize("purl", [
    "pkg:pypi/foo@1.0", "pkg:npm/private-package", "pkg:npm/private-package@1.x",
    "pkg:npm/private-package@1.0.0?token=private", "pkg:npm/private-package@1.0.0#private",
    "pkg:npm/%2e%2e/private-package@1.0.0", "pkg:npm/private-package@1.0.0\n",
])
def test_even_listed_event_packages_need_canonical_exact_identities(reports, purl):
    reports.head["projects"][1]["packages"] = sorted([_OLD, _NEW, purl])
    reports.supply["events"][-1]["purl"] = purl
    _reject(_save(reports))


@pytest.mark.parametrize("changes", [
    {"provider": "pypi"}, {"events": 2}, {"projects": True}, {"projects": 1.0},
    {"coverage": "partial"}, {"triggered": True}, {"fail_on": True}, {"fail_on": 0},
    {"counts": {"private": 3}}, {"counts": {"integrity_changed": True, "source_changed": 1,
                                              "install_script_added": 1}},
    {"gaps": ["npm_source_redacted"]}, {"private": "extra"},
])
def test_inconsistent_counts_in_both_summaries_do_not_pass(reports, changes):
    _reject(_save(reports, override=changes))


@pytest.mark.parametrize("changes", [
    {"compared": True}, {"added": 0}, {"removed": -1}, {"removed": 2}, {"compared": 50_001},
    {"manifest": _BASE}, {"base_manifest": _HEAD}, {"head_manifest": _BASE}, {"base_manifest": None},
    {"gaps": ["npm_source_missing", "npm_source_missing"]}, {"project_index": 3},
])
def test_mismatched_comparison_project(reports, changes):
    reports.supply["projects"][0].update(changes)
    _reject(_save(reports))


@pytest.mark.parametrize("case", ["summary", "missing_hash", "inventory", "duplicate_manifest", "schema",
                                   "project_index", "wrong_type", "path", "partial", "no_supply"])
def test_invalid_head_or_project_provenance(reports, case):
    root = _save(reports)
    if case == "summary":
        reports.head["supply_chain"]["coverage"] = "partial"
    elif case == "missing_hash":
        del reports.head["supply_base_sha256"]
    elif case == "inventory":
        reports.head["projects"][1]["packages"].remove(_FRESH)
    elif case == "duplicate_manifest":
        reports.head["projects"].append(_lock(_BASE, 3, [_OLD], 2))
    elif case == "schema":
        reports.head["schema_version"] = True
    elif case == "project_index":
        reports.head["projects"][1]["artifacts"] = "project-0001"
    elif case == "wrong_type":
        reports.head["exit_code"] = False
    elif case == "path":
        reports.head["projects"][1]["manifest"] = "../private-user/web/npm-shrinkwrap.json"
    elif case == "partial":
        reports.head["projects"][1]["status"] = "failed"
    elif case == "no_supply":
        del reports.head["supply_chain"]
    _write(root / "summary.json", reports.head)
    _reject(root)


@pytest.mark.parametrize("limit", [0, -1, 51, True, 2.0, None])
def test_request_count_is_strictly_bounded(reports, limit):
    _reject(_save(reports), limit)


@pytest.mark.parametrize("constant", ["_MAX_FILE", "MAX_INPUTS", "_MAX_RECORDS"])
def test_capture_limits_apply_before_projection(reports, monkeypatch, constant):
    monkeypatch.setattr(explain, constant, 1)
    _reject(_save(reports))


@pytest.mark.parametrize("path", ["summary.json", "base/summary.json", "supply-chain.json"])
@pytest.mark.parametrize("kind", ["hard_link", "symlink", "special"])
def test_no_linked_or_special_inputs(reports, monkeypatch, path, kind):
    root = _save(reports)
    original = Path.lstat

    def inspect(file):
        if file != root / path:
            return original(file)
        mode = {"hard_link": stat.S_IFREG, "symlink": stat.S_IFLNK, "special": stat.S_IFIFO}[kind]
        return SimpleNamespace(st_mode=mode, st_nlink=2 if kind == "hard_link" else 1)

    monkeypatch.setattr(Path, "lstat", inspect)
    _reject(root)


def test_duplicate_json_field_rejected_even_with_matching_digest(reports):
    root = _save(reports)
    path = root / "supply-chain.json"
    data = b'{"events":[],' + path.read_bytes()[1:]
    path.write_bytes(data)
    reports.head["supply_chain_sha256"] = hashlib.sha256(data).hexdigest()
    _write(root / "summary.json", reports.head)
    _reject(root)
