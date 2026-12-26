"""Synthetic, already-normalized lockfile evidence. No registry or tarball access."""
import base64
import copy
import hashlib
import json

import pytest

from scripts.npm_supply import capture
from scripts.supply_diff import KINDS, compare


_HERE = "node_modules/demo"
_NESTED = "node_modules/wrapper/node_modules/demo"
_OTHER = "node_modules/other/node_modules/demo"
_DEMO = "pkg:npm/demo@1.2.3"
_UPDATE = "pkg:npm/demo@1.2.4"
_A = "a" * 128
_B = "b" * 128
_C = "c" * 128
_SHORT = "a" * 64
_WEAK = "1" * 40


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _item(location=_HERE, purl=_DEMO, *, script=False, sri=None, origin="one", archive=None):
    return {"location": location, "purl": purl, "has_install_script": script,
            "integrity": {"sha512": [_A]} if sri is None else sri,
            "source_sha256": _digest(origin) if origin else None,
            "tarball_sha256": _digest(archive or purl) if origin else None}


def _event(kind, location=_HERE, purl=_DEMO, previous=_DEMO):
    return {"kind": kind, "location": location, "purl": purl, "previous_purl": previous}


def _compare(before, after, *, initial=(), current=()):
    left = (before, list(initial))
    right = (after, list(current))
    original = copy.deepcopy((left, right))
    result = compare(left, right)
    assert (left, right) == original
    assert result == compare((before[::-1], left[1][::-1]), (after[::-1], right[1][::-1]))
    assert set(result) == {"events", "gaps", "compared", "added", "removed"}
    assert result["gaps"] == sorted(set(result["gaps"]))
    identities = [(event["location"], event["kind"]) for event in result["events"]]
    assert identities == sorted(set(identities))
    assert all(set(event) == {"kind", "location", "purl", "previous_purl"} for event in result["events"])
    return result


def test_empty_sides_keep_fixed_capture_gaps_without_claiming_comparisons():
    assert KINDS == ("integrity_changed", "integrity_removed", "source_changed", "install_script_added")
    assert _compare([], []) == {"compared": 0, "added": 0, "removed": 0, "events": [], "gaps": []}
    result = _compare([], [], initial=["npm_identity_invalid", "npm_supply_limit"],
                      current=["npm_inventory_invalid", "npm_identity_invalid"])
    assert result["gaps"] == ["npm_identity_invalid", "npm_inventory_invalid", "npm_supply_limit"]
    assert _compare([_item(script=True)], []) == {
        "compared": 0, "added": 0, "removed": 1, "events": [], "gaps": [],
    }


def test_same_version_changes_are_separate_and_redacted():
    after = _item(script=True, sri={"sha512": [_B]}, origin="second", archive="private-source")
    result = _compare([_item()], [after])
    assert result == {"compared": 1, "added": 0, "removed": 0, "gaps": [], "events": [
        _event("install_script_added"), _event("integrity_changed"), _event("source_changed"),
    ]}
    text = json.dumps(result)
    for token in (_A, _B, after["source_sha256"], after["tarball_sha256"], "private-source"):
        assert token not in text


@pytest.mark.parametrize("old_script,new_script,expected", [
    (False, True, True), (True, True, False), (True, False, False), (False, False, False),
])
def test_normal_version_updates_change_tarball_and_digest_without_firing(old_script, new_script, expected):
    old = _item(script=old_script, sri={"sha256": [_SHORT]})
    new = _item(purl=_UPDATE, script=new_script, sri={"sha512": [_B]})
    result = _compare([old], [new])
    assert result == {"compared": 1, "added": 0, "removed": 0, "gaps": [],
                      "events": [_event("install_script_added", purl=_UPDATE)] if expected else []}


@pytest.mark.parametrize("new_version,origin,archive", [
    (_UPDATE, "new-registry", None), (_DEMO, "one", "changed-path"),
    (_DEMO, "new-registry", "changed-path"), (_DEMO, "new-registry", None),
])
def test_a_moved_source_or_exact_url_emits_only_one_event(new_version, origin, archive):
    result = _compare([_item()], [_item(purl=new_version, origin=origin, archive=archive)])
    assert result["events"] == [_event("source_changed", purl=new_version)]


@pytest.mark.parametrize("before,after,expected,gaps", [
    ({"sha512": [_A]}, {"sha512": [_B]}, "integrity_changed", []),
    ({"sha512": [_A]}, {"sha512": [_A, _B]}, "integrity_changed", []),
    ({"sha512": [_A, _B]}, {"sha512": [_A]}, "integrity_changed", []),
    ({"sha256": [_SHORT], "sha512": [_A]}, {"sha512": [_A]}, None, []),
    ({"sha256": [_SHORT], "sha512": [_A]}, {"sha512": [_B], "sha256": [_SHORT]}, "integrity_changed", []),
    ({"sha384": ["a" * 96]}, {"sha384": ["b" * 96]}, "integrity_changed", []),
    ({"sha256": [_SHORT]}, {"sha512": [_A]}, None, ["npm_integrity_incomparable"]),
    ({"sha256": [_SHORT], "sha1": [_WEAK]}, {"sha512": [_B], "sha1": [_WEAK]},
     None, ["npm_integrity_incomparable"]),
    ({"sha512": [_A]}, {}, "integrity_removed", ["npm_strong_integrity_missing"]),
    ({"sha512": [_A]}, {"sha1": [_WEAK]}, "integrity_removed", ["npm_strong_integrity_missing"]),
    ({"sha1": [_WEAK]}, {"sha1": ["2" * 40]}, None, ["npm_strong_integrity_missing"]),
    ({}, {"sha256": [_SHORT]}, None, ["npm_strong_integrity_missing"]),
    ({}, {}, None, ["npm_strong_integrity_missing"]),
])
def test_only_shared_strong_algorithms_can_prove_digest_changes(before, after, expected, gaps):
    result = _compare([_item(sri=before)], [_item(sri=after)])
    assert result["events"] == ([_event(expected)] if expected else [])
    assert result["gaps"] == gaps


@pytest.mark.parametrize("before,after", [(None, "two"), ("one", None), (None, None)])
def test_unknown_source_is_a_gap_but_independent_evidence_is_retained(before, after):
    result = _compare([_item(origin=before)], [_item(origin=after, script=True, sri={"sha512": [_B]})],
                      initial=["npm_source_invalid"], current=["npm_source_invalid"])
    assert result["gaps"] == ["npm_source_invalid"]
    assert result["events"] == [_event("install_script_added"), _event("integrity_changed")]


def test_new_location_and_alias_substitution_are_new_installations():
    new = _item(script=True)
    assert _compare([], [new]) == {
        "events": [_event("install_script_added", previous=None)], "gaps": [],
        "compared": 0, "added": 1, "removed": 0,
    }
    other = _item(purl="pkg:npm/%40team/other@1.2.3", script=True, origin="other", sri={"sha512": [_C]})
    result = _compare([other], [new])
    assert result == {"events": [_event("install_script_added", previous=None)], "gaps": [],
                      "compared": 0, "added": 1, "removed": 1}


def test_same_purl_after_a_move_retains_independent_integrity_and_exact_source_evidence():
    moved = _item(_NESTED, script=True, sri={"sha512": [_B]}, archive="different")
    result = _compare([_item(script=True)], [moved])
    assert result == {"compared": 0, "added": 1, "removed": 1, "gaps": [], "events": [
        _event("install_script_added", _NESTED, previous=None),
        _event("integrity_changed", _NESTED), _event("source_changed", _NESTED),
    ]}


def test_new_copy_of_an_existing_version_uses_agreement_of_all_prior_copies():
    old = [_item(), _item(_NESTED)]
    new = [*old, _item(_OTHER, sri={"sha512": [_B]})]
    result = _compare(old, new)
    assert result == {"compared": 2, "added": 1, "removed": 0, "gaps": ["npm_integrity_conflict"],
                      "events": [_event("integrity_changed", _OTHER)]}


def test_upgrade_into_existing_version_uses_both_location_and_exact_version_once():
    old = [_item(), _item(_NESTED, _UPDATE, origin="mirror", archive="existing")]
    result = _compare(old, [_item(purl=_UPDATE, origin="third", archive="new", sri={"sha512": [_B]})])
    assert result == {"compared": 1, "added": 0, "removed": 1, "gaps": [], "events": [
        _event("integrity_changed", purl=_UPDATE, previous=_UPDATE),
        _event("source_changed", purl=_UPDATE, previous=_DEMO),
    ]}


def test_disagreement_is_not_arbitrarily_resolved_by_position_in_either_lockfile():
    group = [_item(), _item(_NESTED, origin="two", archive="second", sri={"sha512": [_B]})]
    gaps = ["npm_integrity_conflict", "npm_source_conflict"]
    assert _compare([], group)["gaps"] == gaps
    assert _compare(group, [])["gaps"] == gaps
    moved = _item(_OTHER, sri={"sha512": [_C]}, origin="three", archive="third")
    result = _compare(group, [moved])
    assert result["gaps"] == gaps and not result["events"]
    # One exact location still proves its own change despite an ambiguous group.
    result = _compare(group, [{**moved, "location": _NESTED}])
    assert result["events"] == [_event("integrity_changed", _NESTED), _event("source_changed", _NESTED)]


def test_prior_copy_ambiguity_is_local_to_the_affected_evidence():
    old = [_item(), _item(_NESTED, sri={"sha256": [_SHORT]})]
    new = _item(_OTHER, sri={"sha512": [_B]}, archive="changed")
    assert _compare(old, [new]) == {
        "compared": 0, "added": 1, "removed": 2, "gaps": ["npm_integrity_incomparable"],
        "events": [_event("source_changed", _OTHER)],
    }
    old[1] = _item(_NESTED, archive="alternative")
    result = _compare(old, [new])
    assert result["gaps"] == ["npm_source_conflict"]
    assert result["events"] == [_event("integrity_changed", _OTHER)]
    old[1] = _item(_NESTED, sri={"sha512": [_A], "sha256": [_SHORT]})
    assert _compare(old, [new])["events"] == [
        _event("integrity_changed", _OTHER), _event("source_changed", _OTHER),
    ]


def test_non_unique_locations_are_not_compared_as_if_they_were_distinct_instances():
    damaged = [_item(), _item(script=True)]
    for old, new in ((damaged, [_item()]), ([_item()], damaged)):
        assert _compare(old, new) == {
            "compared": 0, "added": 0, "removed": 0, "events": [], "gaps": ["npm_location_duplicate"],
        }


@pytest.mark.parametrize("reason", ["npm_supply_limit", "npm_inventory_invalid"])
def test_unavailable_capture_is_not_proof_of_mass_addition_or_removal(reason):
    unavailable = ([], [reason])
    normal = ([_item(script=True)], [])
    for left, right in ((unavailable, normal), (normal, unavailable)):
        assert compare(left, right) == {"events": [], "gaps": [reason], "compared": 0, "added": 0, "removed": 0}
    current = ([_item(), _item(_NESTED, sri={"sha512": [_B]})], [])
    assert compare(unavailable, current)["gaps"] == sorted([reason, "npm_integrity_conflict"])


_SRI = "sha512-" + base64.b64encode(b"a" * 64).decode()


def _capture(integrity=_SRI, *, resolved="https://registry.npmjs.org/demo/-/demo-1.2.3.tgz", script=False):
    return capture({"instances": [{
        "location": _HERE, "purl": _DEMO, "name": "demo", "version": "1.2.3",
        "resolved": resolved, "integrity": integrity, "has_install_script": script,
    }]})


@pytest.mark.parametrize("field,reason", [
    (" ".join([_SRI] * 17), "npm_supply_limit"), ("x" * 4097, "npm_supply_limit"),
    ("sha512-broken-value", "npm_integrity_invalid"),
])
def test_undecodable_or_truncated_sri_is_not_proof_of_removal(field, reason):
    current = _capture(field, script=True)
    result = compare(_capture(), current)
    assert result["gaps"] == sorted([reason, "npm_strong_integrity_missing"])
    assert result["events"] == [_event("install_script_added")]


def test_real_capture_retains_distinct_redaction_and_removal_signals_without_url_leakage():
    private = "https://private-token@registry.npmjs.org/demo/-/demo-1.2.3.tgz?credentials=private-key"
    result = compare(_capture(), _capture(None, resolved=private))
    assert result["events"] == [_event("integrity_removed")]
    assert result["gaps"] == ["npm_integrity_missing", "npm_source_redacted", "npm_strong_integrity_missing"]
    assert "private" not in json.dumps(result) and "registry" not in json.dumps(result)
    changed = compare(_capture(), _capture(resolved="https://example.invalid:8443/demo.tgz"))
    assert changed["events"] == [_event("source_changed")] and not changed["gaps"]
    opaque = compare(_capture(), _capture(resolved="../package.tgz"))
    assert opaque["events"] == [] and opaque["gaps"] == ["npm_source_unsupported"]


def test_shared_version_lookup_is_indexed_once_in_large_hoist_changes():
    count = 4_000

    class Row(dict):
        accesses = 0

        def __getitem__(self, key):
            if key == "purl":
                Row.accesses += 1
                assert Row.accesses <= count * 30
            return super().__getitem__(key)

    old = [Row(_item(f"node_modules/a{i}/node_modules/demo")) for i in range(count)]
    new = [Row(_item(f"node_modules/b{i}/node_modules/demo", sri={"sha512": [_B]})) for i in range(count)]
    result = compare((old, []), (new, []))
    assert result["added"] == result["removed"] == len(result["events"]) == count
    assert result["compared"] == 0 and not result["gaps"]
    assert all(event["kind"] == "integrity_changed" for event in result["events"])
