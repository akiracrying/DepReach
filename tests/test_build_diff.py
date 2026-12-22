"""Use the real projections and path validators on synthetic in-memory exports."""
from copy import deepcopy
import re

import pytest

from scripts import build_diff
from tests.test_build_paths import _MAVEN, _NUGET, _TARGET, _rows
from tests.test_maven_tree import _node, _tree
from tests.test_nuget_assets import assets


def _index(*rows):
    return build_diff.instances(rows, rows[0]["purl"])


def _single(row):
    result = _index(row)
    key, = result
    assert re.fullmatch("[0-9a-f]{64}", key)
    original, path = result[key]
    assert original is row and path is row["dependency_paths"][0]
    return key


def _leaf(*parents):
    return _rows(_MAVEN, _tree(*parents))["leaf"]


def _nested(*, first=None, second=None, last=None):
    leaf = _node("leaf", **(last or {}))
    middle = _node("middle", leaf, **(second or {}))
    return _leaf(_node("parent", middle, **(first or {})))


def test_maven_ancestor_upgrades_do_not_create_copies():
    old = _nested(first={"classifier": "tests", "type": "test-jar"})
    new = _nested(first={"classifier": "tests", "type": "test-jar", "version": "2.0"},
                  second={"version": "3.0"})
    assert old["component_refs"] != new["component_refs"]
    assert _single(old) == _single(new)


@pytest.mark.parametrize("changes", [
    {"first": {"groupId": "org.other"}}, {"first": {"classifier": "tests"}},
    {"first": {"type": "test-jar"}}, {"first": {"scope": "provided"}},
    {"second": {"scope": "runtime"}}, {"second": {"optional": True}},
    {"last": {"scope": "test"}}, {"last": {"optional": "true"}},
])
def test_all_maven_coordinates_and_edge_contexts_matter(changes):
    assert _single(_nested()) != _single(_nested(**changes))


def test_distinct_refs_with_same_versionless_maven_route_in_one_export_are_ambiguous():
    row = _leaf(_node("shared", _node("leaf")), _node("shared", _node("leaf"), version="2.0"))
    assert len(set(row["component_refs"])) == 2
    assert _index(row) is None


def test_nuget_keeps_target_identity_across_route_changes_but_rejects_disagreement_in_one_report(assets):
    old = _rows(_NUGET, assets)["Child_Lib"]
    for collection in (assets["targets"]["net8.0"], assets["libraries"]):
        collection["Replacement/1.0.0"] = collection.pop("Demo.Parent/1.0.0")
    declared = assets["project"]["frameworks"]["net8.0"]["dependencies"]
    declared["replacement"] = declared.pop("demo.parent")
    new = _rows(_NUGET, assets)["Child_Lib"]
    assert old["dependency_paths"] != new["dependency_paths"]
    assert _single(old) == _single(new)
    assert _index(old, new) is _index(new, old) is None


def test_nuget_framework_and_exact_runtime_are_distinct(assets):
    framework = _single(_rows(_NUGET, assets)["Child_Lib"])
    assets["targets"] = {_TARGET: assets["targets"]["net8.0"]}
    runtime = _single(_rows(_NUGET, assets)["Child_Lib"])
    assets["targets"] = {"net8.0/Linux-x64": assets["targets"][_TARGET]}
    other = _single(_rows(_NUGET, assets)["Child_Lib"])
    assert len({framework, runtime, other}) == 3


def test_nuget_reordering_alternatives_preserves_raw_evidence(assets):
    original = _single(_rows(_NUGET, assets)["Child_Lib"])
    for name in ("Other1", "Other2"):
        key = name + "/1.0.0"
        assets["targets"]["net8.0"][key] = {"type": "package", "dependencies": {"Child_Lib": "2.1.0"}}
        assets["libraries"][key] = {"type": "package"}
        assets["project"]["frameworks"]["net8.0"]["dependencies"][name] = {"target": "Package", "version": "1"}
    row = _rows(_NUGET, assets)["Child_Lib"]
    reordered = deepcopy(row)
    parents = reordered["dependency_paths"][0]["steps"][-1]["alternate_parents"]
    assert len(parents) == 2
    parents.reverse()
    before = deepcopy(reordered)
    assert _single(row) == _single(reordered) == original
    indexed = _index(reordered, row)
    assert indexed[original][1] is reordered["dependency_paths"][0]
    assert reordered == before
    parents[1] = parents[0]
    assert _index(reordered) is None


@pytest.fixture(params=["maven", "nuget"])
def two(request, assets):
    if request.param == "maven":
        return _leaf(_node("leaf"), _node("parent", _node("leaf")))
    assets["targets"][_TARGET] = assets["targets"]["net8.0"]
    return _rows(_NUGET, assets)["Child_Lib"]


def test_duplicate_advisories_pair_original_paths_by_ref_independent_of_order(two):
    second = deepcopy(two)
    second["cve"] = "TEST-2"
    second["component_refs"].reverse()
    two["dependency_paths"].reverse()
    indexed = _index(two, second)
    assert len(indexed) == 2
    assert indexed.keys() == _index(second, two).keys()
    assert {path["component_ref"] for _, path in indexed.values()} == set(two["component_refs"])
    for source, path in indexed.values():
        assert source is two and any(path is actual for actual in source["dependency_paths"])
        assert path["steps"][-1]["to"] == path["component_ref"]


@pytest.mark.parametrize("change", [
    "missing", "extra", "duplicate_path", "duplicate_ref", "malformed", "bad_status", "context",
    "wrong_parent", "missing_observation", "wrong_manifest", "wrong_purl", "bad_refs", "bad_alternatives",
])
def test_one_unverified_copy_blocks_the_entire_side(two, change):
    other = deepcopy(two)
    path = other["dependency_paths"][0]
    if change == "missing":
        other["dependency_paths"].pop()
    elif change == "extra":
        other["dependency_paths"].append(path)
    elif change == "duplicate_path":
        other["dependency_paths"][1] = path
    elif change == "duplicate_ref":
        other["component_refs"] *= 2
        other["dependency_paths"] *= 2
    elif change == "malformed":
        other["dependency_paths"][0] = []
    elif change == "bad_status":
        path["status"] = "unknown"
    elif change == "context":
        del path["scope" if "scope" in path else "target"]
    elif change == "wrong_parent":
        path["steps"][0]["from"] = "private-value"
    elif change == "missing_observation":
        other["component_refs"].pop()
        other["dependency_paths"].pop()
    elif change == "wrong_manifest":
        other["manifest"] = "another/" + two["manifest"]
    elif change == "wrong_purl":
        other["purl"] += ".1"
    elif change == "bad_refs":
        other["component_refs"] = [[], None]
    elif change == "bad_alternatives":
        path["steps"][-1]["alternate_parents"] = [None]
    assert _index(two, other) is _index(other, two) is None


def test_unknown_sources_and_absent_evidence_cannot_be_compared(two):
    assert _index(dict(two, manifest="pom.xml")) is None
    assert _index(dict(two, dependency_paths=[], component_refs=[])) is None
    assert build_diff.instances([], two["purl"]) is None
    assert build_diff.instances([None], two["purl"]) is None
    assert build_diff.instances([two], two["purl"] + ".1") is None
