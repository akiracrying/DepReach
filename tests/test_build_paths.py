"""Use the real Maven and NuGet projections with authored in-memory records."""
from copy import deepcopy

import pytest

from scripts import build_paths, maven_tree, nuget_assets, polyglot
from scripts.discovery import DependencyPaths
from tests.test_maven_tree import _node, _tree
from tests.test_nuget_assets import assets


_MAVEN = "services/example/maven-deps.json"
_NUGET = "src/demo/obj/project.assets.json"
_TARGET = "net8.0/linux-x64"


def _rows(manifest, document):
    source, project = (("maven-tree", maven_tree.project) if manifest == _MAVEN
                       else ("nuget-assets", nuget_assets.project))
    inv = polyglot._Inventory(source, True)
    project(inv, document, polyglot._ROOT)
    graph = DependencyPaths(inv.export(b""), provider=source)
    rows = {}
    for item in inv.components:
        row = rows.setdefault(item["name"], {"manifest": manifest, "cve": "TEST-1", "purl": item["purl"],
                                              "component_refs": [], "dependency_paths": []})
        ref = item["bom-ref"]
        row["component_refs"].append(ref)
        row["dependency_paths"].append(graph.path(ref))
    return rows


def _instances(*rows):
    return list(build_paths.instances(rows, rows[0]["purl"]))


def _unknown(row):
    return [{"component_ref": ref, "relationship": "unknown"} for ref in sorted(set(row["component_refs"]))]


@pytest.fixture(params=["maven", "nuget"])
def row(request, assets):
    if request.param == "maven":
        tree = _tree(_node("parent", _node("leaf", scope="runtime"), optional=True))
        return _rows(_MAVEN, tree)["leaf"]
    assets["targets"] = {_TARGET: assets["targets"]["net8.0"]}
    return _rows(_NUGET, assets)["Child_Lib"]


def test_root_and_transitive_contexts_are_attached_to_the_correct_maven_copy():
    rows = _rows(_MAVEN, _tree(_node("parent", _node("leaf", scope="runtime"), optional=True),
                               _node("leaf", scope="test")))
    parent, leaf = rows["parent"], rows["leaf"]
    before = deepcopy(leaf)
    direct, = _instances(parent)
    assert direct == {"component_ref": parent["component_refs"][0], "relationship": "direct", "scope": "compile",
                      "root_dependency": parent["purl"], "review_other_parents": False}
    nested, top = leaf["component_refs"]
    result = {item["component_ref"]: item for item in _instances(leaf, dict(leaf, cve="TEST-2"))}
    assert result == {
        nested: {"component_ref": nested, "relationship": "transitive", "scope": "runtime",
                 "root_dependency": parent["purl"], "review_other_parents": False},
        top: {"component_ref": top, "relationship": "direct", "scope": "test",
              "root_dependency": leaf["purl"], "review_other_parents": False},
    }
    assert leaf == before


def test_maven_duplicate_ordinals_cannot_borrow_the_first_occurrence():
    row = _rows(_MAVEN, _tree(_node("leaf"), _node("leaf")))["leaf"]
    first, repeated = row["component_refs"]
    by_ref = {item["component_ref"]: item for item in _instances(row)}
    assert by_ref[first]["relationship"] == "direct"
    assert by_ref[repeated] == {"component_ref": repeated, "relationship": "unknown"}


def test_maven_qualifiers_remain_part_of_the_root_identity():
    row = _rows(_MAVEN, _tree(_node("parent", _node("leaf"), type="test-jar", classifier="tests")))["leaf"]
    item, = _instances(row)
    assert item["root_dependency"] == "pkg:maven/org.example/parent@1.0?classifier=tests&type=test-jar"


def test_nuget_targets_never_share_a_route(assets):
    assets["targets"][_TARGET] = assets["targets"]["net8.0"]
    rows = _rows(_NUGET, assets)
    parent, leaf = rows["Demo.Parent"], rows["Child_Lib"]
    assert {item["relationship"] for item in _instances(parent)} == {"direct"}
    expected = {nuget_assets.component_ref(t, "child_lib", "2.1.0"): t for t in ("net8.0", _TARGET)}
    results = _instances(leaf)
    assert results == [{"component_ref": ref, "target": expected[ref], "relationship": "transitive",
                        "root_dependency": parent["purl"], "review_other_parents": False}
                       for ref in sorted(expected)]
    wrong = deepcopy(leaf)
    wrong["dependency_paths"][0]["target"] = _TARGET
    states = {item["component_ref"]: item["relationship"] for item in _instances(leaf, wrong)}
    assert states == {ref: "unknown" if target == "net8.0" else "transitive" for ref, target in expected.items()}


@pytest.mark.parametrize("count", [1, 16, 20])
def test_nuget_parent_alternatives_and_overflow_require_review(assets, count):
    for index in range(count):
        name = f"Another{index}"
        assets["targets"]["net8.0"][name + "/1.0.0"] = {"type": "package", "dependencies": {"Child_Lib": "2.1.0"}}
        assets["libraries"][name + "/1.0.0"] = {"type": "package"}
        assets["project"]["frameworks"]["net8.0"]["dependencies"][name] = {"target": "Package", "version": "1"}
    leaf = _rows(_NUGET, assets)["Child_Lib"]
    path, = leaf["dependency_paths"]
    assert path["steps"][-1]["omitted_parent_count"] == max(0, count - 16)
    result, = _instances(leaf)
    assert result["review_other_parents"] and result["root_dependency"] == path["steps"][0]["purl"]


@pytest.mark.parametrize("change", [
    "no_path", "missing_context", "wrong_context", "wrong_owner", "duplicate_path", "duplicate_ref", "unresolved",
    "truncated", "gap", "empty", "overlong", "wrong_start", "wrong_parent", "wrong_final", "broken_chain",
    "replaced_version", "replaced_root", "other_ecosystem", "foreign_step", "extra_step", "self_parent",
    "shorter_path", "invalid_alternative", "duplicate_alternative", "wrong_count", "inconsistent_count",
    "mixed", "unknown_manifest", "absolute", "backslash", "traversal", "foreign_manifest", "different_purl",
])
def test_all_advisories_must_agree_on_one_verified_route(row, change):
    other = deepcopy(row)
    other["cve"] = "TEST-2"
    path, = other["dependency_paths"]
    first, last = path["steps"]
    field = "target" if "target" in path else "scope"
    if change == "no_path":
        other["dependency_paths"] = []
    elif change == "missing_context":
        del path[field]
    elif change == "wrong_context":
        path[field] = "test" if field == "scope" else "net8.0"
    elif change == "wrong_owner":
        path["component_ref"] = first["to"]
    elif change == "duplicate_path":
        other["dependency_paths"].append(path)
    elif change == "duplicate_ref":
        other["component_refs"] *= 2
    elif change == "unresolved":
        path["status"] = "unknown"
    elif change == "truncated":
        path["truncated"] = True
    elif change == "gap":
        path["reasons"] = ["missing_inputs"]
    elif change == "empty":
        path["steps"].clear()
    elif change == "overlong":
        path["steps"] *= 33
    elif change == "wrong_start":
        first["from"] = "private-value"
    elif change == "wrong_parent":
        first["to"] = last["from"] = first["to"][:-64] + "a" * 64
    elif change == "wrong_final":
        last["to"] = last["to"][:-64] + "f" * 64
    elif change == "broken_chain":
        last["from"] = polyglot._ROOT
    elif change == "replaced_version":
        last["purl"] += ".1"
    elif change == "replaced_root":
        first["purl"] += ".1"
    elif change == "other_ecosystem":
        first["purl"] = "pkg:pypi/parent@1.0"
    elif change == "foreign_step":
        path["steps"][0] = ["not a record"]
    elif change == "extra_step":
        first["unknown"] = "private-value"
    elif change == "self_parent":
        last["alternate_parents"] = [last["to"]]
    elif change == "shorter_path":
        last["alternate_parents"] = [polyglot._ROOT]
    elif change == "invalid_alternative":
        last["alternate_parents"] = [{"unexpected": "field"}]
    elif change == "duplicate_alternative":
        first["alternate_parents"] = ["depreach:nuget-assets:" + "a" * 64] * 2
    elif change == "wrong_count":
        first["omitted_parent_count"] = False
    elif change == "inconsistent_count":
        first["omitted_parent_count"] = 1
    elif change == "mixed":
        other["installation_paths"] = [path]
    elif change == "different_purl":
        other["purl"] += ".1"
    else:
        other["manifest"] = {"unknown_manifest": "bom.json", "absolute": "/" + row["manifest"],
                             "backslash": "private-value\\" + row["manifest"],
                             "traversal": "../" + row["manifest"],
                             "foreign_manifest": "other/" + row["manifest"]}[change]
    assert _instances(row, other) == _instances(other, row) == _unknown(row)
    if change not in {"foreign_manifest", "different_purl"}:
        assert _instances(other) == _unknown(other)


@pytest.mark.parametrize("field,value", [
    ("optional", True), ("optional", "true"), ("scope", "test"), ("scope", "path/value"), ("scope", {}),
])
def test_maven_step_fields_must_rebuild_the_recorded_parent(field, value):
    row = _rows(_MAVEN, _tree(_node("parent", _node("leaf"))))["leaf"]
    row["dependency_paths"][0]["steps"][0][field] = value
    assert _instances(row) == _unknown(row)


def test_two_self_consistent_nuget_paths_that_disagree_are_unknown(assets):
    original = _rows(_NUGET, assets)["Child_Lib"]
    assets["targets"]["net8.0"]["Other/1.0.0"] = assets["targets"]["net8.0"].pop("Demo.Parent/1.0.0")
    assets["libraries"]["Other/1.0.0"] = assets["libraries"].pop("Demo.Parent/1.0.0")
    declared = assets["project"]["frameworks"]["net8.0"]["dependencies"]
    declared["other"] = declared.pop("demo.parent")
    second = _rows(_NUGET, assets)["Child_Lib"]
    assert _instances(original)[0]["relationship"] == _instances(second)[0]["relationship"] == "transitive"
    assert _instances(original, second) == _unknown(original)


def test_missing_references_or_different_installed_version_on_other_advisory(row):
    for fields in ({"component_refs": []}, {"installed_version": "9.0.0"}):
        second = dict(row, cve="TEST-2", **fields)
        assert _instances(row, second) == _unknown(row)
    second = dict(row, cve="TEST-3")
    del second["component_refs"]
    assert _instances(second, row) == _unknown(row)


@pytest.mark.parametrize("manifest", ["pom.xml", "build/sample.csproj", "bom.json", "lib.spdx.json"])
def test_xml_and_sbom_sources_cannot_claim_resolved_export_paths(row, manifest):
    unsupported = dict(row, manifest=manifest, component_refs=["depreach:xml:1"])
    assert _instances(unsupported) == _unknown(unsupported)
    mixed = list(_instances(unsupported, row))
    assert len(mixed) == 2 and _unknown(unsupported)[0] in mixed and _instances(row)[0] in mixed
