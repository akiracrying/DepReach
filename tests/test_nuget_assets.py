"""Synthetic restore exports only. No package cache, project, or .NET runtime needed."""
import json

import pytest

from scripts import nuget_assets, polyglot, watch
from scripts.discovery import DependencyPaths


_PARENT, _LEAF = "Demo.Parent/1.0.0", "Child_Lib/2.1.0"
_ROOT = polyglot._ROOT


@pytest.fixture
def assets(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A restore inventory must not execute a project or contact a provider")

    for path in ("subprocess.Popen", "socket.socket.connect", "requests.Session.request", "os.system"):
        monkeypatch.setattr(path, forbidden)
    return {
        "version": 3,
        "targets": {"net8.0": {
            _PARENT: {"type": "package", "dependencies": {"CHILD_lib": "2.0.0"}},
            _LEAF: {"type": "package", "runtime": {"lib/private-assembly.dll": {}}},
        }},
        "libraries": {_PARENT: {"type": "package", "path": "private-path"},
                      _LEAF: {"type": "package", "files": ["private-file"]}},
        "packageFolders": {"/private-cache/": {}},
        "project": {
            "restore": {"projectPath": "C:\\private-path", "sources": {"https://private-url.invalid": {}}},
            "frameworks": {"net8.0": {
                "targetAlias": "net8.0", "runtimeIdentifierGraphPath": "/private-runtime",
                "dependencies": {"demo.parent": {"target": "Package", "version": "[1.0.0, )"}},
                "frameworkReferences": {"Microsoft.NETCore.App": {"privateAssets": "all"}},
            }},
        },
    }


def _read(tmp_path, assets, **kwargs):
    path = tmp_path / "project.assets.json"
    path.write_text(json.dumps(assets), encoding="utf-8")
    bom = polyglot.read_lock(path, **kwargs)
    info = bom["depreach"]
    assert info["provider"] == "nuget-assets" and info["evidence"] == "resolution_export"
    assert info["installed_tree_verified"] is info["source_artifacts_verified"] is False
    assert "private-" not in json.dumps(bom)
    rows = bom["components"]
    project = {"provider": "nuget-assets", "instances": len(rows), "packages": sorted({x["purl"] for x in rows})}
    replay, _ = watch._project_bom(bom, project)
    assert replay["dependencies"] == bom["dependencies"] and replay["components"] == rows
    return bom, info["resolution_graph"]


def _paths(bom):
    paths = DependencyPaths(bom)
    return {row["name"]: paths.path(row["bom-ref"]) for row in bom["components"]}


def test_framework_and_rid_instances_are_never_joined(tmp_path, assets):
    assets["targets"]["net9.0"] = {
        _PARENT.lower(): {"type": "package", "dependencies": {"child_Lib": "[3.0.0]"}},
        "Child_Lib/3.0.0": {"type": "package"},
    }
    assets["targets"]["net9.0/linux-x64"] = assets["targets"]["net8.0"]
    assets["project"]["frameworks"]["net9.0"] = assets["project"]["frameworks"]["net8.0"]
    assets["libraries"]["Child_Lib/3.0.0"] = {"type": "package"}
    bom, metrics = _read(tmp_path, assets)
    assert metrics == {"nodes": 6, "targets": 3, "direct": 3, "transitive": 3, "disconnected": 0}
    assert bom["depreach"]["completeness"] == "complete"
    contexts = {}
    for row in bom["components"]:
        props = {p["name"]: p["value"] for p in row["properties"]}
        contexts[row["bom-ref"]] = props["depreach:framework"], props.get("depreach:rid")
    assert len(contexts) == 6 and len(set(contexts.values())) == 3
    for row in bom["components"]:
        if row["name"] != "Child_Lib":
            continue
        path = DependencyPaths(bom).path(row["bom-ref"])
        parent, leaf = path["steps"]
        assert parent["from"] == _ROOT and parent["purl"] == "pkg:nuget/Demo.Parent@1.0.0"
        assert contexts[parent["to"]] == contexts[leaf["to"]]
        version = "3.0.0" if contexts[leaf["to"]] == ("net9.0", None) else "2.1.0"
        assert leaf["purl"] == "pkg:nuget/Child_Lib@" + version and leaf["alternate_parents"] == []


def test_missing_rid_child_cannot_use_another_target_or_the_library_catalog(tmp_path, assets):
    assets["targets"]["net8.0/win-x64"] = {_PARENT: assets["targets"]["net8.0"][_PARENT]}
    bom, metrics = _read(tmp_path, assets)
    assert metrics == {"nodes": 3, "targets": 2, "direct": 2, "transitive": 1, "disconnected": 0}
    assert "nuget_missing_dependency" in bom["depreach"]["reasons"]
    assert _paths(bom)["Child_Lib"]["steps"][1]["alternate_parents"] == []


@pytest.mark.parametrize("spec", ["[2.1]", "(2, 2.1]", "1.0", "(,3.0)", "[2.1.0.0,)", "2.1.0"])
def test_valid_numeric_ranges_preserve_edges(tmp_path, assets, spec):
    assets["targets"]["net8.0"][_PARENT]["dependencies"]["CHILD_lib"] = spec
    bom, metrics = _read(tmp_path, assets)
    assert not bom["depreach"]["reasons"] and metrics["transitive"] == 1


@pytest.mark.parametrize("case,reason", [
    ("range", "nuget_range_mismatch"), ("exclusive", "nuget_range_mismatch"),
    ("floating", "nuget_range_unsupported"), ("library", "nuget_library_missing"),
    ("framework", "nuget_target_framework_unknown"), ("restore", "nuget_restore_error"),
    ("cycle", "nuget_dependency_cycle"), ("duplicate", "nuget_ambiguous_package"),
    ("case", "nuget_ambiguous_dependency"), ("root_range", "nuget_range_mismatch"),
])
def test_unsupported_edges_never_promote_the_leaf_to_a_root(tmp_path, assets, case, reason):
    rows = assets["targets"]["net8.0"]
    children = rows[_PARENT]["dependencies"]
    if case in {"range", "exclusive", "floating"}:
        children["CHILD_lib"] = {"range": "[2.0.0]", "exclusive": "(2.1,)", "floating": "2.*"}[case]
    elif case == "library":
        del assets["libraries"][_LEAF]
    elif case == "framework":
        assets["targets"] = {"net9.0": rows}
    elif case == "restore":
        assets["logs"] = [{"level": "Error", "code": "NU1101", "message": "private-secret"}]
    elif case == "cycle":
        rows[_LEAF]["dependencies"] = {"Demo.Parent": "1.0.0"}
    elif case == "duplicate":
        rows["child_lib/3.0.0"] = assets["libraries"]["child_lib/3.0.0"] = {"type": "package"}
    elif case == "case":
        children["child_lib"] = "[2.1]"
    else:
        assets["project"]["frameworks"]["net8.0"]["dependencies"]["demo.parent"]["version"] = "2"
    bom, metrics = _read(tmp_path, assets)
    assert bom["depreach"]["completeness"] == "partial" and reason in bom["depreach"]["reasons"]
    assert metrics["disconnected"] >= 1 and metrics["transitive"] == 0
    assert all(DependencyPaths(bom).path(row["bom-ref"])["status"] == "unknown"
               for row in bom["components"] if row["name"].lower() == "child_lib")


@pytest.mark.parametrize("kind", ["project", "framework", "reference", "conflict"])
def test_non_packages_never_produce_a_registry_identity_or_a_shortcut(tmp_path, assets, kind):
    if kind != "conflict":
        assets["targets"]["net8.0"][_PARENT]["type"] = kind
    assets["libraries"][_PARENT]["type"] = "project" if kind == "conflict" else kind
    bom, metrics = _read(tmp_path, assets)
    assert metrics["nodes"] == metrics["disconnected"] == 1
    assert bom["components"][0]["name"] == "Child_Lib" and not bom["dependencies"]


def test_omit_dev_keeps_versions_with_an_explicit_scope_gap(tmp_path, assets):
    bom, metrics = _read(tmp_path, assets, include_dev=False)
    assert metrics["nodes"] == 2 and bom["depreach"]["reasons"] == ["dev_scope_not_distinguishable"]


def test_project_references_and_restore_warnings_never_supply_package_edges(tmp_path, assets):
    assets["project"]["restore"]["frameworks"] = {
        "net8.0": {"projectReferences": {"C:\\private-local\\Child_Lib.csproj": {"projectPath": "private-file"}}}}
    assets["logs"] = [{"level": "Warning", "filePath": "private-path", "message": "private-detail"}]
    bom, metrics = _read(tmp_path, assets)
    assert set(bom["depreach"]["reasons"]) == {"nuget_project_reference_unmodeled", "nuget_restore_warning"}
    assert metrics["direct"] == metrics["transitive"] == 1
    assert len(_paths(bom)["Child_Lib"]["steps"]) == 2


def test_project_target_of_the_same_name_does_not_bind_a_package(tmp_path, assets):
    assets["project"]["frameworks"]["net8.0"]["dependencies"]["demo.parent"] = {"target": "Project"}
    bom, metrics = _read(tmp_path, assets)
    assert metrics["direct"] == 0 and metrics["disconnected"] == 2
    assert "nuget_non_package_dependency" in bom["depreach"]["reasons"]


@pytest.mark.parametrize("version", ["2.1.0.4", "2.1.0-rc.3", "2.1.0+build.2"])
def test_exact_nonstandard_versions_roundtrip_through_watch(tmp_path, assets, version):
    for entries in (assets["targets"]["net8.0"], assets["libraries"]):
        entries["Child_Lib/" + version] = entries.pop(_LEAF)
    assets["targets"]["net8.0"][_PARENT]["dependencies"] = {"child_lib": f"[{version}]"}
    bom, metrics = _read(tmp_path, assets)
    assert metrics["transitive"] == 1 and bom["components"][1]["version"] == version


def test_new_framework_does_not_renumber_existing_instances(tmp_path, assets):
    original, _ = _read(tmp_path, assets)
    assets["targets"] = {"net8.0/ios-arm64": assets["targets"]["net8.0"], **assets["targets"]}
    updated, _ = _read(tmp_path, assets)
    assert updated["components"][2:] == original["components"]


@pytest.mark.parametrize("label", [
    "MissingVersion", "../private-file/1.0.0", "a..b/1.0.0", "a.-b/1.0.0", "a-/1.0.0",
    "a b/1.0.0", "a" * 101 + "/1.0.0", "a/1.0.x", "a/2.0.0.0.0", "a/1.0.0/extra",
])
def test_bad_identity_fails_without_exposing_the_input(tmp_path, assets, label):
    assets["targets"]["net8.0"][label] = {"type": "package"}
    with pytest.raises(ValueError, match="^Invalid or oversized NuGet restore inventory$"):
        _read(tmp_path, assets)


@pytest.mark.parametrize("field,value", [
    ("version", 4), ("version", 3.0), ("project", {}), ("libraries", []), ("targets", []),
    ("targets", {"net8.0/../../private-x": {}}), ("logs", "private-logs"),
])
def test_malformed_format_rejected(tmp_path, assets, field, value):
    assets[field] = value
    with pytest.raises(ValueError):
        _read(tmp_path, assets)


@pytest.mark.parametrize("limit", ["_MAX_EDGES", "_MAX_NODES", "_MAX_TARGETS"])
def test_repeated_rid_scopes_charge_shared_limits(tmp_path, assets, monkeypatch, limit):
    assets["targets"]["net8.0/linux-x64"] = assets["targets"]["net8.0"]
    monkeypatch.setattr(nuget_assets, limit, 1 if limit == "_MAX_TARGETS" else 3)
    with pytest.raises(ValueError, match="oversized"):
        _read(tmp_path, assets)
