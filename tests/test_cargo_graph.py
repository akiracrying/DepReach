"""Offline Cargo metadata fixtures. Only the approved export selects packages."""
import json

import pytest

from scripts import cargo_graph, polyglot


_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
_ROOT = "path+file:///private/project#app@0.1.0"
_LINUX = 'cfg(target_os = "linux")'
_LOCK = f"""
version = 4
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["wrapper", "tool", "codec 2.0.0", "optional"]
[[package]]
name = "wrapper"
version = "1.0.0"
source = "{_REGISTRY}"
dependencies = ["codec 1.0.0"]
[[package]]
name = "codec"
version = "1.0.0"
source = "{_REGISTRY}"
[[package]]
name = "codec"
version = "2.0.0"
source = "{_REGISTRY}"
[[package]]
name = "tool"
version = "1.0.0"
source = "{_REGISTRY}"
dependencies = ["codec 1.0.0"]
[[package]]
name = "optional"
version = "0.3.0"
source = "{_REGISTRY}"
"""


def _dep(key, name, kind=None, target=None):
    return {"name": name, "pkg": key, "dep_kinds": [{"kind": kind, "target": target}]}


def _node(key, *deps, features=()):
    return {"id": key, "dependencies": [dep["pkg"] for dep in deps], "deps": list(deps),
            "features": list(features)}


def _fixture(tmp_path, text=_LOCK):
    path = tmp_path / "Cargo.lock"
    path.write_text(text, encoding="utf-8")
    bom = polyglot.read_lock(path)
    lock = polyglot.tomllib.loads(text)
    packages = [{"id": key, "name": package["name"], "version": package["version"],
                 "source": package.get("source"), "manifest_path": "/private/source/Cargo.toml"}
                for key, package in zip((_ROOT, "lib", "old", "new", "tool", "extra"), lock["package"])]
    tool = _dep("tool", "tool", "build")
    tool["dep_kinds"].append({"kind": "dev", "target": None})
    nodes = [
        _node(_ROOT, _dep("lib", "wrapper", target=_LINUX), tool, _dep("new", "codec"), features=["default"]),
        _node("lib", _dep("old", "legacy_codec")),
        _node("old", features=["std", "decode-v1", "α"]),
        _node("new", features=["v2.0+test"]),
        _node("tool", _dep("old", "codec")),
        _node("extra"),
    ]
    return ({"version": 1, "workspace_members": [_ROOT], "packages": packages,
             "resolve": {"nodes": nodes, "root": _ROOT}}, lock, bom)


@pytest.mark.parametrize("version", [3, 4])
@pytest.mark.parametrize("omit_inactive", [False, True])
def test_selected_graph_keeps_aliases_versions_features_and_independent_routes(tmp_path, version, omit_inactive):
    data, lock, bom = _fixture(tmp_path, _LOCK.replace("version = 4", f"version = {version}"))
    if omit_inactive:
        data["packages"].pop()
        data["resolve"]["nodes"].pop()
    graph = cargo_graph.select(data, lock, bom)
    assert graph["root"] == {"name": "app", "version": "0.1.0", "features": ["default"]}
    assert graph["packages"] == [
        {"ref": "depreach:cargo:1", "purl": "pkg:cargo/wrapper@1.0.0", "features": [], "scopes": ["normal"]},
        {"ref": "depreach:cargo:2", "purl": "pkg:cargo/codec@1.0.0", "features": ["decode-v1", "std", "α"],
         "scopes": ["build", "dev", "normal"]},
        {"ref": "depreach:cargo:3", "purl": "pkg:cargo/codec@2.0.0", "features": ["v2.0+test"], "scopes": ["normal"]},
        {"ref": "depreach:cargo:4", "purl": "pkg:cargo/tool@1.0.0", "features": [], "scopes": ["build", "dev"]},
    ]
    assert len(graph["edges"]) == 6
    assert {"from": "depreach:root", "to": "depreach:cargo:1", "alias": "wrapper",
            "kind": "normal", "target": _LINUX} in graph["edges"]
    assert {"from": "depreach:cargo:1", "to": "depreach:cargo:2", "alias": "legacy_codec",
            "kind": "normal", "target": None} in graph["edges"]
    assert "private" not in json.dumps(graph)
    assert "optional" not in json.dumps(graph)
    assert len(bom["components"]) == 5
    assert bom["depreach"]["completeness"] == "partial"
    data["packages"].reverse()
    data["resolve"]["nodes"].reverse()
    for node in data["resolve"]["nodes"]:
        node["deps"].reverse()
        node["features"].reverse()
    assert cargo_graph.select(data, lock, bom) == graph


def test_nested_build_dependency_does_not_promote_test_route(tmp_path):
    data, lock, bom = _fixture(tmp_path)
    nodes = data["resolve"]["nodes"]
    nodes[0]["deps"][1]["dep_kinds"].pop(0)
    nodes[4]["deps"][0]["dep_kinds"][0]["kind"] = "build"
    packages = cargo_graph.select(data, lock, bom)["packages"]
    assert packages[1]["scopes"] == ["dev", "normal"]
    assert packages[3]["scopes"] == ["dev"]


@pytest.mark.parametrize("separate_alias", [False, True])
def test_conditional_kind_mixed_with_dev_does_not_establish_normal_route(tmp_path, separate_alias):
    data, lock, bom = _fixture(tmp_path)
    root = data["resolve"]["nodes"][0]
    root["deps"][0]["dep_kinds"][0]["target"] = "cfg(windows)"
    if separate_alias:
        root["deps"].append(_dep("lib", "wrapper_for_tests", "dev"))
    else:
        root["deps"][0]["dep_kinds"].append({"kind": "dev", "target": None})
    graph = cargo_graph.select(data, lock, bom)
    assert graph["packages"][0]["scopes"] == ["dev", "unknown"]
    # The independent build path through tool is still known.
    assert graph["packages"][1]["scopes"] == ["build", "dev", "unknown"]
    assert graph["packages"][2]["scopes"] == ["normal"]
    assert any(edge["kind"] == "normal" and edge["target"] == "cfg(windows)" for edge in graph["edges"])


def test_only_conditional_kinds_of_same_pair_have_no_confirmed_scope(tmp_path):
    data, lock, bom = _fixture(tmp_path)
    data["resolve"]["nodes"][0]["deps"][0]["dep_kinds"].append({"kind": "build", "target": "cfg(windows)"})
    assert cargo_graph.select(data, lock, bom)["packages"][0]["scopes"] == ["unknown"]


def test_absent_root_edges_never_promote_flat_package_list(tmp_path):
    data, lock, bom = _fixture(tmp_path)
    data["resolve"]["nodes"][0] = _node(_ROOT)
    graph = cargo_graph.select(data, lock, bom)
    assert graph["packages"] == graph["edges"] == []


@pytest.mark.parametrize("path,value", [
    (("version",), True), (("version",), 2), (("workspace_members",), [_ROOT, "lib"]),
    (("resolve",), None), (("resolve", "root"), "lib"), (("resolve", "root"), None),
    (("packages", 0, "source"), _REGISTRY), (("packages", 1, "source"), "git+https://private/project"),
    (("packages", 1, "source"), None), (("packages", 1, "id"), "old"), (("packages", 2, "version"), "2.0.0"),
    (("packages", 2, "name"), "mismatch"), (("packages", 1, "id"), []),
    (("resolve", "nodes", 0, "dependencies"), []), (("resolve", "nodes", 0, "deps"), None),
    (("resolve", "nodes", 0, "dependencies", 0), "absent"),
    (("resolve", "nodes", 0, "dependencies", 0), "tool"), (("resolve", "nodes", 0, "id"), "old"),
    (("resolve", "nodes", 2, "features"), ["same", "same"]),
    (("resolve", "nodes", 2, "features"), [None]),
    (("resolve", "nodes", 2, "features"), ["unsafe/path"]),
    (("resolve", "nodes", 2, "features"), ["<b>"]),
    (("resolve", "nodes", 2, "features"), ["foo\n"]),
    (("resolve", "nodes", 2, "features"), ["x" * 257]),
    (("resolve", "nodes", 2, "features"), ["f" + str(i) for i in range(4097)]),
    (("resolve", "nodes", 0, "deps", 0, "name"), "codec"),
    (("resolve", "nodes", 0, "deps", 0, "name"), "../unsafe"),
    (("resolve", "nodes", 0, "deps", 0, "pkg"), "absent"),
    (("resolve", "nodes", 0, "deps", 0, "dep_kinds"), []),
    (("resolve", "nodes", 0, "deps", 0, "dep_kinds"), [{"kind": None}]),
    (("resolve", "nodes", 0, "deps", 0, "dep_kinds"), [{"target": None}]),
    (("resolve", "nodes", 0, "deps", 0, "dep_kinds", 0, "target"), "/private/path"),
    (("resolve", "nodes", 0, "deps", 0, "dep_kinds", 0, "kind"), "unknown"),
    (("resolve", "nodes", 0, "deps", 0, "dep_kinds", 0, "kind"), {}),
])
def test_inconsistent_or_unsupported_export_rejected(tmp_path, path, value):
    data, lock, bom = _fixture(tmp_path)
    cursor = data
    for key in path[:-1]:
        cursor = cursor[key]
    cursor[path[-1]] = value
    with pytest.raises(ValueError):
        cargo_graph.select(data, lock, bom)


def test_known_version_still_requires_matching_parent_edge(tmp_path):
    data, lock, bom = _fixture(tmp_path)
    data["resolve"]["nodes"][1] = _node("lib", _dep("new", "legacy_codec"))
    with pytest.raises(ValueError):
        cargo_graph.select(data, lock, bom)


def test_enabled_features_must_agree_with_declared_map_when_present(tmp_path):
    data, lock, bom = _fixture(tmp_path)
    data["packages"][0]["features"] = {"default": []}
    assert cargo_graph.select(data, lock, bom)["root"]["features"] == ["default"]
    data["packages"][0]["features"] = {}
    with pytest.raises(ValueError):
        cargo_graph.select(data, lock, bom)


def test_cyclic_registry_export_rejected_even_when_lock_has_both_edges(tmp_path):
    text = _LOCK.replace('name = "codec"', 'name = "codec"\ndependencies = ["wrapper"]', 1)
    data, lock, bom = _fixture(tmp_path, text)
    data["resolve"]["nodes"][2] = _node("old", _dep("lib", "wrapper"))
    with pytest.raises(ValueError):
        cargo_graph.select(data, lock, bom)


@pytest.mark.parametrize("mutation", [
    lambda data, bom: data["resolve"]["nodes"].pop(1),
    lambda data, bom: data["resolve"]["nodes"][0].pop("features"),
    lambda data, bom: data["packages"][0].pop("source"),
    lambda data, bom: data["resolve"]["nodes"][1]["deps"][0].pop("dep_kinds"),
    lambda data, bom: data["resolve"]["nodes"][1]["deps"].append(_dep("old", "legacy_codec")),
    lambda data, bom: bom["dependencies"].clear(),
    lambda data, bom: bom["components"][0].update({"bom-ref": "other"}),
])
def test_missing_or_duplicate_evidence_rejected(tmp_path, mutation):
    data, lock, bom = _fixture(tmp_path)
    mutation(data, bom)
    with pytest.raises(ValueError):
        cargo_graph.select(data, lock, bom)


@pytest.mark.parametrize("old,new", [
    ('"codec 1.0.0"', '"codec"'), ('"optional"', '"missing"'),
    ('"optional"', '"optional", "optional"'), (_REGISTRY, "git+https://private/project"),
    (f'source = "{_REGISTRY}"', ''),
])
def test_incomplete_or_ambiguous_lock_rejected(tmp_path, old, new):
    inputs = _fixture(tmp_path, _LOCK.replace(old, new, 1))
    with pytest.raises(ValueError):
        cargo_graph.select(*inputs)
