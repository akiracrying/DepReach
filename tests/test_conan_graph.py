"""Only synthetic Conan data. No recipe, binary or host tooling is loaded."""
from copy import deepcopy
import json

import pytest

from scripts import conan_graph


def _edge(name, *, direct=True, build=False):
    return {"ref": name + "/1.2.3", "require": name + "/1.2.3", "direct": direct, "build": build,
            "skip": False, "test": False, "force": False}


def _node(key, name, revision, *, build=False):
    return {"id": key, "recipe": "Cache", "binary": "Cache",
            "ref": name + "/1.2.3#" + revision * 32, "rrev": revision * 32,
            "name": name, "version": "1.2.3", "package_id": key * 40, "prev": key * 32,
            "context": "build" if build else "host", "dependencies": {}, "test": False,
            "invalid_build": False, "info_invalid": None,
            "settings": {"os": "Linux", "arch": "x86_64" if build else "x86"},
            "options": {"private_setting": "private_value"}, "recipe_folder": "/private/source"}


def _selection():
    """The host library and its build tool share a release but use distinct binaries."""
    nodes = {
        "0": {"id": "0", "ref": "conanfile", "recipe": "Consumer", "context": "host", "test": False,
              "invalid_build": False, "info_invalid": None, "settings": {}, "options": {},
              "dependencies": {"1": _edge("gateway"), "2": _edge("codec", direct=False),
                               "3": _edge("codec", build=True)}},
        "1": _node("1", "gateway", "a"),
        "2": _node("2", "codec", "b"),
        "3": _node("3", "codec", "b", build=True),
    }
    nodes["1"]["dependencies"] = {"2": _edge("codec")}
    export = {"graph": {"root": {"0": "None"}, "nodes": nodes, "error": None, "resolved_ranges": {},
                        "overrides": {}, "replaced_requires": {}}}
    approved = [nodes["1"]["ref"], nodes["2"]["ref"]]
    lock = {"version": "0.5", "requires": list(approved), "build_requires": [nodes["3"]["ref"]]}
    return lock, export, approved


def _reject(*args):
    with pytest.raises(ValueError, match="^Invalid Conan package selection$"):
        conan_graph.select(*args)


def test_build_tool_and_host_binary_are_separate_instances_without_shortcuts():
    data = _selection()
    original = deepcopy(data)
    graph = conan_graph.select(*data)
    assert data == original
    one, two, three = graph["packages"]
    assert one["name"] == "gateway" and two["name"] == three["name"] == "codec"
    assert two["recipe_revision"] == three["recipe_revision"]
    assert two["context"] == "host" and three["context"] == "build"
    for field in ("ref", "package_id", "package_revision", "configuration_sha256"):
        assert two[field] != three[field]
    assert set(two) == {"name", "ref", "context", "version", "recipe_revision", "package_id",
                        "package_revision", "configuration_sha256"}
    assert graph["edges"] == [
        {"from": "conan:1", "to": "conan:2"},
        {"from": "depreach:root", "to": "conan:1"},
        {"from": "depreach:root", "to": "conan:3"},
    ]
    text = json.dumps(graph)
    assert all(value not in text for value in ("private", "Linux", "x86", "folder"))
    nodes = data[1]["graph"]["nodes"]
    data[1]["graph"]["nodes"] = dict(reversed(nodes.items()))
    nodes["1"]["settings"] = dict(reversed(nodes["1"]["settings"].items()))
    assert conan_graph.select(*data) == graph
    nodes["1"]["options"]["private_setting"] = "new_value"
    assert conan_graph.select(*data)["packages"][0]["configuration_sha256"] != one["configuration_sha256"]


def test_a_dependency_of_a_build_tool_stays_in_the_build_context():
    lock, export, approved = _selection()
    nodes = export["graph"]["nodes"]
    nodes["3"]["dependencies"]["4"] = _edge("helper")
    nodes["4"] = _node("4", "helper", "c", build=True)
    approved.append(nodes["4"]["ref"])
    lock["build_requires"].append(nodes["4"]["ref"])
    graph = conan_graph.select(lock, export, approved)
    assert graph["packages"][-1]["context"] == "build"
    assert {"from": "conan:3", "to": "conan:4"} in graph["edges"]
    nodes["3"]["dependencies"]["2"] = _edge("codec")
    _reject(lock, export, approved)


def _change_tool(lock, export, approved, name, version):
    nodes = export["graph"]["nodes"]
    ref = f"{name}/{version}"
    nodes["3"].update(name=name, version=version, ref=ref + "#" + "c" * 32, rrev="c" * 32)
    nodes["0"]["dependencies"]["3"].update(ref=ref, require=ref)
    approved.append(nodes["3"]["ref"])
    lock["build_requires"] = [nodes["3"]["ref"]]


def test_distinct_tool_version_and_plus_signs_remain_exact():
    data = _selection()
    _change_tool(*data, "codec", "2.0.0+build")
    _, host, build = conan_graph.select(*data)["packages"]
    assert host["version"] == "1.2.3" and build["version"] == "2.0.0+build"
    data = _selection()
    _change_tool(*data, "libc++", "3.2")
    assert conan_graph.select(*data)["packages"][-1]["name"] == "libc++"


def test_same_context_version_conflict_cannot_be_approved_by_name():
    data = _selection()
    _change_tool(*data, "codec", "2.0.0")
    lock, export, _ = data
    lock["requires"].extend(lock.pop("build_requires"))
    nodes = export["graph"]["nodes"]
    nodes["3"]["context"] = "host"
    nodes["0"]["dependencies"]["3"]["build"] = False
    _reject(*data)


@pytest.mark.parametrize("name,version", [
    ("name/other", "1.0"), ("a..b", "1.0"), (" Upper", "1.0"), ("name", "[>1]"),
    ("name", "1.0@a/b"), ("name", "1.0."), ("name.", "1.0"), ("name", "1.0..1"),
    ("name", " 1.0"), ("code\u0441", "1.0"), ("name", "1." + "0" * 99),
])
def test_approval_cannot_make_malformed_or_scoped_recipes_public(name, version):
    data = _selection()
    _change_tool(*data, name, version)
    _reject(*data)


def test_independent_timestamp_and_binary_revision_checks():
    data = _selection()
    lock, export, _ = data
    nodes = export["graph"]["nodes"]
    lock["requires"][0] += "%1700000000.25"
    nodes["1"]["rrev_timestamp"] = 1700000000.25
    nodes["3"]["package_id"] = nodes["2"]["package_id"]
    nodes["3"]["prev"] = nodes["2"]["prev"]
    assert len(conan_graph.select(*data)["packages"]) == 3
    nodes["1"]["rrev_timestamp"] += 1
    _reject(*data)
    nodes["1"]["rrev_timestamp"] = 1700000000.25
    nodes["3"]["prev"] = "c" * 32
    _reject(*data)


@pytest.mark.parametrize("change", [
    lambda lock, graph, public: lock.update(version="0.4"),
    lambda lock, graph, public: lock.update(python_requires=["private"]),
    lambda lock, graph, public: lock.update(config_requires=["private"]),
    lambda lock, graph, public: lock.update(extra=[]),
    lambda lock, graph, public: lock.update(overrides={"private": []}),
    lambda lock, graph, public: lock["requires"].pop(),
    lambda lock, graph, public: lock["requires"].append(public[0]),
    lambda lock, graph, public: lock["requires"].append(public[0] + "%123"),
    lambda lock, graph, public: lock["requires"].__setitem__(0, public[0] + "%nan"),
    lambda lock, graph, public: lock["build_requires"].clear(),
    lambda lock, graph, public: public.append(public[0]),
    lambda lock, graph, public: public.append("other/1.0#" + "a" * 32),
    lambda lock, graph, public: public.pop(),
    lambda lock, graph, public: public.clear(),
    lambda lock, graph, public: graph.update(error="private"),
    lambda lock, graph, public: graph.update(extra={}),
    lambda lock, graph, public: graph.update(root={"1": "gateway"}),
    lambda lock, graph, public: graph.update(overrides={"codec": "other"}),
    lambda lock, graph, public: graph.update(replaced_requires={"codec": "other"}),
    lambda lock, graph, public: graph.update(resolved_ranges={"codec/[>1]": "codec/1.2.3"}),
])
def test_every_pin_and_approved_recipe_must_be_accounted_for(change):
    lock, export, approved = _selection()
    change(lock, export["graph"], approved)
    _reject(lock, export, approved)


@pytest.mark.parametrize("update", [
    {"id": 1}, {"id": "01"}, {"name": None}, {"name": "codec"}, {"version": "1.2.4"},
    {"context": "build"}, {"binary": "Missing"}, {"binary": "Skip"}, {"recipe": "Editable"},
    {"user": "private"}, {"channel": "stable"}, {"rrev": "b" * 32}, {"prev": None},
    {"prev": "0" * 32}, {"package_id": "0" * 40}, {"package_id": "f" * 39},
    {"rrev_timestamp": True}, {"test": 0}, {"info_invalid": "failure"}, {"invalid_build": 0},
    {"vendor": True}, {"vendor": 0},
    {"python_requires": {"private": {}}}, {"system_requires": {"apt": "untracked"}},
    {"settings": []}, {"options": {"feature": {}}}, {"options": {"flag": "\ud800"}},
])
def test_node_identity_and_binary_state_must_be_unambiguous(update):
    data = _selection()
    data[1]["graph"]["nodes"]["1"].update(update)
    _reject(*data)


@pytest.mark.parametrize("change", [
    lambda n: n["0"].update(recipe="Cache"),
    lambda n: n["0"].update(binary="Cache"),
    lambda n: n["0"].update(context="build"),
    lambda n: n["0"]["dependencies"]["1"].update(direct=1),
    lambda n: n["0"]["dependencies"]["3"].update(build=0),
    lambda n: n["0"]["dependencies"]["1"].update(force=True),
    lambda n: n["0"]["dependencies"]["1"].update(override=True),
    lambda n: n["0"]["dependencies"]["1"].update(visible=0),
    lambda n: n["0"]["dependencies"]["1"].update(transitive_headers="False"),
    lambda n: n["0"]["dependencies"]["1"].update(test=True),
    lambda n: n["0"]["dependencies"]["1"].update(skip=True),
    lambda n: n["0"]["dependencies"]["1"].update(require="gateway/1.2.4"),
    lambda n: n["0"]["dependencies"]["1"].update(ref="gateway/1.2.4"),
    lambda n: n["0"]["dependencies"].pop("1"),
    lambda n: n["1"]["dependencies"].pop("2"),
    lambda n: n["1"]["dependencies"].update({"4": _edge("missing")}),
    lambda n: n["1"]["dependencies"].update({"3": _edge("codec", direct=False, build=True)}),
    lambda n: n["1"]["dependencies"].update({"1": _edge("gateway")}),
    lambda n: n["2"]["dependencies"].update({"1": _edge("gateway")}),
    lambda n: n["0"]["dependencies"].update({"0": _edge("gateway")}),
    lambda n: n.pop("1"),
    lambda n: n.update({"4": dict(n["1"], id="4")}),
])
def test_missing_or_unproven_edges_never_become_paths(change):
    data = _selection()
    change(data[1]["graph"]["nodes"])
    _reject(*data)


@pytest.mark.parametrize("key,limit", [("_MAX_PACKAGES", 3), ("_MAX_EDGES", 4), ("_MAX_DEPTH", 2)])
def test_graph_bounds_are_inclusive_and_count_propagated_requirements(monkeypatch, key, limit):
    data = _selection()
    monkeypatch.setattr(conan_graph, key, limit)
    assert len(conan_graph.select(*data)["packages"]) == 3
    monkeypatch.setattr(conan_graph, key, limit - 1)
    _reject(*data)
