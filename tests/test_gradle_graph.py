"""Exercise authored Gradle runtime exports independently of a JVM or package manager."""
from copy import deepcopy
import json

import pytest

from scripts import gradle_graph, polyglot


_A = "org.demo:gateway:2.0"
_B = "org.demo:worker:1.0"
_C = "org.demo:codec:1.2"
_OLD = "org.demo:codec:1.0"


def _lock(text):
    inventory = polyglot._Inventory("gradle", include_dev=True)
    polyglot._gradle(inventory, text)
    return inventory.export(text.encode())


def _edge(parent, child, requested=None, *, constraint=False):
    return {"from": parent, "requested": requested or child, "to": child, "constraint": constraint}


def _export(modules, edges):
    return {"format": "depreach.gradle.runtime", "schema": 1, "configuration": "runtimeClasspath",
            "gradle": "9.3.1", "components": modules, "edges": edges,
            "artifacts": [{"id": name, "sha256": f"{number:064x}"} for number, name in enumerate(modules, 1)],
            "gaps": []}


@pytest.fixture
def selection():
    # The test-only copy of the exact selected codec precedes the runtime one.
    bom = _lock(f"{_C}=testRuntimeClasspath\n{_OLD}=testCompileClasspath\n"
                f"{_A}=compileClasspath,runtimeClasspath\n{_B}=runtimeClasspath\n{_C}=runtimeClasspath\n")
    graph = _export([_B, _A, _C], [
        _edge("root", _B), _edge(_B, _C), _edge("root", _A, "private.request:original:1.0"),
        _edge(_A, _C, _OLD), _edge("root", _C, constraint=True),
    ])
    return graph, bom


def test_runtime_selection_preserves_lock_scope_artifact_order_and_conflicts(selection):
    original = deepcopy(selection)
    graph, bom = selection
    result = gradle_graph.select(graph, bom)
    assert selection == original
    assert bom["dependencies"] == [] and bom["depreach"]["reasons"] == ["gradle_dependency_graph_unknown"]
    test, old, a, b, codec = bom["components"]
    assert test["purl"] == codec["purl"] != old["purl"]
    ra, rb, rc = [p["bom-ref"] for p in (a, b, codec)]
    assert result == {
        "configuration": "runtimeClasspath", "status": "analyzed", "gradle": "9.3.1",
        "packages": [{"ref": row["bom-ref"], "purl": row["purl"], "jar_sha256": jar["sha256"]}
                     for row, jar in zip((b, a, codec), graph["artifacts"], strict=True)],
        "edges": [
            {"from": polyglot._ROOT, "to": ra, "selection": "substituted"},
            {"from": polyglot._ROOT, "to": rb, "selection": "exact"},
            {"from": ra, "to": rc, "selection": "version_changed"},
            {"from": rb, "to": rc, "selection": "exact"},
        ],
        "constraints": 1, "reasons": [],
    }
    assert gradle_graph.paths(result) == {ra: polyglot._ROOT, rb: polyglot._ROOT, rc: ra}
    assert "private.request" not in json.dumps(result)
    graph["components"].reverse()
    graph["edges"].reverse()
    assert gradle_graph.select(graph, bom) == result


def test_cycle_and_shorter_direct_path_do_not_erase_recorded_parents(selection):
    graph, bom = selection
    graph["edges"].extend([_edge(_C, _B), _edge("root", _C), _edge(_A, _C)])
    result = gradle_graph.select(graph, bom)
    assert len(result["edges"]) == 7
    assert set(gradle_graph.paths(result).values()) == {polyglot._ROOT}
    assert result["constraints"] == 1


@pytest.mark.parametrize("spec", ["", "+", "1.0.+", "latest.integration", "[1.0,2.0)", "]1, 2[", "(,1.3]"])
def test_range_or_omitted_selector_cannot_identify_a_replaced_version(selection, spec):
    graph, bom = selection
    graph["edges"][3]["requested"] = "org.demo:codec:" + spec
    result = gradle_graph.select(graph, bom)
    assert result["edges"][2]["selection"] == "unspecified"
    assert result["status"] == "analyzed"


def test_unsupported_selector_retains_resolved_path_but_no_selector_claim(selection):
    graph, bom = selection
    graph["gaps"] = ["unsupported_selector"]
    graph["edges"][0]["requested"] = None
    result = gradle_graph.select(graph, bom)
    assert result["status"] == "incomplete" and result["reasons"] == graph["gaps"]
    assert result["edges"][1]["selection"] == "unspecified"
    assert len(gradle_graph.paths(result)) == 3


@pytest.mark.parametrize("gap", ["ambiguous_variant", "unsupported_component", "unresolved_dependency"])
def test_incomplete_graph_never_adds_an_edge_to_a_missing_lock_component(selection, gap):
    graph, bom = selection
    graph["gaps"] = [gap]
    graph["components"].remove(_C)
    graph["artifacts"].pop()
    for edge in graph["edges"]:
        if edge["to"] == _C:
            edge["to"] = None
    result = gradle_graph.select(graph, bom)
    assert result["status"] == "incomplete"
    assert result["reasons"] == sorted([gap, "missing_runtime_component"])
    assert len(result["packages"]) == len(result["edges"]) == 2
    assert bom["components"][-1]["bom-ref"] not in gradle_graph.paths(result)
    assert result["constraints"] == 1


@pytest.mark.parametrize("gaps", [[], ["ambiguous_artifact"], ["unsupported_artifact"]])
def test_module_resolution_without_a_unique_jar_has_no_binary_claim(selection, gaps):
    graph, bom = selection
    graph["gaps"] = gaps
    graph["artifacts"] = graph["artifacts"][1:]
    result = gradle_graph.select(graph, bom)
    assert result["status"] == "incomplete"
    assert result["reasons"] == sorted([*gaps, "missing_artifact"])
    assert result["packages"][-1]["jar_sha256"] is None
    assert result["packages"][-1]["ref"] == bom["components"][3]["bom-ref"]
    assert len(gradle_graph.paths(result)) == 3


@pytest.mark.parametrize("gaps", [[], ["ambiguous_artifact"], ["unsupported_selector"]])
def test_missing_locked_release_needs_a_structural_gap(selection, gaps):
    graph, bom = selection
    graph["gaps"] = gaps
    graph["components"].remove(_C)
    graph["artifacts"].pop()
    graph["edges"] = [edge for edge in graph["edges"] if edge["to"] != _C]
    with pytest.raises(ValueError):
        gradle_graph.select(graph, bom)


@pytest.mark.parametrize("gaps", [[], ["unresolved_dependency"]])
def test_constraints_or_a_disconnected_cycle_cannot_form_a_path(selection, gaps):
    graph, bom = selection
    graph["gaps"] = gaps
    graph["edges"] = [edge for edge in graph["edges"] if edge["from"] != "root" or edge["constraint"]]
    graph["edges"].extend([_edge(_C, _A), _edge(_A, _B)])
    with pytest.raises(ValueError):
        gradle_graph.select(graph, bom)


@pytest.mark.parametrize("change", [
    lambda g: g.update(schema=True),
    lambda g: g.update(configuration="testRuntimeClasspath"),
    lambda g: g.update(format="depreach.other"),
    lambda g: g.update(gradle="9.x"),
    lambda g: g.update(other=1),
    lambda g: g.pop("edges"),
    lambda g: g.update(gaps=["unsupported_selector", "unsupported_selector"]),
    lambda g: g.update(gaps=["unsupported_selector", "ambiguous_variant"]),
    lambda g: g.update(gaps=["ambiguous_artifact"]),
    lambda g: g.update(gaps=["private data"]),
    lambda g: g["components"].append(_A),
    lambda g: g["components"].append(_OLD),
    lambda g: g["components"].__setitem__(1, "org.demo:gateway:2.1"),
    lambda g: g["edges"][0].update(requested=None),
    lambda g: g["edges"][0].update(requested="org.demo:a:b:c"),
    lambda g: g["edges"][0].update(requested="org.demo::1.0"),
    lambda g: g["edges"][0].update(requested="org.demo:some/file:1.0"),
    lambda g: g["edges"][0].update(requested="org.demo:worker:1.0\n"),
    lambda g: g["edges"][0].update(requested="org.demo:worker: 1.0"),
    lambda g: g["edges"][0].update(requested="org.demo:worker:" + "1" * 256),
    lambda g: g["edges"][0].update({"from": "depreach:root"}),
    lambda g: g["edges"][0].update(to=_OLD),
    lambda g: g["edges"][0].update(to=None),
    lambda g: g["edges"][0].update(constraint=0),
    lambda g: g["edges"][0].update(extra="discard me"),
    lambda g: g["edges"].append(g["edges"][0]),
    lambda g: g["artifacts"][0].update(id=_A),
    lambda g: g["artifacts"][0].update(id=_OLD),
    lambda g: g["artifacts"][0].update(sha256="0" * 63),
    lambda g: g["artifacts"][0].update(sha256=None),
    lambda g: g["artifacts"][0].update(sha256="G" * 64),
    lambda g: g["artifacts"][0].update(path="private-path"),
])
def test_unrecognized_exports_or_cross_configuration_selections_fail_closed(selection, change):
    graph, bom = selection
    change(graph)
    with pytest.raises(ValueError, match="^Invalid Gradle runtime selection$"):
        gradle_graph.select(graph, bom)


@pytest.mark.parametrize("change", [
    lambda r: r["properties"][0].update(value="runtimeClasspath"),
    lambda r: r["properties"][0].update(value="runtimeClasspath,runtimeClasspath"),
    lambda r: r["properties"][0].update(value="testRuntimeClasspath,"),
    lambda r: r["properties"][0].update(name="scope"),
    lambda r: r.update({"bom-ref": "depreach:gradle:5"}),
    lambda r: r.update(purl="pkg:maven/org.demo/codec@9.0"),
    lambda r: r.update(version="1.+"),
    lambda r: r.update(group="bad..group"),
])
def test_mismatched_or_ambiguous_lock_evidence_is_never_rebound(selection, change):
    graph, bom = selection
    change(bom["components"][0])
    with pytest.raises(ValueError):
        gradle_graph.select(graph, bom)


@pytest.mark.parametrize("budget", ["_MAX_COMPONENTS", "_MAX_EDGES", "_MAX_CONFIGURATIONS", "_MAX_DEPTH"])
def test_graph_budget_exhaustion_cannot_return_a_partial_claim(selection, monkeypatch, budget):
    monkeypatch.setattr(gradle_graph, budget, 1)
    with pytest.raises(ValueError):
        gradle_graph.select(*selection)


def test_shortest_path_limit_is_inclusive_and_never_promotes_a_deeper_node():
    coordinates = [f"org.demo:part{n}:1.0" for n in range(65)]
    edges = [_edge("root", coordinates[0])]
    edges.extend(_edge(a, b) for a, b in zip(coordinates, coordinates[1:]))
    bom = _lock("\n".join(f"{key}=runtimeClasspath" for key in coordinates))
    with pytest.raises(ValueError):
        gradle_graph.select(_export(coordinates, edges), bom)
    edges.append(_edge("root", coordinates[-1]))
    result = gradle_graph.select(_export(coordinates, edges), bom)
    refs = [row["bom-ref"] for row in bom["components"]]
    previous = gradle_graph.paths(result)
    assert previous[refs[-2]] == refs[-3] and previous[refs[-1]] == polyglot._ROOT
