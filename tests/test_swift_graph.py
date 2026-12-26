"""Synthetic SwiftPM package trees. Display names deliberately differ from identities."""
from copy import deepcopy
import json

import pytest

from scripts import polyglot, swift_graph, swift_lock
from tests.test_swift_lock import offline


_PRIVATE = "private-example"


def _pin(name, revision):
    return {"identity": name.lower(), "kind": "remoteSourceControl",
            "location": f"https://github.com/TestOrg/{name}.git",
            "state": {"version": "1.2.3-beta+4", "revision": revision}}


def _node(pin, *children):
    identity = pin["identity"]
    return {"identity": identity, "name": _PRIVATE, "path": f"/{_PRIVATE}/checkouts/{identity}",
            "url": pin["location"].removesuffix(".git"), "version": pin["state"]["version"],
            "traits": [_PRIVATE, "Debug"], "dependencies": list(children)}


def _tree(*children):
    return {"identity": _PRIVATE, "name": "Private App", "url": "/" + _PRIVATE, "path": "/" + _PRIVATE,
            "version": "unspecified", "dependencies": list(children)}


def _selection(pins, deps, schema=3):
    lock = {"version": schema, "pins": pins}
    if schema == 1:
        lock = {"version": 1, "object": {"pins": [
            {"repositoryURL": p["location"], "package": _PRIVATE, "state": {**p["state"], "branch": None}}
            for p in pins
        ]}}
    revisions = {p["identity"]: p["state"]["revision"] for p in pins}
    inv = polyglot._Inventory("swift", include_dev=True)
    swift_lock.read_swift(inv, lock)
    return lock, deps, revisions, inv.export(json.dumps(lock).encode())


def _diamond(schema=3):
    a, b, c = _pin("A", "a" * 40), _pin("B", "b" * 64), _pin("Lib", "c" * 40)
    return _selection([a, b, c], _tree(_node(a, _node(c)), _node(b, _node(c))), schema)


@pytest.mark.parametrize("schema", [1, 2, 3])
def test_shared_package_has_two_parents_without_a_direct_edge_or_module_inference(schema):
    selection = _diamond(schema)
    original = deepcopy(selection)
    graph = swift_graph.select(*selection)
    assert selection == original
    _, deps, revisions, bom = selection
    assert bom["dependencies"] == []
    assert bom["depreach"]["reasons"] == ["swift_dependency_graph_unavailable"]
    assert graph["packages"] == [{"ref": row["bom-ref"], "purl": row["purl"],
                                   "revision": revisions[row["name"].lower()]} for row in bom["components"]]
    a, b, c = (row["bom-ref"] for row in bom["components"])
    assert graph["edges"] == [
        {"from": polyglot._ROOT, "to": a}, {"from": polyglot._ROOT, "to": b},
        {"from": a, "to": c}, {"from": b, "to": c},
    ]
    assert all(v not in json.dumps(graph) for v in (_PRIVATE, "Private App", "Debug", "https:", "checkouts"))
    deps["dependencies"].reverse()
    deps["dependencies"][0]["dependencies"][0]["traits"].reverse()
    assert swift_graph.select(*selection) == graph


def test_windows_paths_and_older_export_without_traits():
    pin = _pin("Lib", "e" * 40)
    node = _node(pin)
    node.pop("traits")
    node.update(path=r"C:\test\lib", url=pin["location"])
    root = _tree(node)
    root.update(path=r"C:\test", url="C:/test")
    result = swift_graph.select(*_selection([pin], root))
    assert len(result["edges"]) == len(result["packages"]) == 1
    assert "C:" not in json.dumps(result)


@pytest.mark.parametrize("suffix", ["lib.", "lib ", "lib:other", "NUL.txt", "COM1", "lib?/more", "aux./other"])
def test_ambiguous_windows_checkout_is_rejected(suffix):
    pin = _pin("Lib", "e" * 40)
    node = _node(pin)
    node.update(path="C:/test/" + suffix)
    root = _tree(node)
    root.update(path="C:/test", url="C:/test")
    _reject(_selection([pin], root))


def _reject(selection):
    with pytest.raises(ValueError, match="^Invalid SwiftPM package selection$"):
        swift_graph.select(*selection)


@pytest.mark.parametrize("change", [
    lambda root, a, b, c: root.update(identity="Lib"),
    lambda root, a, b, c: root.update(identity="/private/Lib"),
    lambda root, a, b, c: root.update(version="1.2.3"),
    lambda root, a, b, c: root.update(url="https://github.com/TestOrg/app"),
    lambda root, a, b, c: root.update(path="/private/other"),
    lambda root, a, b, c: root.update(url=".", path="."),
    lambda root, a, b, c: root.update(dependencies=[b]),
    lambda root, a, b, c: root.update(dependencies=[a, a, b]),
    lambda root, a, b, c: a.update(dependencies=None),
    lambda root, a, b, c: a.update(dependencies=[None]),
    lambda root, a, b, c: a.update(dependencies=[_node(_pin("Other", "e" * 40))]),
    lambda root, a, b, c: a.update(version="unspecified"),
    lambda root, a, b, c: a.update(version="1.2.3-beta+5"),
    lambda root, a, b, c: a.update(identity="other", name="A"),
    lambda root, a, b, c: a.update(identity="A"),
    lambda root, a, b, c: a.update(name=None),
    lambda root, a, b, c: a.update(url="https://github.com/Other/A"),
    lambda root, a, b, c: a.update(url="https://github.com/TestOrg/a"),
    lambda root, a, b, c: a.update(url="https://github.com/TestOrg/A.git.git"),
    lambda root, a, b, c: a.update(url="https://user@github.com/TestOrg/A"),
    lambda root, a, b, c: a.update(path=b["path"]),
    lambda root, a, b, c: a.update(path=r"C:\test\lib"),
    lambda root, a, b, c: a.update(path=root["path"]),
    lambda root, a, b, c: a.update(path="relative"),
    lambda root, a, b, c: a.update(path="/root/../app"),
    lambda root, a, b, c: a.update(path=r"\\host\share\x"),
    lambda root, a, b, c: a.update(revision="a" * 40),
    lambda root, a, b, c: a.update(traits="Debug"),
    lambda root, a, b, c: a.update(traits=["T", "T"]),
    lambda root, a, b, c: a.update(traits=[{}]),
    lambda root, a, b, c: a.update(traits=[str(i) for i in range(257)]),
    lambda root, a, b, c: c.update(traits=["Different"]),
    lambda root, a, b, c: c.update(name="Different"),
    lambda root, a, b, c: c.update(path="/elsewhere/Lib"),
    lambda root, a, b, c: c.update(dependencies=[_node(_pin("B", "b" * 64))]),
    lambda root, a, b, c: c.update(dependencies=[a]),
])
def test_reject_malformed_or_ambiguous_occurrence(change):
    data = _diamond()
    root = data[1]
    a, b = root["dependencies"]
    change(root, a, b, a["dependencies"][0])
    _reject(data)


@pytest.mark.parametrize("change", [
    lambda pins, revisions, bom: pins[0]["state"].pop("revision"),
    lambda pins, revisions, bom: pins[0]["state"].update(revision="d" * 40),
    lambda pins, revisions, bom: pins[0]["state"].update(revision="0" * 40),
    lambda pins, revisions, bom: pins[0].update(state={"branch": "main", "revision": "a" * 40}),
    lambda pins, revisions, bom: pins[0].update(kind="registry"),
    lambda pins, revisions, bom: pins[0].update(location="https://private.invalid/TestOrg/A"),
    lambda pins, revisions, bom: pins[0].update(originalLocation="https://private.invalid/TestOrg/A"),
    lambda pins, revisions, bom: pins[0].update(identity="lib"),
    lambda pins, revisions, bom: pins.append(deepcopy(pins[0])),
    lambda pins, revisions, bom: revisions.update(a="d" * 40),
    lambda pins, revisions, bom: revisions.update(other="a" * 40),
    lambda pins, revisions, bom: revisions.update(A=revisions.pop("a")),
    lambda pins, revisions, bom: revisions.pop("a"),
    lambda pins, revisions, bom: bom["metadata"]["component"].update(name=_PRIVATE),
    lambda pins, revisions, bom: bom["components"].reverse(),
    lambda pins, revisions, bom: bom["components"][0].update(purl=bom["components"][1]["purl"]),
    lambda pins, revisions, bom: bom["components"][0].update(version="1.2.3"),
    lambda pins, revisions, bom: bom["dependencies"].append({"ref": "depreach:root", "dependsOn": []}),
])
def test_reject_incomplete_or_conflicting_pins_revisions_and_inventory(change):
    data = _diamond()
    change(data[0]["pins"], data[2], data[3])
    _reject(data)


def test_zero_revision_never_binds_even_when_identical_in_approval():
    pin = _pin("Lib", "0" * 40)
    _reject(_selection([pin], _tree(_node(pin))))


def test_nested_conflict_detected_even_when_parent_has_the_same_children():
    lock, deps, _, _ = _diamond()
    leaf = _pin("Nested", "d" * 40)
    for parent in deps["dependencies"]:
        parent["dependencies"][0]["dependencies"] = [_node(leaf)]
    data = _selection([*lock["pins"], leaf], deps)
    assert len(swift_graph.select(*data)["edges"]) == 5
    deps["dependencies"][1]["dependencies"][0]["dependencies"][0]["version"] = "0.0.1"
    _reject(data)


def test_occurrence_budget_counts_repeated_dependencies(monkeypatch):
    monkeypatch.setattr(swift_graph, "_MAX_OCCURRENCES", 4)
    assert len(swift_graph.select(*_diamond())["packages"]) == 3
    monkeypatch.setattr(swift_graph, "_MAX_OCCURRENCES", 3)
    _reject(_diamond())


def test_depth_budget_stops_even_when_all_pins_match():
    pins = [_pin(f"Tool{i}", "a" * 40) for i in range(65)]
    children = []
    for pin in pins[:64]:
        children = [_node(pin, *children)]
    assert len(swift_graph.select(*_selection(pins[:64], _tree(*children)))["edges"]) == 64
    _reject(_selection(pins, _tree(_node(pins[-1], *children))))
