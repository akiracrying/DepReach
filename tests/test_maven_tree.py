"""Synthetic, already-exported dependency trees. Never invoke Maven or resolve a POM."""
import json
from copy import deepcopy

import pytest
from packageurl import PackageURL

from scripts import maven_tree, polyglot
from scripts.discovery import DependencyPaths
from scripts.osv import package_key


def _node(name, *children, **options):
    row = dict(groupId="org.example", artifactId=name, type="jar", classifier="",
               version="1.0", scope="compile", optional="false")
    if children:
        row["children"] = list(children)
    return {**row, **options}


def _tree(*children):
    return _node("private-application", *children, version="1.0-SNAPSHOT", scope="")


def _read(tmp_path, tree, *, include_dev=True):
    path = tmp_path / "maven-deps.json"
    path.write_text(json.dumps(tree), encoding="utf-8")
    return polyglot.read_lock(path, include_dev=include_dev)


def _paths(bom):
    graph = DependencyPaths(bom)
    return {c["bom-ref"]: [step["purl"] for step in graph.path(c["bom-ref"])["steps"]]
            for c in bom["components"]}


def test_carrier_is_not_a_package_and_shared_nodes_do_not_merge(tmp_path):
    left = _node("a", _node("shared", _node("only-a", scope="runtime")))
    right = _node("b", _node("shared", _node("only-b")))
    bom = _read(tmp_path, _tree(left, right))
    summary = bom["depreach"]
    assert summary["provider"] == "maven-tree" and summary["evidence"] == "resolution_export"
    assert summary["completeness"] == "partial"
    assert summary["reasons"] == ["maven_tree_coverage_not_verified"]
    assert summary["resolution_graph"] == dict(nodes=6, direct=2, transitive=4, disconnected=0, omitted_test=0)
    assert "private-application" not in json.dumps(bom)
    shared = [c["bom-ref"] for c in bom["components"] if c["name"] == "shared"]
    assert len(set(shared)) == len(shared) == 2
    paths = _paths(bom)
    assert paths == _paths(_read(tmp_path, _tree(right, left)))
    assert len(paths) == 6 and all(len(ref) <= 96 for ref in paths)
    for name in ("a", "b"):
        expected = [f"pkg:maven/org.example/{key}@1.0" for key in (name, "shared", "only-" + name)]
        assert expected in paths.values()
        assert expected[:2] in paths.values()


def test_versions_are_compared_per_group_type_and_classifier(tmp_path):
    tree = _tree(_node("demo"), _node("demo", groupId="net.other", version="9"),
                 _node("demo", classifier="linux-x86_64", version="1.0.Final"),
                 _node("demo", type="test-jar", classifier="tests", version="3.1"),
                 _node("demo", type="war", version="4.0-RC1"))
    bom = _read(tmp_path, tree)
    assert "maven_tree_version_conflict" not in bom["depreach"]["reasons"]
    assert "maven_variant_advisory_unverified" in bom["depreach"]["reasons"]
    assert {c["purl"] for c in bom["components"]} == {
        "pkg:maven/org.example/demo@1.0", "pkg:maven/net.other/demo@9",
        "pkg:maven/org.example/demo@1.0.Final?classifier=linux-x86_64",
        "pkg:maven/org.example/demo@3.1?classifier=tests&type=test-jar",
        "pkg:maven/org.example/demo@4.0-RC1?type=war",
    }
    for item in bom["components"]:
        identity = PackageURL.from_string(item["purl"])
        assert package_key(identity) == ("Maven", item["group"] + ":demo")
        assert polyglot._cdx_package(item) == identity


def test_conflicting_versions_are_observations_without_a_mediation_guess(tmp_path):
    nested = _node("bridge", _node("demo", version="2.0"))
    bom = _read(tmp_path, _tree(nested, _node("demo")))
    assert "maven_tree_version_conflict" in bom["depreach"]["reasons"]
    assert ["pkg:maven/org.example/demo@1.0"] in _paths(bom).values()
    assert ["pkg:maven/org.example/bridge@1.0", "pkg:maven/org.example/demo@2.0"] in _paths(bom).values()


def test_omitting_tests_prunes_the_entire_subtree_without_affecting_other_copies(tmp_path):
    tree = _tree(_node("tools", _node("demo", version="2.0"), _node("helper"), scope="test"),
                 _node("demo", optional=True), _node("api", optional="true", scope="provided"),
                 _node("loader", optional=False, scope="runtime"))
    full = _read(tmp_path, tree)
    assert full["depreach"]["resolution_graph"]["nodes"] == 6
    assert "maven_tree_version_conflict" in full["depreach"]["reasons"]
    prod = _read(tmp_path, tree, include_dev=False)
    assert prod["depreach"]["resolution_graph"] == dict(
        nodes=3, direct=3, transitive=0, disconnected=0, omitted_test=3)
    assert prod["depreach"]["reasons"] == ["maven_tree_coverage_not_verified"]
    assert _paths(prod).items() <= _paths(full).items()
    props = {row["name"]: {p["name"]: p["value"] for p in row["properties"]} for row in prod["components"]}
    assert props == {"demo": {"depreach:optional": "true", "depreach:scope": "compile"},
                     "api": {"depreach:optional": "true", "depreach:scope": "provided"},
                     "loader": {"depreach:optional": "false", "depreach:scope": "runtime"}}


@pytest.mark.parametrize("options,reason", [
    ({"version": version}, "maven_version_unresolved")
    for version in ("1.0-SNAPSHOT", "1.x", "RELEASE", "[1.0,2.0)", "${private-value}", "1.0+", "")
] + [
    ({"scope": "system"}, "maven_scope_unmodeled"),
    ({"scope": "unknown"}, "maven_scope_unmodeled"),
    ({"groupId": "file:///private-value"}, "maven_coordinate_unresolved"),
    ({"classifier": "../private-value"}, "maven_coordinate_unresolved"),
    ({"type": "x?private-value"}, "maven_coordinate_unresolved"),
])
def test_unmodeled_parent_breaks_only_its_path(tmp_path, options, reason):
    tree = _tree(_node("private-bridge", _node("child", _node("inner")), **options), _node("ok"))
    bom = _read(tmp_path, tree)
    assert "private" not in json.dumps(bom)
    assert reason in bom["depreach"]["reasons"]
    assert bom["depreach"]["resolution_graph"] == dict(
        nodes=3, direct=1, transitive=0, disconnected=2, omitted_test=0)
    child, inner, ok = (item["bom-ref"] for item in bom["components"])
    assert _paths(bom) == {child: [], inner: [], ok: ["pkg:maven/org.example/ok@1.0"]}
    assert {"ref": child, "dependsOn": [inner]} in bom["dependencies"]


def test_empty_children_cycles_and_repeated_siblings_are_not_guessed(tmp_path):
    tree = _tree({}, _node("demo", _node("demo", _node("leaf"))), _node("demo"))
    bom = _read(tmp_path, tree)
    assert {"maven_tree_incomplete", "maven_tree_cycle", "maven_tree_duplicate"} <= set(bom["depreach"]["reasons"])
    assert len(_paths(bom)) == 3
    assert bom["depreach"]["resolution_graph"] == dict(
        nodes=3, direct=2, transitive=0, disconnected=1, omitted_test=0)
    empty = _read(tmp_path, _tree())
    assert not empty["components"] and empty["depreach"]["completeness"] == "unknown"


@pytest.mark.parametrize("data", [
    {}, [], _node("not-a-root"), _tree(False), _tree(_node("x", children={})),
    _tree(_node("x", scope="test", children=[None])), _tree(_node("x", classifier=None)),
    _tree(_node("x", version=1)), _tree(_node("x", optional=1)), _tree(_node("x", optional="FALSE")),
    _tree(_node("x", optional=[])), _tree(_node("x", omittedForConflict="private-value")),
    _tree(_node("x", groupId="x" * 256)), _tree(_node("x", scope="private-value\n")),
    {k: v for k, v in _tree().items() if k != "groupId"},
])
def test_reject_malformed_or_verbose_input_before_exposing_any_rows(data):
    inv = polyglot._Inventory("maven-tree", False)
    with pytest.raises(ValueError, match="^Invalid Maven tree"):
        maven_tree.project(inv, data, polyglot._ROOT)
    assert not inv.components


def test_duplicate_nested_fields_are_rejected_by_reader(tmp_path):
    path = tmp_path / "maven-deps.json"
    text = json.dumps(_tree(_node("demo")))
    path.write_text(text.replace('"scope": "compile"', '"scope": "compile", "scope": "test"'), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        polyglot.read_lock(path, include_dev=False)


def test_node_and_depth_limits_cover_excluded_test_nodes(monkeypatch):
    monkeypatch.setattr(maven_tree, "_MAX_NODES", 3)
    monkeypatch.setattr(maven_tree, "_MAX_DEPTH", 2)
    inventory = polyglot._Inventory("maven-tree", False)
    for tree in (_tree(_node("valid"), _node("test", {}, {}, scope="test")),
                 _tree(_node("test", _node("inner", _node("deep")), scope="test"))):
        with pytest.raises(ValueError, match="limit exceeded"):
            maven_tree.project(inventory, tree, polyglot._ROOT)
        assert not inventory.components
    metrics = maven_tree.project(inventory, _tree(_node("direct", _node("inner")), _node("other")), polyglot._ROOT)
    assert metrics["nodes"] == 3 and metrics["transitive"] == 1


def _clean(bom):
    clean = deepcopy(bom)
    for row in clean["components"]:
        row.pop("properties", None)
    return clean


def test_context_uses_component_order_and_survives_repeat_without_unverified_properties(tmp_path):
    tree = _tree(_node("x", _node("demo"), _node("demo", optional=True), _node("demo")),
                 _node("y", _node("demo", scope="runtime")),
                 _node("missing", _node("orphan", _node("descendant")), version="1.0-SNAPSHOT"))
    original = _read(tmp_path, tree)
    expected = deepcopy(original)
    for row in expected["components"][-2:]:
        row.pop("properties")
    for row in original["components"]:
        row["properties"].append({"name": "unrelated", "value": "private-value"})
        row["properties"][0]["untrusted"] = "private-value"
    clean = _clean(original)
    assert maven_tree.retain_context(original, clean) == 2
    assert clean == expected and "private-value" not in json.dumps(clean)
    repeated = _clean(clean)
    assert maven_tree.retain_context(clean, repeated) == 2 and repeated == expected


@pytest.mark.parametrize("damage", [
    "scope", "optional", "duplicate_scope", "duplicate_optional", "absent", "partial", "wrong_type",
    "invalid_ref", "wrong_ref", "duplicate_ref", "ordinal", "wrong_parent", "multiple_parents", "cycle",
    "unknown_child", "child_is_root", "invalid_root", "depth", "purl", "foreign", "component_order",
])
def test_context_refuses_unbound_metadata_and_invalid_edges(tmp_path, monkeypatch, damage):
    original = _read(tmp_path, _tree(_node("bridge", _node("demo"), _node("demo")), _node("other")))
    bridge, first, second, other = original["components"]
    props = second["properties"]
    edges = {row["ref"]: row["dependsOn"] for row in original["dependencies"]}
    if damage in ("scope", "optional"):
        props[0 if damage == "scope" else 1]["value"] = "test" if damage == "scope" else "true"
    elif damage.startswith("duplicate_"):
        props.append(props[0 if damage == "duplicate_scope" else 1])
    elif damage == "absent":
        second.pop("properties")
    elif damage == "partial":
        props.pop()
    elif damage == "wrong_type":
        props[1]["value"] = False
    elif damage in ("invalid_ref", "wrong_ref", "duplicate_ref"):
        ref = {"invalid_ref": "bad-id", "wrong_ref": "depreach:maven-tree:" + "0" * 64,
               "duplicate_ref": first["bom-ref"]}[damage]
        children = edges[bridge["bom-ref"]]
        children[children.index(second["bom-ref"])] = ref
        second["bom-ref"] = ref
    elif damage == "ordinal":
        original["components"][1:3] = [second, first]
    elif damage in ("wrong_parent", "multiple_parents"):
        if damage == "wrong_parent":
            edges[bridge["bom-ref"]].remove(second["bom-ref"])
        edges[polyglot._ROOT].append(second["bom-ref"])
    elif damage == "cycle":
        edges[polyglot._ROOT].remove(bridge["bom-ref"])
        original["dependencies"].append({"ref": first["bom-ref"], "dependsOn": [bridge["bom-ref"]]})
    elif damage in ("unknown_child", "child_is_root"):
        edges[polyglot._ROOT].append("unknown" if damage == "unknown_child" else polyglot._ROOT)
    elif damage == "invalid_root":
        original["metadata"]["component"]["bom-ref"] = "other"
    elif damage == "depth":
        monkeypatch.setattr(maven_tree, "_MAX_DEPTH", 1)
    elif damage in ("purl", "foreign"):
        second["purl"] = other["purl"] if damage == "purl" else "pkg:pypi/demo@1.0"
    clean = _clean(original)
    if damage == "component_order":
        clean["components"].reverse()
    with pytest.raises(ValueError, match="Invalid Maven tree context"):
        maven_tree.retain_context(original, clean)
    assert all("properties" not in row for row in clean["components"])
