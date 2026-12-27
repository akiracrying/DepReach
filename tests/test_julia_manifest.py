"""Static authored Julia snapshots. No package or registry access."""
import json

import pytest

from scripts import julia_manifest as julia, polyglot


_GATEWAY = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
_CODEC = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
_PRIVATE = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
_URL = "https://github.com/JuliaRegistries/General.git"


def _fixture():
    packages = [
        {"name": "Gateway", "uuid": _GATEWAY, "version": "2.0.0", "git_tree_sha1": "1" * 40},
        {"name": "Codec_jll", "uuid": _CODEC, "version": "1.2.3+1", "git_tree_sha1": "2" * 40},
    ]
    doc = {"manifest_format": "2.0", "julia_version": "1.11.3", "project_hash": "e" * 40, "deps": {
        "Gateway": [{"uuid": _GATEWAY, "version": "2.0.0", "git-tree-sha1": "1" * 40, "deps": ["Codec_jll"]}],
        "Codec_jll": [{"uuid": _CODEC, "version": "1.2.3+1", "git-tree-sha1": "2" * 40, "pinned": True}],
    }}
    return doc, {"deps": {"Gateway": _GATEWAY}}, packages


def _scan(doc, project=None, packages=None):
    before = json.dumps([doc, project, packages])
    inv = polyglot._Inventory("julia", True)
    counts = julia.read_julia(inv, doc, project=project, packages=packages)
    assert before == json.dumps([doc, project, packages])
    assert counts["entries"] == counts["approved"] + counts["other"]
    assert len(inv.components) == counts["approved"]
    assert counts["edges"] + counts["roots"] == sum(map(len, inv.edges.values()))
    assert "julia_installation_unverified" in inv.reasons and inv.reasons <= julia.REASONS
    result = inv.export(before.encode())
    assert result["depreach"]["completeness"] == ("partial" if packages else "unknown")
    return result, counts


def _links(result):
    names = {node["bom-ref"]: node["name"] for node in result["components"]}
    names["depreach:root"] = "root"
    return {(names[e["ref"]], names[c]) for e in result["dependencies"] for c in e["dependsOn"]}


@pytest.mark.parametrize("version", ["2.0", "2.0.0", "2.1", "2.1.0"])
def test_pins_and_links_keep_exact_releases(version):
    doc, project, packages = _fixture()
    doc["manifest_format"] = version
    result, counts = _scan(doc, project, packages)
    assert counts == {"entries": 2, "approved": 2, "other": 0, "edges": 1, "missing_edges": 0,
                      "weak": 0, "extensions": 0, "roots": 1, "missing_roots": 0}
    assert result["depreach"]["reasons"] == ["julia_installation_unverified"]
    assert _links(result) == {("root", "Gateway"), ("Gateway", "Codec_jll")}
    assert [c["bom-ref"] for c in result["components"]] == ["depreach:julia:1", "depreach:julia:2"]
    assert [c["purl"] for c in result["components"]] == [
        f"pkg:julia/Codec_jll@1.2.3%2B1?uuid={_CODEC}", f"pkg:julia/Gateway@2.0.0?uuid={_GATEWAY}"]
    for node, pin in zip(result["components"], reversed(packages), strict=True):
        assert node["properties"] == [{"name": "depreach:git_tree_sha1", "value": pin["git_tree_sha1"]}]
    assert _scan(doc, project, packages[::-1])[0]["components"] == result["components"]


def _registered(doc):
    doc.update(manifest_format="2.1", julia_version="1.13.5",
               registries={"G": {"uuid": julia.GENERAL_UUID, "url": _URL}})
    doc["deps"]["Gateway"][0]["registries"] = "G"
    doc["deps"]["Codec_jll"][0]["registries"] = ["G"]


def test_no_approval_reports_only_aggregate_counts_even_with_registry_metadata():
    doc, _, _ = _fixture()
    _registered(doc)
    doc["deps"]["Private"] = [{"uuid": _PRIVATE, "path": "local-secret", "weakdeps": ["Gateway"],
                               "extensions": {"SecretExt": "Gateway"}}]
    result, counts = _scan(doc)
    assert result["components"] == result["dependencies"] == []
    assert counts == {"entries": 3, "approved": 0, "other": 3, "edges": 0, "missing_edges": 0,
                      "weak": 1, "extensions": 1, "roots": 0, "missing_roots": 0}
    assert "julia_registry_unapproved" in result["depreach"]["reasons"]
    assert not any(token in json.dumps(result) for token in ("Gateway", "Codec_jll", _PRIVATE, "local-secret"))


@pytest.mark.parametrize("url", [None, _URL, _URL[:-4]])
def test_general_reference_uses_registry_uuid_and_optional_url(url):
    doc, project, packages = _fixture()
    _registered(doc)
    general = doc["registries"]["G"]
    if url is None:
        del general["url"]
    else:
        general["url"] = url
    doc["registries"]["Other"] = {"uuid": _PRIVATE, "url": "https://private.invalid"}
    result, counts = _scan(doc, project, packages)
    assert counts["approved"] == 2 and counts["edges"] == 1
    assert "private.invalid" not in json.dumps(result)


@pytest.mark.parametrize("change", ["uuid", "url", "path", "absent", "missing", "extra", "type", "empty"])
def test_approval_cannot_override_a_conflicting_registry(change):
    doc, project, packages = _fixture()
    _registered(doc)
    general = doc["registries"]["G"]
    row = doc["deps"]["Gateway"][0]
    if change == "uuid":
        general["uuid"] = _PRIVATE
    elif change == "url":
        general["url"] = "https://private.invalid/JuliaRegistries/General.git"
    elif change == "path":
        general["path"] = "mirror"
    elif change == "absent":
        del row["registries"]
    else:
        row["registries"] = {"missing": "other", "extra": ["G", "Other"], "type": True, "empty": []}[change]
    with pytest.raises(ValueError):
        _scan(doc, project, packages)


@pytest.mark.parametrize("deps,linked", [(["Codec_jll"], False), ({"Codec_jll": _CODEC}, True),
                                         ({"Codec_jll": _PRIVATE}, False), ({"Codec_jll": _GATEWAY}, False),
                                         ({"codec_jll": _CODEC}, False)])
def test_disambiguate_by_name_and_uuid_even_when_other_entry_is_private(deps, linked):
    doc, project, packages = _fixture()
    doc["deps"]["Gateway"][0]["deps"] = deps
    doc["deps"]["Codec_jll"].insert(0, {"uuid": _PRIVATE, "version": "1.2.3+1", "path": "sensitive"})
    result, counts = _scan(doc, project, packages)
    assert counts["other"] == 1 and counts["edges"] == int(linked) and counts["missing_edges"] == int(not linked)
    assert ("julia_missing_dependency" in result["depreach"]["reasons"]) is (not linked)
    assert (("Gateway", "Codec_jll") in _links(result)) is linked
    assert _PRIVATE not in json.dumps(result) and "sensitive" not in json.dumps(result)


@pytest.mark.parametrize("roots", [{"Gateway": _PRIVATE}, {"gateway": _GATEWAY}, {"Missing": _PRIVATE}])
def test_unresolved_project_declaration_never_infers_a_root(roots):
    doc, project, packages = _fixture()
    project["deps"] = roots
    result, counts = _scan(doc, project, packages)
    assert counts["roots"] == 0 and counts["missing_roots"] == 1
    assert _links(result) == {("Gateway", "Codec_jll")}
    assert "julia_missing_root" in result["depreach"]["reasons"]


def test_unapproved_parent_cannot_bridge_two_approved_entries():
    doc, project, packages = _fixture()
    doc["deps"]["Gateway"][0]["deps"] = ["Hidden", "Missing"]
    doc["deps"]["Hidden"] = [{"uuid": _PRIVATE, "deps": ["Codec_jll"], "path": "private-path"}]
    result, counts = _scan(doc, project, packages)
    assert _links(result) == {("root", "Gateway")}
    assert counts["other"] == 1 and counts["missing_edges"] == 2
    assert "Hidden" not in json.dumps(result)


def test_project_intersection_weak_dependencies_extensions_and_test_targets_are_not_required():
    doc, project, packages = _fixture()
    row = doc["deps"]["Gateway"][0]
    del row["deps"]
    row.update(weakdeps={"Codec_jll": _CODEC, "Optional": _PRIVATE},
               extensions={"DemoExt": ["Codec_jll", "Optional"]})
    project.update(weakdeps={"Gateway": _GATEWAY}, extensions={"Other": "Gateway"},
                   extras={"Codec_jll": _CODEC}, targets={"test": ["Codec_jll"]})
    result, counts = _scan(doc, project, packages)
    assert counts["weak"] == 3 and counts["extensions"] == 2
    assert counts["missing_roots"] == counts["missing_edges"] == 0 and not _links(result)
    assert set(result["depreach"]["reasons"]) == {
        "julia_installation_unverified", "julia_weak_dependencies", "julia_extensions"}


@pytest.mark.parametrize("weak", [["Codec_jll"], {"Codec_jll": _CODEC}])
def test_pkg_retains_explicit_manifest_edges_even_for_overlapping_weak_declarations(weak):
    doc, project, packages = _fixture()
    doc["deps"]["Gateway"][0]["weakdeps"] = weak
    result, counts = _scan(doc, project, packages)
    assert counts["weak"] == 1 and counts["edges"] == 1
    assert _links(result) == {("root", "Gateway"), ("Gateway", "Codec_jll")}


def test_stdlib_and_unicode_path_dependencies_leave_an_explicit_gap():
    doc, project, packages = _fixture()
    doc["deps"]["Dates"] = [{"uuid": "ade2ca70-3891-5945-98fb-dc099432e06a", "version": "1.11.0"}]
    doc["deps"]["Δ"] = [{"uuid": _PRIVATE, "path": "../local"}]
    doc["deps"]["Gateway"][0]["deps"] = ["Dates", "Δ", "Codec_jll"]
    result, counts = _scan(doc, project, packages)
    assert counts["missing_edges"] == counts["other"] == 2
    assert counts["edges"] == 1 and counts["approved"] == 2
    assert "Δ" not in json.dumps(result, ensure_ascii=False)
    with pytest.raises(ValueError):
        _scan(doc, project, [*packages, dict(name="Dates", git_tree_sha1="e" * 40, **doc["deps"]["Dates"][0])])


@pytest.mark.parametrize("field", ["path", "repo-url", "repo-rev", "repo-subdir", "entryfile",
                                   "registry", "url", "source", "tree_hash", "version_alias"])
def test_source_override_on_approved_entry_is_rejected(field):
    doc, project, packages = _fixture()
    doc["deps"]["Codec_jll"][0][field] = "private"
    with pytest.raises(ValueError):
        _scan(doc, project, packages)


@pytest.mark.parametrize("fields", [{"uuid": _CODEC}, {"name": "Gateway"}, {"workspace": {"projects": ["test"]}},
                                   {"extras": {"Alias": _CODEC}, "sources": {"Alias": {"path": "checkout"}}},
                                   {"deps": {"Alias": _GATEWAY}, "sources": {"Alias": {"url": "private"}}},
                                   {"manifest": "other.toml"}, {"sources": {"Codec_jll": {"path": "checkout"}}}])
def test_project_override_is_rejected(fields):
    doc, project, packages = _fixture()
    project.update(fields)
    with pytest.raises(ValueError):
        _scan(doc, project, packages)


@pytest.mark.parametrize("damage", ["empty", "wrong_type", "uuid", "version", "name", "extra", "hash", "duplicate",
                                    "same_name", "missing_tree", "missing_version", "bad_hash", "malformed_version",
                                    "missing_project", "missing_packages"])
def test_reject_incomplete_or_contradictory_approvals(damage):
    doc, project, packages = _fixture()
    row = doc["deps"]["Codec_jll"][0]
    pin = packages[1]
    if damage == "empty":
        packages = []
    elif damage == "wrong_type":
        packages = True
    elif damage == "duplicate":
        packages[0] = pin
    elif damage == "same_name":
        doc["deps"]["Codec_jll"].append(dict(row, uuid=_PRIVATE))
        packages[0] = dict(pin, uuid=_PRIVATE)
    elif damage == "missing_tree":
        del row["git-tree-sha1"]
    elif damage == "missing_version":
        del row["version"]
    elif damage == "bad_hash":
        pin["git_tree_sha1"] = row["git-tree-sha1"] = "z" * 40
    elif damage == "malformed_version":
        pin["version"] = row["version"] = "1.2.x"
    elif damage == "missing_project":
        project = None
    elif damage == "missing_packages":
        packages = None
    else:
        pin["git_tree_sha1" if damage == "hash" else damage] = {
            "version": "1.2.3+2", "uuid": _PRIVATE, "name": "codec_jll", "extra": True, "hash": "1" * 40}[damage]
    with pytest.raises(ValueError):
        _scan(doc, project, packages)


@pytest.mark.parametrize("cycle", [["Gateway"], {"Codec_jll": _CODEC}])
def test_reject_cycles(cycle):
    doc, project, packages = _fixture()
    doc["deps"]["Codec_jll"][0]["deps"] = cycle
    with pytest.raises(ValueError):
        _scan(doc, project, packages)


@pytest.mark.parametrize("fields", [{"deps": []}, {"manifest_format": "1.0"}, {"manifest_format": "3.0"},
                                    {"julia_version": None}, {"julia_version": "bad"}, {"project_hash": "x"},
                                    {"deps": {"Gateway": [{"uuid": _CODEC}, {"uuid": _CODEC}]}},
                                    {"deps": {"Gateway": [{"uuid": _CODEC}], "Other": [{"uuid": _CODEC}]}}])
def test_reject_malformed_or_ambiguous_snapshot(fields):
    doc, _, _ = _fixture()
    doc.update(fields)
    with pytest.raises(ValueError):
        _scan(doc)


@pytest.mark.parametrize("fields", [{"deps": "Gateway"}, {"weakdeps": True}, {"deps": ["A", "A"]},
                                    {"deps": {"x": False}}, {"extensions": {"Ext": 1}}, {"uuid": "bad"},
                                    {"extensions": {"Ext": ["X"] * 50_001}},
                                    {"extensions": {str(i): "X" for i in range(10_001)}},
                                    {"weakdeps": [str(i) for i in range(50_001)]}])
def test_reject_malformed_declarations_and_excessive_mentions_even_without_approval(fields):
    doc, _, _ = _fixture()
    doc["deps"]["Gateway"][0].update(fields)
    with pytest.raises(ValueError):
        _scan(doc)


def test_limit_number_of_entries_and_root_declarations():
    doc, project, packages = _fixture()
    doc["deps"]["Codec_jll"] *= 10_001
    with pytest.raises(ValueError):
        _scan(doc)
    doc, project, packages = _fixture()
    project["deps"] = {f"P{i}": f"aaaaaaaa-aaaa-4aaa-8aaa-{i:012x}" for i in range(10_001)}
    with pytest.raises(ValueError):
        _scan(doc, project, packages)
