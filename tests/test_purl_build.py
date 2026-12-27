"""Verify exact public selection, instance isolation and saved graph consistency."""
import hashlib
import json

import pytest

from scripts import polyglot, purl_build, snapshot_graph
from tests.purl_fixtures import CODEC, KIT, LUA, REGISTRIES, approval, component, prepare, read, write


@pytest.fixture
def paths(tmp_path):
    prepare(tmp_path)
    return tmp_path / "inventory/purl-inventory.json", tmp_path / "approval.json", tmp_path / "out"


def _saved(paths, *, raw=False, include_dev=True):
    path, receipt, _ = paths
    if raw:
        bom = polyglot.read_lock(path, include_dev=include_dev)
        inventory = bom.pop("depreach")
        build = None
    else:
        selection = purl_build.Selection(*paths)
        bom, inventory, _, _ = selection.scan()
        build = selection.build
        assert build == {"schema": 1, "inventory_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                         "build_sha256": hashlib.sha256(receipt.read_bytes()).hexdigest()}
    assert inventory["evidence"] == "sbom"
    assert inventory["installed_tree_verified"] is inventory["source_artifacts_verified"] is False
    saved = {k: inventory[k] for k in ("input_sha256", "purl_counts", "purl_graph_sha256", "provider", "completeness")}
    saved.update(instances=len(bom["components"]), manifest="pkg/" + path.name if raw else path.name,
                 manifest_sha256=None, update="not_requested", inventory_reasons=inventory["reasons"])
    if build:
        saved["purl_build"] = build
    purl_build.validate_saved(saved, bom, include_dev)
    return saved, bom


@pytest.mark.parametrize("include_dev", [True, False])
def test_raw_inventory_discloses_counts_only(paths, include_dev):
    saved, bom = _saved(paths, raw=True, include_dev=include_dev)
    assert saved["purl_counts"] == dict(components=2, approved=0, roots=0, edges=0, missing=0, undeclared=0)
    assert saved["completeness"] == "unknown"
    assert "purl_registry_unapproved" in saved["inventory_reasons"]
    assert ("dev_scope_not_distinguishable" in saved["inventory_reasons"]) == (not include_dev)
    assert not bom["components"] and not bom["dependencies"] and "pkg:" not in json.dumps(bom)


def test_instance_isolation_and_stable_order(paths):
    path, receipt, _ = paths
    data = read(path)
    data.update(specVersion="1.6")
    data.pop("version")
    other, scoped = CODEC.replace("1.02", "1.03"), LUA.replace("/example", "/team/example")
    data["components"].extend([component("private-copy-Ω", CODEC), component("other", other),
                               component("tool", scoped)])
    data["dependencies"][0]["dependsOn"].append("tool")
    data["dependencies"].extend([{"ref": "tool", "dependsOn": ["other", "private-copy-Ω"]},
                                 {"ref": "private-copy-Ω", "dependsOn": []}, {"ref": "other", "dependsOn": []}])
    write(path, data)
    write(receipt, approval(path, data["components"]))
    saved, bom = _saved(paths)
    assert saved["purl_counts"] == dict(components=5, approved=5, roots=2, edges=3, undeclared=0, missing=0)
    assert saved["completeness"] == "partial" and saved["inventory_reasons"] == ["purl_installation_unverified"]
    assert "private-copy" not in json.dumps([saved, bom])
    paths_by_ref = purl_build.Selection(*paths).scan()[2]
    routes = {}
    for row in bom["components"]:
        props = purl_build.details(row)
        route = paths_by_ref.path(row["bom-ref"])
        routes[props["ref_sha256"]] = [step["purl"] for step in route["steps"]]
        if row["purl"] == scoped:
            assert row["group"] == "team" and row["name"] == "example"
            assert props["root"] and props["registry"] == REGISTRIES["luarocks"]
    for ref, route in (("codec", [KIT, CODEC]), ("private-copy-Ω", [scoped, CODEC]), ("other", [scoped, other])):
        assert routes[hashlib.sha256(ref.encode()).hexdigest()] == route
    data["components"].reverse()
    data["dependencies"].reverse()
    write(path, data)
    write(receipt, approval(path, data["components"]))
    assert _saved(paths)[1] == bom


def test_excluded_intermediate_and_missing_target_never_become_paths(paths):
    path, receipt, _ = paths
    data = read(path)
    data["components"].append({"type": "file", "name": "private-name", "bom-ref": "private-location"})
    data["dependencies"][0]["dependsOn"] = ["private-location", "not-supplied"]
    data["dependencies"].append({"ref": "private-location", "dependsOn": ["kit"]})
    write(path, data)
    write(receipt, approval(path, data["components"][:2]))
    saved, bom = _saved(paths)
    assert saved["purl_counts"] == dict(components=3, approved=2, roots=0, edges=1, missing=2, undeclared=0)
    assert {"purl_unapproved_component", "purl_roots_unknown",
            "purl_dependency_unresolved"} <= set(saved["inventory_reasons"])
    assert "private-" not in json.dumps([saved, bom])
    graph = purl_build.Selection(*paths).scan()[2]
    assert all(graph.path(item["bom-ref"])["status"] == "unknown" for item in bom["components"])
    assert graph.path(bom["components"][1]["bom-ref"])["locked_parents"][0]["purl"] == KIT


def test_absent_dependency_rows_are_not_empty_rows(paths):
    path, receipt, _ = paths
    data = read(path)
    data.pop("dependencies")
    write(path, data)
    write(receipt, approval(path, data["components"]))
    saved, bom = _saved(paths)
    assert saved["purl_counts"]["undeclared"] == 3 and not bom["dependencies"]
    assert {"purl_dependencies_undeclared", "purl_roots_unknown"} <= set(saved["inventory_reasons"])


@pytest.mark.parametrize("change", [
    lambda d: d.update(specVersion="1.4"),
    lambda d: d.update(version=True),
    lambda d: d.update(serialNumber="private"),
    lambda d: d["metadata"]["component"].update(type="library"),
    lambda d: d["components"][0].update({"bom-ref": "app"}),
    lambda d: d["components"][0].update({"bom-ref": "codec"}),
    lambda d: d["components"][0].update({"bom-ref": "kit\n"}),
    lambda d: d["components"][0].update(components=[]),
    lambda d: d["components"][0].update(name="other"),
    lambda d: d["components"][0].update(type="file"),
    lambda d: d["components"][1].update(version="1.2"),
    lambda d: d["components"][1].update(group="DEMO"),
    lambda d: d["components"][1].pop("purl"),
    lambda d: d["dependencies"][0].update(ref="unknown"),
    lambda d: d["dependencies"][0].update(ref="kit"),
    lambda d: d["dependencies"][0].update(dependsOn=["kit", "kit"]),
    lambda d: d["dependencies"][1].update(dependsOn=["kit"]),
    lambda d: d["dependencies"][1].update(dependsOn=["app"]),
    lambda d: d["dependencies"][1].update(dependsOn=["codec"]),
    lambda d: d["dependencies"][1].update(dependsOn=[{}]),
    lambda d: d["dependencies"][1].update(provides=["kit"]),
])
def test_invalid_document_with_matching_hash(paths, change):
    path, receipt, _ = paths
    data = read(path)
    change(data)
    write(path, data)
    write(receipt, {**read(receipt), "inventory_sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    with pytest.raises(ValueError):
        purl_build.Selection(*paths)


@pytest.mark.parametrize("change", [
    lambda d: d.update(schema=True),
    lambda d: d.update(inventory_sha256="0" * 64),
    lambda d: d.update(packages=[]),
    lambda d: d["packages"][1].update(ref="absent"),
    lambda d: d["packages"].__setitem__(1, d["packages"][0]),
    lambda d: d["packages"][1].update(registry=REGISTRIES["luarocks"]),
    lambda d: d["packages"][0].update(registry="https://cdn.cocoapods.org"),
    lambda d: d["packages"][0].update(purl=KIT.split("#")[0]),
    lambda d: d["packages"][1].update(purl=CODEC.replace("DEMO", "OTHER")),
    lambda d: d["packages"][1].update(version="1.02"),
])
def test_reject_approval_mismatch(paths, change):
    receipt = paths[1]
    data = read(receipt)
    change(data)
    write(receipt, data)
    with pytest.raises(ValueError):
        purl_build.Selection(*paths)


@pytest.mark.parametrize("purl", ["pkg:luarocks/team/example@1.0-1", "pkg:luarocks/example@1.0",
                                  "pkg:cpan/Example-Codec@1.02", "pkg:cocoapods/ExampleKit@latest"])
def test_matching_receipt_does_not_authorize_ambiguous_identity(paths, purl):
    path, receipt, _ = paths
    data = read(path)
    data["components"][0] = component("kit", purl)
    data["components"][0].pop("group", None)
    write(path, data)
    write(receipt, approval(path, data["components"]))
    with pytest.raises(ValueError):
        purl_build.Selection(*paths)


@pytest.mark.parametrize("index", [0, 1])
def test_duplicate_keys_and_changed_inputs_rejected(paths, index):
    selection = purl_build.Selection(*paths)
    path = paths[index]
    field = "version" if not index else "schema"
    path.write_text('{"' + field + '":1,' + path.read_text(encoding="utf-8")[1:], encoding="utf-8")
    with pytest.raises(ValueError):
        selection.scan()
    with pytest.raises(ValueError):
        if index:
            purl_build.Selection(*paths)
        else:
            polyglot.read_lock(path)


def test_count_budgets_are_applied_before_selection(paths):
    path = paths[0]
    data = read(path)
    data["dependencies"][0]["dependsOn"] = [str(n) for n in range(50_000)]
    write(path, data)
    with pytest.raises(ValueError):
        polyglot.read_lock(path)
    data["dependencies"] = []
    data["components"] = [{"type": "file", "name": "file", "bom-ref": str(n)} for n in range(10_001)]
    write(path, data)
    with pytest.raises(ValueError):
        polyglot.read_lock(path)


def test_project_binds_parsed_text_to_the_approved_bytes(paths):
    path, receipt, _ = paths
    raw = path.read_bytes()
    altered = read(path)
    altered["dependencies"][0]["dependsOn"] = ["codec"]
    with pytest.raises(ValueError):
        purl_build.project(polyglot._Inventory("purl", True), json.dumps(altered), raw,
                           approval=(read(receipt), hashlib.sha256(receipt.read_bytes()).hexdigest()))


def test_saved_counts_cannot_exceed_declared_rows_or_edge_budget(paths):
    saved, bom = _saved(paths)
    counts = saved["purl_counts"]
    for missing, undeclared in [(50_000, 0), (0, 2)]:
        counts.update(missing=missing, undeclared=undeclared)
        saved["inventory_reasons"] = sorted(purl_build._reasons(counts))
        saved["purl_graph_sha256"] = snapshot_graph.digest(
            bom, saved["input_sha256"], counts, saved["inventory_reasons"], saved["purl_build"])
        with pytest.raises(ValueError):
            purl_build.validate_saved(saved, bom, True)


@pytest.mark.parametrize("change", [
    lambda s, b: s.update(provider="cyclonedx"),
    lambda s, b: s.update(manifest="member/purl-inventory.json"),
    lambda s, b: s.update(instances=2.0),
    lambda s, b: s.update(completeness="complete"),
    lambda s, b: s.update(input_sha256="0" * 64),
    lambda s, b: s.update(inventory_reasons=[]),
    lambda s, b: s.pop("purl_build"),
    lambda s, b: s["purl_build"].update(schema=True),
    lambda s, b: s["purl_build"].update(build_sha256="x" * 64),
    lambda s, b: s["purl_counts"].update(approved=1),
    lambda s, b: s["purl_counts"].update(components=1),
    lambda s, b: s["purl_counts"].update(missing=True),
    lambda s, b: s["purl_counts"].update(edges=2),
    lambda s, b: s["purl_counts"].update(roots=0),
    lambda s, b: s["purl_counts"].update(undeclared=-1),
    lambda s, b: b.update(version=True),
    lambda s, b: b["components"][0].update(version="1.0"),
    lambda s, b: b["components"][0].update(group="other"),
    lambda s, b: b["components"][0]["properties"].reverse(),
    lambda s, b: b["components"][0]["properties"][0].update(b["components"][1]["properties"][0]),
    lambda s, b: b["components"][0]["properties"][1].update(value=REGISTRIES["cpan"]),
    lambda s, b: b["components"][0]["properties"][2].update(value="false"),
    lambda s, b: b["dependencies"][1].update(dependsOn=[b["components"][1]["bom-ref"]]),
    lambda s, b: b["dependencies"][0].update(dependsOn=["unknown"]),
])
def test_saved_contradictions_rejected_even_with_recomputed_hash(paths, change):
    saved, bom = _saved(paths)
    change(saved, bom)
    saved["purl_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], saved["purl_counts"], saved["inventory_reasons"], saved.get("purl_build"))
    with pytest.raises(ValueError):
        purl_build.validate_saved(saved, bom, True)
