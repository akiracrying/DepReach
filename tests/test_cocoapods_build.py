"""Exercise CocoaPods origin, spec boundaries, exact links and saved reports."""
import hashlib
import json

import pytest

from scripts import cocoapods_build, polyglot, snapshot_graph


_REGISTRY = "https://cdn.cocoapods.org/"
_KIT = "pkg:cocoapods/ExampleKit@1.2.3"
_CORE = _KIT + "#Core"
_CODEC = "pkg:cocoapods/Codec@2.1#IO/UTF%2Bzip"
_LOCK = """PODS:
  - ExampleKit (1.2.3):
    - ExampleKit/Core (= 1.2.3)
  - ExampleKit/Core (1.2.3):
    - Codec/IO/UTF+zip (~> 2.0)
  - Codec/IO/UTF+zip (2.1)

DEPENDENCIES:
  - ExampleKit (~> 1.2)

SPEC REPOS:
  trunk:
    - Codec
    - ExampleKit

SPEC CHECKSUMS:
  ExampleKit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  Codec: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

PODFILE CHECKSUM: cccccccccccccccccccccccccccccccccccccccc

COCOAPODS: 1.17.0
"""


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _receipt(path, *packages):
    return {"schema": 1, "lock_sha256": _digest(path), "registry": _REGISTRY,
            "packages": [{"purl": p, "spec_sha1": ("b" if p == _CODEC else "a") * 40} for p in packages]}


def _write(path, receipt):
    path.write_text(json.dumps(receipt), encoding="utf-8")


@pytest.fixture
def paths(tmp_path):
    inventory = tmp_path / "inventory"
    inventory.mkdir()
    lock, receipt = inventory / "Podfile.lock", tmp_path / "approval.json"
    lock.write_bytes(_LOCK.encode())
    _write(receipt, _receipt(lock, _CORE, _CODEC, _KIT))
    return lock, receipt, tmp_path / "out"


def _saved(paths, *, raw=False, include_dev=True):
    path, receipt, _ = paths
    if raw:
        bom = polyglot.read_lock(path, include_dev=include_dev)
        inventory, build = bom.pop("depreach"), None
    else:
        selection = cocoapods_build.Selection(*paths)
        bom, inventory, _, _ = selection.scan()
        build = selection.build
        assert build == {"schema": 1, "registry": _REGISTRY, "lock_sha256": _digest(path),
                         "build_sha256": _digest(receipt)}
    assert inventory["evidence"] == "lockfile" and inventory["input_sha256"] == _digest(path)
    assert inventory["installed_tree_verified"] is inventory["source_artifacts_verified"] is False
    saved = {k: inventory[k] for k in ("input_sha256", "cocoapods_counts", "cocoapods_graph_sha256",
                                       "provider", "completeness")}
    saved.update(instances=len(bom["components"]), manifest="ios/" + path.name if raw else path.name,
                 manifest_sha256=None, update="not_requested", inventory_reasons=inventory["reasons"])
    if build:
        saved["cocoapods_build"] = build
    cocoapods_build.validate_saved(saved, bom, include_dev)
    return saved, bom


@pytest.mark.parametrize("include_dev", [True, False])
def test_raw_counts_and_unknown_coverage(paths, include_dev):
    saved, bom = _saved(paths, raw=True, include_dev=include_dev)
    assert saved["cocoapods_counts"] == dict(specs=3, approved=0, subspecs=2, external=0, roots=0,
                                             edges=0, missing=0, unverified=0)
    assert saved["completeness"] == "unknown" and "cocoapods_registry_unapproved" in saved["inventory_reasons"]
    assert ("dev_scope_not_distinguishable" in saved["inventory_reasons"]) == (not include_dev)
    assert not bom["components"] and not bom["dependencies"] and "ExampleKit" not in json.dumps([saved, bom])


def test_transitive_exact_subspec_path_and_selection_order(paths):
    saved, bom = _saved(paths)
    assert saved["cocoapods_counts"] == dict(specs=3, approved=3, subspecs=2, external=0, roots=1,
                                             edges=2, missing=0, unverified=0)
    assert saved["completeness"] == "partial" and saved["inventory_reasons"] == ["cocoapods_installation_unverified"]
    assert [row["purl"] for row in bom["components"]] == [_CODEC, _KIT, _CORE]
    codec, kit, core = bom["components"]
    assert cocoapods_build.details(core) == {"spec_sha1": "a" * 40, "root": False}
    assert cocoapods_build.details(kit) == {"spec_sha1": "a" * 40, "root": True}
    assert cocoapods_build.package(codec).subpath == "IO/UTF+zip"
    graph = cocoapods_build.Selection(*paths).scan()[2]
    assert [step["purl"] for step in graph.path(codec["bom-ref"])["steps"]] == [_KIT, _CORE, _CODEC]
    _write(paths[1], _receipt(paths[0], _CODEC, _KIT, _CORE))
    again, rebuilt = _saved(paths)
    assert rebuilt == bom and saved["cocoapods_graph_sha256"] != again["cocoapods_graph_sha256"]


@pytest.mark.parametrize("packages,roots,edges,missing", [
    ((_CORE, _CODEC), 0, 1, 1), ((_KIT, _CODEC), 1, 0, 1), ((_CODEC,), 0, 0, 1),
])
def test_excluded_root_or_bridge_never_becomes_a_path(paths, packages, roots, edges, missing):
    _write(paths[1], _receipt(paths[0], *packages))
    saved, bom = _saved(paths)
    counts = saved["cocoapods_counts"]
    assert (counts["roots"], counts["edges"], counts["missing"]) == (roots, edges, missing)
    assert {"cocoapods_dependency_unresolved", "cocoapods_unapproved_spec"} <= set(saved["inventory_reasons"])
    assert ("cocoapods_roots_unknown" in saved["inventory_reasons"]) == (not roots)
    graph = cocoapods_build.Selection(*paths).scan()[2]
    assert graph.path(bom["components"][0]["bom-ref"])["status"] == "unknown"


def test_implicit_subspec_ancestry_and_unlisted_references_are_not_edges(paths):
    lock, receipt, _ = paths
    lock.write_bytes(_LOCK.replace("ExampleKit/Core (= 1.2.3)", "Absent (~> 3.0)")
                     .replace("  - ExampleKit (~> 1.2)", "  - ExampleKit (~> 1.2)\n  - Absent").encode())
    _write(receipt, _receipt(lock, _CORE, _CODEC, _KIT))
    saved, bom = _saved(paths)
    counts = saved["cocoapods_counts"]
    assert counts["missing"] == 2 and counts["edges"] == counts["roots"] == 1
    graph = cocoapods_build.Selection(*paths).scan()[2]
    assert graph.path(bom["components"][0]["bom-ref"])["status"] == "unknown"
    assert graph.path(bom["components"][2]["bom-ref"])["status"] == "unknown"


def test_recorded_alternate_parent_survives_shortest_path_selection(paths):
    lock, receipt, _ = paths
    lock.write_bytes(_LOCK.replace("  - ExampleKit (~> 1.2)",
                                   "  - ExampleKit (~> 1.2)\n  - ExampleKit/Core").encode())
    _write(receipt, _receipt(lock, _CORE, _CODEC, _KIT))
    saved, bom = _saved(paths)
    assert saved["cocoapods_counts"]["roots"] == 2
    graph = cocoapods_build.Selection(*paths).scan()[2]
    codec, kit, core = bom["components"]
    route = graph.path(codec["bom-ref"])
    assert [step["purl"] for step in route["steps"]] == [_CORE, _CODEC]
    assert route["steps"][0]["alternate_parents"] == [kit["bom-ref"]]
    assert graph.path(core["bom-ref"])["cocoapods"] == {"spec_sha1": "a" * 40, "root": True}


def test_declarations_cannot_be_replaced_by_a_flat_list(paths):
    lock, receipt, _ = paths
    lock.write_bytes(_LOCK.replace("DEPENDENCIES:\n  - ExampleKit (~> 1.2)\n", "").encode())
    _write(receipt, _receipt(lock, _CORE, _CODEC, _KIT))
    saved, bom = _saved(paths)
    assert "cocoapods_roots_unknown" in saved["inventory_reasons"]
    graph = cocoapods_build.Selection(*paths).scan()[2]
    codec, _, _ = bom["components"]
    route = graph.path(codec["bom-ref"])
    assert route["status"] == "unknown" and not route["steps"]
    assert [parent["purl"] for parent in route["locked_parents"]] == [_CORE]


@pytest.mark.parametrize("change", [
    lambda text: text.replace("  trunk:", "  https://private.invalid/specs:"),
    lambda text: text.replace("SPEC REPOS:\n  trunk:\n    - Codec\n    - ExampleKit\n", ""),
    lambda text: text.replace("  Codec: " + "b" * 40 + "\n", ""),
])
def test_missing_or_private_registry_proof_is_ineligible(paths, change):
    lock, receipt, _ = paths
    lock.write_bytes(change(_LOCK).encode())
    _write(receipt, _receipt(lock, _CORE, _CODEC, _KIT))
    raw = _saved(paths, raw=True)
    assert "private.invalid" not in json.dumps(raw)
    with pytest.raises(ValueError):
        cocoapods_build.Selection(*paths)


def test_same_specs_from_local_source_are_never_public(paths):
    lock, receipt, _ = paths
    local = (_LOCK.replace("    - ExampleKit\n", "")
             .replace("  - ExampleKit (~> 1.2)", "  - ExampleKit (from `../secret`)")
             .replace("SPEC CHECKSUMS:", "EXTERNAL SOURCES:\n  ExampleKit:\n    :path: ../secret\n\nSPEC CHECKSUMS:"))
    lock.write_bytes(local.encode())
    _write(receipt, _receipt(lock, _CORE, _CODEC, _KIT))
    with pytest.raises(ValueError):
        cocoapods_build.Selection(*paths)
    _write(receipt, _receipt(lock, _CODEC))
    saved, bom = _saved(paths)
    counts = saved["cocoapods_counts"]
    assert counts["external"] == 2 and counts["missing"] == 1 and counts["approved"] == 1
    assert "secret" not in json.dumps([saved, bom]) and "ExampleKit" not in json.dumps([saved, bom])
    assert not bom["dependencies"]


@pytest.mark.parametrize("change", [
    lambda r: r.update(schema=True),
    lambda r: r.update(lock_sha256="0" * 64),
    lambda r: r.update(registry=_REGISTRY.rstrip("/")),
    lambda r: r.update(registry="https://private.invalid/"),
    lambda r: r.update(packages=[]),
    lambda r: r.update(extra=True),
    lambda r: r["packages"].append(r["packages"][0]),
    lambda r: r["packages"][0].update(spec_sha1="b" * 40),
    lambda r: r["packages"][0].update(spec_sha1="A" * 40),
    lambda r: r["packages"][0].update(spec_sha1=None),
    lambda r: r["packages"][0].update(spec_sha1="a" * 64),
    lambda r: r["packages"][0].update(extra=True),
    lambda r: r["packages"][0].update(purl=_CORE.replace("1.2.3", "1.2.3.0")),
    lambda r: r["packages"][0].update(purl=_CORE.replace("Core", "core")),
    lambda r: r["packages"][0].update(purl=_KIT + "#Other"),
    lambda r: r["packages"][0].update(purl="pkg:luarocks/example@1.0-1"),
    lambda r: r["packages"][1].update(purl=_CODEC.replace("%2B", "+")),
    lambda r: r["packages"][1].update(purl=_CODEC.split("#")[0]),
])
def test_bad_approvals_fail_before_scan(paths, change):
    lock, receipt, _ = paths
    data = _receipt(lock, _CORE, _CODEC)
    change(data)
    _write(receipt, data)
    with pytest.raises(ValueError):
        cocoapods_build.Selection(*paths)


@pytest.mark.parametrize("index", [0, 1])
def test_input_replacement_after_selection(paths, index):
    selected = cocoapods_build.Selection(*paths)
    paths[index].write_bytes(paths[index].read_bytes() + b"\n")
    with pytest.raises(ValueError):
        selected.scan()


def test_lock_hash_must_identify_the_parsed_text(paths):
    lock, receipt, _ = paths
    approval = (_receipt(lock, _CORE, _CODEC, _KIT), _digest(receipt))
    with pytest.raises(ValueError):
        cocoapods_build.project(polyglot._Inventory("cocoapods", True),
                                _LOCK.replace("trunk", "private"), lock.read_bytes(), approval=approval)


def test_saved_approval_requires_all_scopes_and_does_not_authorize_raw_reports(paths):
    saved, bom = _saved(paths)
    with pytest.raises(ValueError):
        cocoapods_build.validate_saved(saved, bom, False)
    raw, projection = _saved(paths, raw=True)
    raw.update(manifest="Podfile.lock", cocoapods_build=saved["cocoapods_build"])
    raw["cocoapods_graph_sha256"] = snapshot_graph.digest(
        projection, raw["input_sha256"], raw["cocoapods_counts"], raw["inventory_reasons"], raw["cocoapods_build"])
    with pytest.raises(ValueError):
        cocoapods_build.validate_saved(raw, projection, True)


@pytest.mark.parametrize("change", [
    lambda s, b: s.update(provider="purl"),
    lambda s, b: s.update(manifest="ios/Podfile.lock"),
    lambda s, b: s.update(instances=3.0),
    lambda s, b: s.update(completeness="complete"),
    lambda s, b: s.update(input_sha256="0" * 64),
    lambda s, b: s.update(inventory_reasons=[]),
    lambda s, b: s.pop("cocoapods_build"),
    lambda s, b: s["cocoapods_build"].update(schema=True),
    lambda s, b: s["cocoapods_build"].update(build_sha256="x" * 64),
    lambda s, b: s["cocoapods_build"].update(registry="https://private.invalid/"),
    lambda s, b: s["cocoapods_counts"].update(approved=1),
    lambda s, b: s["cocoapods_counts"].update(specs=1),
    lambda s, b: s["cocoapods_counts"].update(subspecs=1),
    lambda s, b: s["cocoapods_counts"].update(subspecs=3),
    lambda s, b: s["cocoapods_counts"].update(external=1, approved=3),
    lambda s, b: s["cocoapods_counts"].update(missing=True),
    lambda s, b: s["cocoapods_counts"].update(edges=1),
    lambda s, b: s["cocoapods_counts"].update(roots=0),
    lambda s, b: s["cocoapods_counts"].update(unverified=1),
    lambda s, b: b.update(version=True),
    lambda s, b: b["components"][0].update(version="1.0"),
    lambda s, b: b["components"][0].update(version="2-alpha", purl=_CODEC.replace("2.1", "2-alpha")),
    lambda s, b: b["components"][0].update(group="other"),
    lambda s, b: b["components"][0]["properties"].reverse(),
    lambda s, b: b["components"][0]["properties"][0].update(value="private"),
    lambda s, b: b["components"][2]["properties"][0].update(value="b" * 40),
    lambda s, b: b["components"][2].update(purl=_KIT),
    lambda s, b: b["components"][2].update(purl=_CORE.replace("1.2.3", "1.2.4"), version="1.2.4"),
    lambda s, b: b["components"][1]["properties"][1].update(value="false"),
    lambda s, b: b["components"][2]["properties"][1].update(value=True),
    lambda s, b: b["dependencies"][0].update(dependsOn=[b["components"][1]["bom-ref"]]),
    lambda s, b: b["dependencies"][1].update(dependsOn=["unknown"]),
    lambda s, b: b["dependencies"][2].update(dependsOn=[b["components"][0]["bom-ref"]]),
])
def test_saved_contradictions_rejected_even_with_recomputed_hash(paths, change):
    saved, bom = _saved(paths)
    change(saved, bom)
    saved["cocoapods_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], saved["cocoapods_counts"], saved["inventory_reasons"], saved.get("cocoapods_build"))
    with pytest.raises(ValueError):
        cocoapods_build.validate_saved(saved, bom, True)
