"""Exercise protected site exports and revalidate public graphs without the private inventory."""
from hashlib import sha256
import json

import pytest

from scripts import polyglot, snapshot_graph, wordpress_build as wp
from tests.test_ci import read, write
from tests.wordpress_fixtures import coordinate, prepare


def _inputs(tmp_path, case="transitive"):
    prepare(tmp_path, case)
    return tmp_path / "inventory" / "wordpress-inventory.json", tmp_path / "approval.json", tmp_path / "out"


def _saved(paths, *, raw=False, include_dev=True):
    path, receipt, _ = paths
    if raw:
        bom = polyglot.read_lock(path, include_dev=include_dev)
        metadata = bom.pop("depreach")
    else:
        selection = wp.Selection(*paths)
        bom, metadata, graph, calls = selection.scan()
        assert calls is None and graph.provider == "wordpress"
        metadata["wordpress_build"] = selection.build
        assert selection.build["build_sha256"] == sha256(receipt.read_bytes()).hexdigest()
        assert selection.build["inventory_sha256"] == sha256(path.read_bytes()).hexdigest()
    assert metadata["evidence"] == "resolution_export"
    saved = dict(metadata, manifest=path.name, update="not_requested", manifest_sha256=None,
                 inventory_reasons=metadata["reasons"], instances=len(bom["components"]))
    wp.validate_saved(saved, bom, include_dev)
    assert "private" not in json.dumps([saved, bom]) and "internal-build" not in json.dumps(bom)
    return saved, bom


@pytest.mark.parametrize("case", ["transitive", "diamond", "unrooted", "cycle", "hidden", "missing", "wrong_kind"])
def test_scopes_and_declared_edges_survive_saved_report_replay(tmp_path, case):
    paths = _inputs(tmp_path, case)
    saved, bom = _saved(paths)
    counts = saved["wordpress_counts"]
    assert counts["plugins"] == (4 if case == "diamond" else 3)
    assert counts["themes"] == counts["other"] == 2 and counts["inactive"] == 1
    assert saved["completeness"] == "partial" and "wordpress_runtime_unverified" in saved["inventory_reasons"]
    assert counts["missing"] == int(case in ("hidden", "missing", "wrong_kind"))
    assert counts["requirements"] == (4 if case in ("diamond", "cycle") else 3)
    assert counts["edges"] == counts["requirements"] - counts["missing"]
    assert counts["unrooted"] == (3 if case == "unrooted" else counts["missing"])
    assert ("wordpress_dependency_cycle" in saved["inventory_reasons"]) == (case == "cycle")
    components = {item["purl"]: item for item in bom["components"]}
    plugin, theme = (components[coordinate(kind)] for kind in ("plugin", "theme"))
    assert wp.details(plugin) == {"kind": "plugin", "status": "inactive", "root": False}
    assert wp.details(theme) == {"kind": "theme", "status": "parent", "root": False}
    graph = wp.Selection(*paths).scan()[2]
    assert len(graph.path(theme["bom-ref"])["steps"]) == 2
    path = graph.path(plugin["bom-ref"])
    if counts["unrooted"]:
        assert path["status"] == "unknown" and not path["steps"]
    else:
        assert len(path["steps"]) == 3
        root, gallery, _ = path["steps"]
        if case == "diamond":
            assert root["wordpress"]["status"] == "active"
            viewer = components[coordinate("plugin", "viewer")]
            assert gallery["alternate_parents"] == [viewer["bom-ref"]]
            assert wp.details(viewer)["status"] == "active-network"
        else:
            assert root["wordpress"]["status"] == "active-network"


@pytest.mark.parametrize("include_dev", [False, True])
def test_raw_snapshot_withholds_every_slug(tmp_path, include_dev):
    paths = _inputs(tmp_path)
    saved, bom = _saved(paths, raw=True, include_dev=include_dev)
    assert ("dev_scope_not_distinguishable" in saved["inventory_reasons"]) == (not include_dev)
    assert "wordpress_registry_unapproved" in saved["inventory_reasons"]
    assert saved["completeness"] == "unknown" and "wordpress_build" not in saved
    assert not bom["components"] and not bom["dependencies"]
    assert saved["wordpress_counts"] == dict(records=7, approved=0, other=7, plugins=0, themes=0, inactive=0,
                                             roots=0, requirements=0, edges=0, missing=0, unrooted=0)
    assert "viewer" not in json.dumps([saved, bom])


@pytest.mark.parametrize("slug", ["layout", "reader"])
def test_only_one_side_of_a_theme_relationship_is_approved(tmp_path, slug):
    paths = _inputs(tmp_path)
    receipt = read(paths[1])
    receipt["packages"] = [p for p in receipt["packages"] if p["kind"] == "theme" and p["slug"] == slug]
    write(paths[1], receipt)
    saved, bom = _saved(paths)
    counts = saved["wordpress_counts"]
    assert counts["themes"] == counts["approved"] == 1 and not counts["edges"]
    assert counts["missing"] == int(slug == "layout") and counts["unrooted"] == int(slug == "reader")
    assert bom["components"][0]["name"] == slug


@pytest.mark.parametrize("change", [
    {"schema": True}, {"schema": 1.0}, {"schema": 2}, {"inventory_sha256": "0" * 64},
    {"packages": []}, {"packages": None}, {"packages": True}, {"extra": []},
])
def test_receipt_must_be_exact_and_nonempty(tmp_path, change):
    paths = _inputs(tmp_path)
    write(paths[1], dict(read(paths[1]), **change))
    with pytest.raises(ValueError):
        wp.Selection(*paths)


@pytest.mark.parametrize("change", [
    {"origin": "http://wordpress.org/plugins/viewer/"}, {"origin": "https://wordpress.org/themes/viewer/"},
    {"origin": "https://wordpress.org/plugins/viewer"}, {"origin": "https://wordpress.org/plugins/VIEWER/"},
    {"origin": "https://wordpress.org/plugins/viewer/?a"}, {"origin": "https://other.invalid/plugins/viewer/"},
    {"origin": "https://wordpress.org@other.invalid/plugins/viewer/"}, {"origin": None},
    {"slug": "bad_slug"}, {"slug": "not-installed"}, {"version": "1.0.0"}, {"version": 1},
    {"kind": "theme"}, {"kind": []}, {"root": 1}, {"root": "true"}, {"root": None}, {"status": "active"},
])
def test_approval_entry_must_agree_before_projection(tmp_path, change):
    path, approval, _ = _inputs(tmp_path)
    receipt = read(approval)
    receipt["packages"][0].update(change)
    raw = path.read_bytes()
    inv = polyglot._Inventory("wordpress", True)
    with pytest.raises(ValueError):
        wp.project(inv, raw.decode(), raw, approval=(receipt, "0" * 64))
    assert not inv.components and not inv.edges


@pytest.mark.parametrize("case", ["duplicate", "version", "substitution", "wrong_file", "embedded", "output"])
def test_approval_substitution_and_location_guards(tmp_path, case):
    path, approval, output = _inputs(tmp_path)
    receipt = read(approval)
    if case == "duplicate":
        receipt["packages"].append(receipt["packages"][0])
    elif case == "version":
        doc = read(path)
        doc["extensions"][0]["version"] = receipt["packages"][0]["version"] = "untagged"
        receipt["inventory_sha256"] = sha256(write(path, doc).read_bytes()).hexdigest()
    elif case == "substitution":
        path.write_bytes(path.read_bytes() + b"\n")
    elif case == "wrong_file":
        path = write(path.with_name("inventory.json"), read(path))
    elif case == "embedded":
        approval = path.with_name("approval.json")
    else:
        approval = output / "approval.json"
    write(approval, receipt)
    with pytest.raises(ValueError):
        wp.Selection(path, approval, output)


@pytest.mark.parametrize("index", [0, 1])
def test_no_scan_after_an_input_changes(tmp_path, index):
    paths = _inputs(tmp_path)
    selection = wp.Selection(*paths)
    paths[index].write_bytes(paths[index].read_bytes() + b"\n")
    with pytest.raises(ValueError):
        selection.scan()


@pytest.mark.parametrize("case", [
    "schema", "receipt", "inventory", "selection", "missing_build", "dev", "manifest", "version", "instances",
    "completeness", "status", "kind", "property", "activation", "root", "missing", "declaration", "name",
    "registry", "duplicate", "order", "counts", "extra", "removed", "negative", "bool", "reasons", "self",
    "other_kind", "unknown", "root_links", "other_parent", "repeated", "edge_order", "edge_fields",
])
def test_rehashed_inconsistent_reports_are_rejected(tmp_path, case):
    saved, bom = _saved(_inputs(tmp_path))
    receipt = saved["wordpress_build"]
    counts = saved["wordpress_counts"]
    first, second, _, fourth, _ = bom["components"]
    edges = {row["ref"]: row for row in bom["dependencies"]}
    link = edges[first["bom-ref"]]
    if case == "schema":
        receipt["schema"] = True
    elif case == "receipt":
        receipt["build_sha256"] = "a" * 64
    elif case == "inventory":
        saved["input_sha256"] = receipt["inventory_sha256"] = "b" * 64
    elif case == "selection":
        receipt["selection_sha256"] = "a" * 64
    elif case == "missing_build":
        del saved["wordpress_build"]
    elif case == "manifest":
        saved["manifest"] = "other.json"
    elif case == "version":
        bom["version"] = True
    elif case == "instances":
        saved["instances"] += 1
    elif case == "completeness":
        saved["completeness"] = "complete"
    elif case == "status":
        first["properties"][1]["value"] = "parent"
    elif case == "kind":
        first["properties"][0]["value"] = "theme"
    elif case == "property":
        first["properties"][0]["name"] = "depreach:other"
    elif case == "activation":
        first["properties"][1]["value"] = "active-network"
    elif case == "root":
        first["properties"][2]["value"] = "true"
    elif case == "missing":
        first["properties"][3]["value"] = "01"
    elif case == "declaration":
        first["properties"][3]["value"] = "1"
        counts["requirements"] += 1
        counts["missing"] += 1
    elif case == "name":
        first["name"] = "other"
    elif case == "registry":
        first["purl"] = first["purl"].replace("wordpress.org", "other.invalid")
    elif case == "duplicate":
        second.update(first)
    elif case == "order":
        bom["components"].reverse()
    elif case == "counts":
        counts["other"] += 1
        counts["records"] += 1
    elif case == "extra":
        counts["other_kind"] = 0
    elif case == "removed":
        del counts["records"]
    elif case == "negative":
        counts["missing"] = -1
    elif case == "bool":
        counts["inactive"] = True
    elif case == "reasons":
        saved["inventory_reasons"] = []
    elif case == "self":
        link["dependsOn"] = [first["bom-ref"]]
    elif case == "other_kind":
        link["dependsOn"] = [fourth["bom-ref"]]
    elif case == "unknown":
        link["dependsOn"] = ["unknown"]
    elif case == "root_links":
        edges[polyglot._ROOT]["dependsOn"] = [first["bom-ref"]]
    elif case == "other_parent":
        link["ref"] = second["bom-ref"]
    elif case == "repeated":
        link["dependsOn"] *= 2
    elif case == "edge_order":
        bom["dependencies"].reverse()
    elif case == "edge_fields":
        link["extra"] = "value"
    saved["wordpress_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], counts, saved["inventory_reasons"], saved.get("wordpress_build"))
    with pytest.raises(ValueError):
        wp.validate_saved(saved, bom, include_dev=case != "dev")
