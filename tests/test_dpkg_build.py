"""Approval and report consistency checks for synthetic Debian status exports."""
from hashlib import sha256
import json

import pytest

from scripts import dpkg_build, polyglot, snapshot_graph
from tests.deb_fixtures import BINARY, PURL, prepare
from tests.test_ci import read, write


def _inputs(tmp_path, case="transitive"):
    prepare(tmp_path, case)
    return tmp_path / "inventory" / "dpkg-status", tmp_path / "approval.json", tmp_path / "out"


def _snapshot(tmp_path, case, include_dev=True):
    status, approval, out = _inputs(tmp_path, case)
    if case == "raw":
        raw = status.read_bytes()
        inv = polyglot._Inventory("dpkg", include_dev)
        bom, inventory, build = dpkg_build.project(inv, raw.decode(), raw)
    else:
        selected = dpkg_build.Selection(status, approval, out)
        bom, inventory, _, _ = selected.scan()
        build = selected.build
        assert build == dict(schema=1, distribution="debian", release="13",
                             status_sha256=sha256(status.read_bytes()).hexdigest(),
                             build_sha256=sha256(approval.read_bytes()).hexdigest())
    saved = dict(inventory, manifest="dpkg-status", update="not_requested", manifest_sha256=None,
                 inventory_reasons=inventory["reasons"], instances=len(bom["components"]))
    if build:
        saved["dpkg_build"] = build
    return saved, bom


@pytest.mark.parametrize("case", ["raw", "transitive", "held", "multiarch", "cycle", "excluded", "unrooted",
                                   "missing", "conflict", "alternative"])
def test_snapshot_replays_only_declared_roots_and_exact_instances(tmp_path, case):
    saved, bom = _snapshot(tmp_path, case)
    dpkg_build.validate_saved(saved, bom, True)
    counts = saved["dpkg_counts"]
    assert counts["records"] == counts["installed"] + 1
    assert "private" not in json.dumps([saved, bom])
    assert "tester@example.invalid" not in json.dumps(bom)
    if case == "raw":
        assert not bom["components"] and not bom["dependencies"]
    elif case == "multiarch":
        rows = [dpkg_build.details(row) for row in bom["components"] if row["purl"] == PURL]
        assert len(rows) == 3 and rows[0]["binary"] == "codec-data"
        assert rows[1:] == [dict(binary="libcodec1", architecture=arch, version=BINARY, root=False)
                            for arch in ("amd64", "i386")]
        assert counts["roots"] == 2 and counts["unrooted"] == 1
    elif case == "excluded":
        assert counts["requirements"] == counts["missing"] == counts["other"] == counts["unrooted"] == 1
        assert counts["edges"] == 0
    elif case == "cycle":
        assert counts["edges"] == 3 and not counts["unrooted"]
    elif case == "unrooted":
        assert counts["unrooted"] == counts["approved"] and not counts["roots"]
    elif case in ("missing", "conflict", "alternative"):
        assert counts["edges"] == counts["unrooted"] == 1
        assert counts["missing"] == int(case != "alternative")
        assert counts["ambiguous"] == int(case == "alternative")
    else:
        assert counts["edges"] == counts["requirements"] == 2 and not counts["unrooted"]


def test_dev_exclusion_only_allowed_for_raw_replay(tmp_path):
    saved, bom = _snapshot(tmp_path / "raw", "raw", include_dev=False)
    dpkg_build.validate_saved(saved, bom, False)
    assert "dev_scope_not_distinguishable" in saved["inventory_reasons"]
    saved, bom = _snapshot(tmp_path / "approved", "transitive")
    with pytest.raises(ValueError):
        dpkg_build.validate_saved(saved, bom, False)


@pytest.mark.parametrize("change", [
    {"schema": True}, {"distribution": "ubuntu"}, {"release": "trixie"}, {"release": 13},
    {"status_sha256": "0" * 64}, {"packages": []}, {"packages": None}, {"unexpected": True},
])
def test_bad_receipts_cannot_enable_projection(tmp_path, change):
    status, approval, out = _inputs(tmp_path)
    write(approval, dict(read(approval), **change))
    with pytest.raises(ValueError):
        dpkg_build.Selection(status, approval, out)


@pytest.mark.parametrize("change", [
    {"root": 1}, {"version": BINARY + "0"}, {"version": BINARY.replace("b1", "b01")},
    {"architecture": "i386"}, {"source_version": BINARY},
    {"source": "other"}, {"binary": "private-app"}, {"unexpected": []}, {"architecture": []},
])
def test_each_receipt_entry_must_agree_exactly_before_any_projection(tmp_path, change):
    status, approval, _ = _inputs(tmp_path)
    receipt = read(approval)
    receipt["packages"][-1].update(change)
    raw = status.read_bytes()
    inv = polyglot._Inventory("dpkg", include_dev=True)
    with pytest.raises(ValueError):
        dpkg_build.project(inv, raw.decode(), raw, approval=(receipt, "0" * 64))
    assert not inv.components and not inv.edges


def test_duplicate_approval_and_input_substitution_are_rejected(tmp_path):
    status, approval, out = _inputs(tmp_path)
    receipt = read(approval)
    receipt["packages"][1] = receipt["packages"][0]
    write(approval, receipt)
    with pytest.raises(ValueError):
        dpkg_build.Selection(status, approval, out)
    with pytest.raises(ValueError):
        dpkg_build.project(polyglot._Inventory("dpkg", True), "", status.read_bytes())


@pytest.mark.parametrize("index", [0, 1])
def test_reviewed_input_must_remain_unchanged(tmp_path, index):
    paths = _inputs(tmp_path)
    selection = dpkg_build.Selection(*paths)
    paths[index].write_bytes(paths[index].read_bytes() + b"\n")
    with pytest.raises(ValueError):
        selection.scan()


def test_receipt_must_be_external_to_inventory_and_report(tmp_path):
    status, approval, out = _inputs(tmp_path)
    out.mkdir()
    for folder in (status.parent, out):
        with pytest.raises(ValueError):
            dpkg_build.Selection(status, write(folder / "approval.json", read(approval)), out)


@pytest.mark.parametrize("case", [
    "source_arch", "release", "name", "duplicate", "order", "property", "root", "binding",
    "records", "unrooted", "groups", "edges", "other", "negative", "bool", "digest", "reasons",
    "extra", "removed", "self", "unknown", "wrong_root", "completeness",
])
def test_inconsistent_reports_fail_even_with_recomputed_graph_digest(tmp_path, case):
    saved, bom = _snapshot(tmp_path, "multiarch")
    counts = saved["dpkg_counts"]
    components, edges = bom["components"], bom["dependencies"]
    first, second, third = components[:3]
    if case == "source_arch":
        first["purl"] = first["purl"].replace("arch=source", "arch=all")
    elif case == "release":
        saved["dpkg_build"]["release"] = "12"
    elif case == "name":
        first["name"] = "other"
    elif case == "duplicate":
        third["properties"] = second["properties"]
    elif case == "order":
        second["properties"], third["properties"] = third["properties"], second["properties"]
    elif case == "property":
        first["properties"][0]["name"] = "depreach:source"
    elif case == "root":
        first["properties"][-1]["value"] = "false"
    elif case == "binding":
        saved["dpkg_build"]["status_sha256"] = "0" * 64
    elif case == "records":
        counts["records"] = counts["installed"] - 1
    elif case == "unrooted":
        counts["unrooted"] += 1
    elif case == "groups":
        counts["requirements"] = 0
    elif case == "edges":
        counts["edges"] -= 1
    elif case == "other":
        counts["other"] += 1
    elif case == "negative":
        counts["missing"] = -1
    elif case == "bool":
        counts["ambiguous"] = False
    elif case == "digest":
        saved["dpkg_build"]["build_sha256"] = "BAD"
    elif case == "reasons":
        saved["inventory_reasons"] = []
    elif case == "extra":
        saved["dpkg_build"]["extra"] = "private"
    elif case == "removed":
        del saved["dpkg_build"]
    elif case == "self":
        edges[0]["dependsOn"] = [edges[0]["ref"]]
    elif case == "unknown":
        edges[0]["dependsOn"] = ["depreach:dpkg:0"]
    elif case == "wrong_root":
        edges[-1]["dependsOn"] = [second["bom-ref"]]
    elif case == "completeness":
        saved["completeness"] = "complete"
    saved["dpkg_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], counts, saved["inventory_reasons"], saved.get("dpkg_build"))
    with pytest.raises(ValueError):
        dpkg_build.validate_saved(saved, bom, True)
