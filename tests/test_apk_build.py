"""Verify Alpine receipt binding and structural validation on report replay."""
from hashlib import sha256
import json

import pytest

from scripts import apk_build, polyglot, snapshot_graph
from tests.apk_fixtures import PURL, VERSION, prepare
from tests.test_ci import read, write


def _inputs(tmp_path, case="transitive"):
    prepare(tmp_path, case)
    return tmp_path / "inventory" / "apk-installed", tmp_path / "approval.json", tmp_path / "out"


def _snapshot(tmp_path, case, include_dev=True):
    installed, approval, out = _inputs(tmp_path, case)
    if case == "raw":
        raw = installed.read_bytes()
        inv = polyglot._Inventory("apk", include_dev)
        bom, inventory, build = apk_build.project(inv, raw.decode(), raw)
    else:
        selected = apk_build.Selection(installed, approval, out)
        bom, inventory, _, _ = selected.scan()
        build = selected.build
        assert build == dict(schema=1, distribution="alpine", release="3.24",
                             installed_sha256=sha256(installed.read_bytes()).hexdigest(),
                             build_sha256=sha256(approval.read_bytes()).hexdigest())
    saved = dict(inventory, manifest="apk-installed", update="not_requested", manifest_sha256=None,
                 inventory_reasons=inventory["reasons"], instances=len(bom["components"]))
    if build:
        saved["apk_build"] = build
    return saved, bom


@pytest.mark.parametrize("case", ["raw", "transitive", "siblings", "cycle", "excluded", "unrooted", "negative",
                                  "missing", "conflict", "virtual", "fuzzy", "collision"])
def test_snapshot_replays_only_declared_roots_and_exact_instances(tmp_path, case):
    saved, bom = _snapshot(tmp_path, case)
    apk_build.validate_saved(saved, bom, True)
    counts = saved["apk_counts"]
    assert counts["records"] == counts["approved"] + counts["other"]
    assert "private" not in json.dumps([saved, bom]).lower() and "example.invalid" not in json.dumps(bom)
    assert "apk_resolution_unverified" in saved["inventory_reasons"]
    if case == "raw":
        assert not bom["components"] and not bom["dependencies"]
        assert counts["records"] == counts["other"] == 4 and counts["requirements"] == 0
    elif case == "siblings":
        rows = [apk_build.details(row) for row in bom["components"] if row["purl"] == PURL]
        assert rows == [dict(binary="codec-data", architecture="noarch", version=VERSION, root=True),
                        dict(binary="codec-doc", architecture="noarch", version=VERSION, root=False),
                        dict(binary="codec-libs", architecture="x86_64", version=VERSION, root=False)]
        assert counts["roots"] == 2 and counts["unrooted"] == 1
    elif case == "excluded":
        assert counts["requirements"] == counts["missing"] == counts["unrooted"] == 1
        assert counts["edges"] == 0 and counts["other"] == 2
    elif case == "cycle":
        assert counts["edges"] == 3 and not counts["unrooted"]
    elif case == "unrooted":
        assert counts["unrooted"] == counts["approved"] and not counts["roots"]
    elif case == "negative":
        assert counts["requirements"] == counts["edges"] == counts["unrooted"] == 1
        assert not counts["missing"] and not counts["ambiguous"]
    elif case in ("missing", "conflict", "virtual", "fuzzy", "collision"):
        assert counts["edges"] == counts["unrooted"] == 1
        assert counts["missing"] == int(case in ("missing", "conflict"))
        assert counts["ambiguous"] == int(case in ("virtual", "fuzzy", "collision"))
    else:
        assert counts["edges"] == counts["requirements"] == 2 and not counts["unrooted"]


def test_dev_exclusion_only_allowed_for_raw_replay(tmp_path):
    saved, bom = _snapshot(tmp_path / "raw", "raw", include_dev=False)
    apk_build.validate_saved(saved, bom, False)
    assert "dev_scope_not_distinguishable" in saved["inventory_reasons"]
    saved, bom = _snapshot(tmp_path / "approved", "transitive")
    with pytest.raises(ValueError):
        apk_build.validate_saved(saved, bom, False)


@pytest.mark.parametrize("change", [
    {"schema": True}, {"distribution": "other"}, {"release": "v3.24"}, {"release": "3.024"}, {"release": 3},
    {"installed_sha256": "0" * 64}, {"packages": []}, {"packages": None}, {"unexpected": True},
])
def test_bad_receipts_cannot_enable_projection(tmp_path, change):
    installed, approval, out = _inputs(tmp_path)
    write(approval, dict(read(approval), **change))
    with pytest.raises(ValueError):
        apk_build.Selection(installed, approval, out)


@pytest.mark.parametrize("change", [
    {"root": 1}, {"version": VERSION + "0"}, {"version": VERSION.replace("-r2", "-r02")},
    {"architecture": "noarch"}, {"origin": "other"}, {"origin": None}, {"binary": "private-app"},
    {"unexpected": []}, {"architecture": []}, {"binary": {}},
])
def test_each_receipt_entry_must_agree_exactly_before_any_projection(tmp_path, change):
    installed, approval, _ = _inputs(tmp_path)
    receipt = read(approval)
    receipt["packages"][-1].update(change)
    raw = installed.read_bytes()
    inv = polyglot._Inventory("apk", include_dev=True)
    with pytest.raises(ValueError):
        apk_build.project(inv, raw.decode(), raw, approval=(receipt, "0" * 64))
    assert not inv.components and not inv.edges


def test_duplicate_approval_and_input_substitution_are_rejected(tmp_path):
    installed, approval, out = _inputs(tmp_path)
    receipt = read(approval)
    receipt["packages"][1] = receipt["packages"][0]
    write(approval, receipt)
    with pytest.raises(ValueError):
        apk_build.Selection(installed, approval, out)
    with pytest.raises(ValueError):
        apk_build.project(polyglot._Inventory("apk", True), "", installed.read_bytes())


@pytest.mark.parametrize("index", [0, 1])
def test_reviewed_input_must_remain_unchanged(tmp_path, index):
    paths = _inputs(tmp_path)
    selection = apk_build.Selection(*paths)
    paths[index].write_bytes(paths[index].read_bytes() + b"\n")
    with pytest.raises(ValueError):
        selection.scan()


def test_receipt_must_be_external_to_inventory_and_report(tmp_path):
    installed, approval, out = _inputs(tmp_path)
    out.mkdir()
    for folder in (installed.parent, out):
        with pytest.raises(ValueError):
            apk_build.Selection(installed, write(folder / "approval.json", read(approval)), out)


@pytest.mark.parametrize("case", [
    "source_arch", "release", "name", "duplicate", "order", "property", "root", "binding",
    "records", "unrooted", "groups", "edges", "other", "negative", "bool", "digest", "reasons",
    "extra", "removed", "self", "unknown", "wrong_root", "completeness", "mixed", "version", "manifest",
])
def test_inconsistent_reports_fail_even_with_recomputed_graph_digest(tmp_path, case):
    saved, bom = _snapshot(tmp_path, "siblings")
    counts = saved["apk_counts"]
    components, edges = bom["components"], bom["dependencies"]
    first, second, third = components[:3]
    if case == "source_arch":
        first["purl"] = first["purl"].replace("arch=source", "arch=noarch")
    elif case == "release":
        saved["apk_build"]["release"] = "3.23"
    elif case == "name":
        first["name"] = "other"
    elif case == "duplicate":
        third["properties"][0] = second["properties"][0]
    elif case == "order":
        second["properties"], third["properties"] = third["properties"], second["properties"]
    elif case == "property":
        first["properties"][0]["name"] = "depreach:origin"
    elif case == "root":
        first["properties"][-1]["value"] = "false"
    elif case == "binding":
        saved["apk_build"]["installed_sha256"] = "0" * 64
    elif case == "records":
        counts["records"] = counts["approved"] - 1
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
        saved["apk_build"]["build_sha256"] = "BAD"
    elif case == "reasons":
        saved["inventory_reasons"] = []
    elif case == "extra":
        saved["apk_build"]["extra"] = "private"
    elif case == "removed":
        del saved["apk_build"]
    elif case == "self":
        edges[0]["dependsOn"] = [edges[0]["ref"]]
    elif case == "unknown":
        edges[0]["dependsOn"] = ["depreach:apk:0"]
    elif case == "wrong_root":
        edges[-1]["dependsOn"] = [second["bom-ref"]]
    elif case == "completeness":
        saved["completeness"] = "complete"
    elif case == "mixed":
        first["properties"][1]["value"] = "aarch64"
    elif case == "version":
        first["version"] = "1.2.3-r0"
    elif case == "manifest":
        saved["manifest"] = "other/apk-installed"
    saved["apk_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], counts, saved["inventory_reasons"], saved.get("apk_build"))
    with pytest.raises(ValueError):
        apk_build.validate_saved(saved, bom, True)
