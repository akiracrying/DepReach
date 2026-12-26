"""Check saved SwiftPM edges and SIL witnesses before anonymous review."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from scripts import ci, shadow_swift
from scripts.shadow_candidates import collect
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_ci_swift_calls import _APP, _HELPER, _TARGET, _definition, _prepare, _replace, _source
from tests.test_fleet import offline
from tests.test_shadow_candidates import _rewrite
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")


def _save(argv):
    assert ci.main(argv) == 1
    return Path(argv[-1])


def _reject(run, summary, rows):
    write(run / "summary.json", summary)
    _rewrite(run, rows)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect(run, 1)


@pytest.mark.parametrize("mode,omitted", [
    ("transitive", {}), ("unused", {"unconfirmed_target": 1}),
    ("unresolved", {"unconfirmed_target": 1}), ("other", {"unreviewed_finding": 1}),
])
def test_saved_swift_paths_preserve_exit_and_omit_non_witnesses(tmp_path, mode, omitted):
    run = _save(_prepare(tmp_path, mode=mode))
    (tmp_path / "review.json").write_bytes(b"unavailable")
    code, candidates, skipped = collect(run, 2)
    assert code == 1 and skipped == omitted
    if mode == "transitive":
        candidate, = candidates
        assert candidate["features"] == {"language": "swift", "path_status": "witnessed", "depth": 3,
                                         "test_status": "absent", "duplicates": False, "gaps": True}
        assert all(secret not in json.dumps(candidate) for secret in
                   ("Gateway", "ExampleKit", _TARGET, "pkg:", "TEST-SwiftURL", "private_source_marker"))
    else:
        assert not candidates


@pytest.mark.parametrize("change", [
    "schema", "lock", "receipt", "manifest", "scope", "extra", "type", "owner", "revision", "entry_hash",
    "alias", "symbol", "entry_port", "wrong_package", "main_in_dependency", "same_digest", "wrong_module",
    "short", "last_site", "site_before_apply", "line", "call_bool", "line_bool", "duplicate", "count", "modules",
    "unseen", "unmatched", "node_limit", "unknown_gap", "version", "link", "missing_edge", "cycle", "orphan",
    "root_target", "order", "repeated", "zero", "step_field", "path_field", "disconnected", "node_order",
])
def test_rehashed_report_requires_coherent_proof(tmp_path, change):
    run = _save(_prepare(tmp_path))
    summary = read(run / "summary.json")
    project, = summary["projects"]
    stats, build = project["swift_calls"], project["swift_build"]
    edges, packages = build["edges"], build["packages"]
    rows = read(run / "findings.json")
    row, = rows
    path = row["swift_build_evidence"]
    data = row["swift_call_evidence"]
    witness, = data["witnesses"]
    entry, middle, leaf = witness["steps"]
    if change == "schema":
        build["schema"] = True
    elif change == "lock":
        build["lock_sha256"] = "0" * 64
    elif change == "receipt":
        stats["swift_build_sha256"] = "1" * 64
    elif change == "manifest":
        build["manifest_sha256"] = "0"
    elif change == "scope":
        project["inventory_reasons"] = ["pub_transitive_paths_unknown"]
    elif change == "extra":
        build["extra"] = "untrusted"
    elif change == "type":
        stats["targets"] = True
    elif change == "owner":
        stats["entry_sha256"] = leaf["sha256"]
    elif change == "revision":
        witness["revision"] = "b" * 40
    elif change == "entry_hash":
        entry["sha256"] = "3" * 64
    elif change == "alias":
        leaf.update(module="app", symbol="$s3app6encodeyyF")
    elif change == "symbol":
        leaf["symbol"] = _HELPER
    elif change == "entry_port":
        entry["purl"] = middle["purl"]
    elif change == "wrong_package":
        leaf["purl"] = middle["purl"]
    elif change == "main_in_dependency":
        middle["symbol"] = "main"
    elif change == "same_digest":
        leaf["sha256"] = middle["sha256"]
    elif change == "wrong_module":
        leaf["module"] = "ExampleKit"
    elif change == "short":
        del witness["steps"][1]
    elif change == "last_site":
        leaf["call_line"] = 20
    elif change == "site_before_apply":
        middle["call_line"] = middle["line"] + 1
    elif change == "line":
        leaf["line"] = 500_001
    elif change == "call_bool":
        entry["call_line"] = True
    elif change == "line_bool":
        middle["line"] = True
    elif change == "duplicate":
        stats["targets"] = 2
        data["witnesses"].append(deepcopy(witness))
    elif change == "count":
        stats["functions"] = 2
    elif change == "modules":
        stats["modules"] = 2
    elif change == "unseen":
        stats["modules"] = 5
    elif change == "unmatched":
        stats["unmatched_reviews"] = 1
    elif change in {"node_limit", "unknown_gap"}:
        data["reasons"] = stats["reasons"] = ["call_node_limit" if change == "node_limit" else "new_gap"]
        stats["status"] = "incomplete"
    elif change == "version":
        packages[-1]["purl"] = packages[-1]["purl"].replace("2.0.0", "1.0.0")
    elif change == "link":
        path["steps"][0] = packages[-1]
    elif change == "missing_edge":
        # A true package path through Adapter does not authorize the Gateway hop.
        edges.remove({"from": packages[1]["ref"], "to": packages[0]["ref"]})
        path["steps"][0] = packages[-1]
    elif change == "cycle":
        edges.insert(2, {"from": packages[0]["ref"], "to": packages[2]["ref"]})
    elif change == "orphan":
        del edges[1]
    elif change == "root_target":
        edges[-1]["to"] = "depreach:root"
    elif change == "order":
        edges.reverse()
    elif change == "repeated":
        edges.append(edges[-1])
    elif change == "zero":
        packages[-1]["revision"] = "0" * 40
    elif change == "step_field":
        leaf["source"] = "private"
    elif change == "path_field":
        path["steps"][0]["source"] = "private"
    elif change == "disconnected":
        middle["purl"] = leaf["purl"]
    elif change == "node_order":
        packages.reverse()
    _reject(run, summary, rows)


@pytest.mark.parametrize("field", ["name", "properties", "dependencies"])
def test_swift_lock_projection_is_independent_of_build_graph(tmp_path, field):
    run = _save(_prepare(tmp_path))

    def change(bom):
        node = bom["components"][0]
        if field == "dependencies":
            bom["dependencies"].append({"ref": "depreach:root", "dependsOn": [node["bom-ref"]]})
        elif field == "properties":
            node["properties"][0]["value"] = "private"
        else:
            node["name"] = "Other"

    rewrite_bom(run, change)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect(run, 2)


@pytest.mark.parametrize("change", ["entry", "predecessor", "declaration", "module", "site", "overlap"])
def test_one_predecessor_tree_per_run_even_for_omitted_witnesses(tmp_path, change):
    argv = _prepare(tmp_path)
    second = "$s8CodecKit4nextyyF"
    _replace(tmp_path, "Gateway", _definition(_HELPER, _TARGET, second))
    _replace(tmp_path, "CodecKit", _definition(_TARGET), _definition(second))
    catalog = read(tmp_path / "review.json")
    catalog["targets"].append(dict(catalog["targets"][0], symbol=second))
    write(tmp_path / "review.json", catalog)
    run = _save(argv)
    assert len(collect(run, 2)[1]) == 2 and collect(run, 1)[2] == {"limit": 1}
    rows = read(run / "findings.json")
    first, other = rows[0]["swift_call_evidence"]["witnesses"]
    entry, middle, leaf = other["steps"]
    if change == "entry":
        entry["symbol"] = _APP + "Z"
    elif change == "predecessor":
        entry["call_line"] += 1
    elif change == "declaration":
        leaf["line"] = first["steps"][-1]["line"]
    elif change == "module":
        leaf["sha256"] = "0" * 64
    elif change == "site":
        middle["call_line"] = first["steps"][1]["call_line"]
    elif change == "overlap":
        leaf["line"] = first["steps"][-1]["line"] + 1
    _reject(run, read(run / "summary.json"), rows)


def test_unvisited_reviewed_package_still_requires_a_module(tmp_path):
    argv = _prepare(tmp_path)
    catalog = read(tmp_path / "review.json")
    symbol = "$s7Adapter4copyyyF"
    purl = "pkg:swift/github.com/Team/Adapter@2.0.0"
    digest = _source(tmp_path / "sil" / "Adapter.sil", _definition(symbol))
    catalog["modules"].append({"module": "Adapter", "file": "Adapter.sil", "sha256": digest,
                               "purl": purl, "revision": "c" * 40})
    catalog["targets"].append({"module": "Adapter", "symbol": symbol, "purl": purl, "advisory": "TEST-extra"})
    write(tmp_path / "review.json", catalog)
    db = tmp_path / "osv.json"
    extra = record("SwiftURL", "https://github.com/Team/Adapter", "2.0.0")
    write(db, read(db) + [dict(extra, id="TEST-extra")])
    run = _save(argv)
    assert collect(run, 32)[2] == {"unconfirmed_target": 1}
    summary = read(run / "summary.json")
    summary["projects"][0]["swift_calls"]["modules"] -= 1
    _reject(run, summary, read(run / "findings.json"))


def test_swift_export_bounds_apply_to_unfolded_paths():
    # Just 32 packages, but repeating the subtree exceeds the 50,000 occurrence cap.
    layers = [[f"n{i}a", f"n{i}b"] for i in range(16)]
    edges = [("depreach:root", ref) for ref in layers[0]]
    for layer, children in zip(layers, layers[1:]):
        edges.extend((parent, child) for parent in layer for child in children)
    graph = {"packages": [{"ref": ref} for layer in layers for ref in layer],
             "edges": [{"from": a, "to": b} for a, b in sorted(edges)]}
    with pytest.raises(ValueError):
        shadow_swift._edges(graph)
