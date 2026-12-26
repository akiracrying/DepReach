"""Replay Dart evidence offline while keeping Pub scopes distinct from calls."""
from copy import deepcopy
from pathlib import Path

import pytest

from scripts import ci
from scripts.shadow_candidates import collect
from tests.test_ci import read, write
from tests.test_ci_dart_calls import _MAIN, _GATEWAY, _function, _offset, _prepare, _reapprove, _snapshot
from tests.test_fleet import offline
from tests.test_shadow_candidates import _rewrite
from tests.test_watch import rewrite_bom


pytestmark = pytest.mark.usefixtures("offline")


def _run(argv):
    assert ci.main(argv) == 1
    return Path(argv[-1])


@pytest.mark.parametrize("mode,omitted", [
    ("transitive", {}), ("unused", {"unconfirmed_target": 1}),
    ("unresolved", {"unconfirmed_target": 1}), ("other", {"unreviewed_finding": 1}),
])
def test_rank_only_a_witness_in_the_approved_build(tmp_path, mode, omitted):
    path = _run(_prepare(tmp_path, mode=mode))
    row, = read(path / "findings.json")
    assert row["dependency_paths"][0]["status"] == "unknown"
    assert [p["scope"] for p in row["pub_build_evidence"]["paths"]] == ["dev", "main"]
    code, candidates, skipped = collect(path, 1)
    assert code == 1 and skipped == omitted
    if omitted:
        assert not candidates
    else:
        candidate, = candidates
        assert candidate["features"] == {"language": "dart", "path_status": "witnessed", "test_status": "absent",
                                         "depth": 3, "duplicates": False, "gaps": True}


def test_direct_lock_without_sdk_constraints_can_have_complete_inventory(tmp_path):
    argv = _prepare(tmp_path)
    lock = read(tmp_path / "inventory/pubspec.lock")
    del lock["sdks"]
    lock["packages"]["codec"]["dependency"] = "direct main"
    write(tmp_path / "inventory/pubspec.lock", lock)
    manifest = read(tmp_path / "inventory/pubspec.yaml")
    manifest["dependencies"]["codec"] = "1.2.3"
    write(tmp_path / "inventory/pubspec.yaml", manifest)
    deps = read(tmp_path / "deps.json")
    root, _, codec, _ = deps["packages"]
    for field in ("dependencies", "directDependencies"):
        root[field].append("codec")
    codec["kind"] = "direct"
    write(tmp_path / "deps.json", deps)
    _reapprove(tmp_path, read(tmp_path / "calls.json"), read(tmp_path / "review.json"))
    path = _run(argv)
    assert not collect(path, 1)[1][0]["features"]["gaps"]


def test_private_local_helper_before_cross_package_call(tmp_path):
    argv = _prepare(tmp_path)
    calls, review = read(tmp_path / "calls.json"), read(tmp_path / "review.json")
    text = f"import '{_GATEWAY}' as g;\nvoid _helper() {{ g.forward(); }}\nvoid main() => _helper();"
    invocation = calls["units"][0]["functions"][0]["calls"][0]
    invocation["offset"] = _offset(text, "forward")
    helper = _function(text, "_helper", [invocation])
    main = _function(text, "main", [{"offset": text.rindex("_helper"),
                                    "target": {"uri": _MAIN, "offset": helper["offset"]}}])
    calls["units"][0] = _snapshot(tmp_path, _MAIN, text, None, [helper, main])
    calls["entry"]["offset"] = review["entry"]["offset"] = main["offset"]
    _reapprove(tmp_path, calls, review)
    path = _run(argv)
    assert collect(path, 1)[1][0]["features"]["depth"] == 4
    rows = read(path / "findings.json")
    steps = rows[0]["dart_call_evidence"]["witnesses"][0]["steps"]
    steps[1]["call_offset"] = steps[0]["offset"] + 2
    _rewrite(path, rows)
    with pytest.raises(ValueError):
        collect(path, 1)


@pytest.mark.parametrize("case", [
    "lock", "manifest", "receipt", "schema", "sdk", "analyzer", "functions", "units", "targets", "source",
    "gaps", "transitive", "extra", "package_order", "edge_order", "edges", "root_scope", "scope",
    "dev_only", "wrong_version", "shorter_path", "spliced_path", "private", "entry", "offset", "line",
    "call_offset", "call_line", "call_after_target", "source_hash", "step_package", "step_version",
    "step_symbol", "duplicate_target", "stale_entry", "wrong_target", "call_count", "sbom_scope", "excess",
])
def test_contradictions_are_rejected_after_refreshing_file_digests(tmp_path, case):
    path = _run(_prepare(tmp_path))
    rows = read(path / "findings.json")
    row, = rows
    summary = read(path / "summary.json")
    project, = summary["projects"]
    build, stats = project["pub_build"], project["dart_calls"]
    evidence = row["dart_call_evidence"]
    witness, = evidence["witnesses"]
    entry, middle, leaf = witness["steps"]
    packages = build["packages"]
    paths = row["pub_build_evidence"]["paths"]
    if case == "lock":
        build["lock_sha256"] = "f" * 64
    elif case == "manifest":
        build["manifest_sha256"] = True
    elif case == "receipt":
        stats["pub_build_sha256"] = "a" * 64
    elif case == "schema":
        build["schema"] = True
    elif case == "sdk":
        build["sdks"][0]["version"] = stats["sdk"] = "3.15.0"
    elif case == "analyzer":
        stats["analyzer"] = "14"
    elif case in {"functions", "units"}:
        stats[case] = 2
    elif case == "targets":
        stats["targets"] = True
    elif case == "excess":
        stats["targets"] = 2
    elif case == "source":
        packages[0]["source"] = "git"
    elif case == "gaps":
        evidence["reasons"] = stats["reasons"] = ["dart_invented_gap"]
        stats["status"] = "incomplete"
    elif case == "transitive":
        project["inventory_reasons"].remove("pub_transitive_paths_unknown")
    elif case == "extra":
        build["ignored"] = "private source"
    elif case == "package_order":
        packages.reverse()
    elif case == "edge_order":
        build["edges"].reverse()
    elif case == "edges":
        build["edges"].append(build["edges"][-1])
    elif case == "root_scope":
        build["edges"][0]["kind"] = "dev"
    elif case == "scope":
        packages[1]["scopes"] = ["main"]
    elif case == "dev_only":
        del build["edges"][2]
        packages[1]["scopes"] = ["dev"]
        paths.pop()
    elif case == "wrong_version":
        packages[1]["purl"] = "pkg:pub/codec@1.2.4"
    elif case == "shorter_path":
        witness["steps"].remove(middle)
    elif case == "spliced_path":
        paths[1]["steps"][0] = paths[0]["steps"][0]
    elif case == "private":
        leaf["symbol"] = "_encode"
    elif case == "entry":
        entry["symbol"] = "alternate"
    elif case == "offset":
        leaf["offset"] = False
    elif case == "line":
        middle["line"] = middle["offset"] + 2
    elif case == "call_offset":
        middle["call_offset"] = middle["offset"]
    elif case == "call_line":
        middle["call_line"] = 100
    elif case == "call_after_target":
        leaf["call_line"] = 10
    elif case == "source_hash":
        middle["sha256"] = "Z" * 64
    elif case == "step_package":
        middle["package"] = "tool"
    elif case == "step_version":
        middle["purl"] = "pkg:pub/gateway@1.2.4"
    elif case == "step_symbol":
        middle["symbol"] = "void"
    elif case == "duplicate_target":
        evidence["witnesses"].append(deepcopy(witness))
        stats["targets"] = 2
    elif case == "stale_entry":
        stats["entry_sha256"] = "f" * 64
    elif case == "wrong_target":
        witness["steps"].pop()
        middle.update(call_line=None, call_offset=None)
    elif case == "call_count":
        stats["unmatched_reviews"] = 1
    else:
        def change(bom):
            bom["components"][1]["properties"][0]["value"] = "main"
        rewrite_bom(path, change)
        summary = read(path / "summary.json")
    write(path / "summary.json", summary)
    _rewrite(path, rows)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect(path, 1)
