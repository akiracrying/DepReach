"""Reproduce the local unresolved queue from checked CI artifacts only."""
import json
import re
import shutil

import pytest

from scripts import ci, fleet_sources, shadow_candidates, unresolved_rank
from scripts.unresolved_rank import collect
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_node_evidence import project as node_project, run as node_run
from tests.test_ci_python_review import _args, project
from tests.test_ci_risk import _installed, _kev
from tests.test_fleet import offline
from tests.test_shadow_batch import _fingerprint
from tests.test_shadow_candidates import _rewrite
from tests.test_shadow_julia import _scan


@pytest.fixture
def mixed(project, tmp_path):
    # One package, four advisories. Two unresolved reviews, one path with a
    # project-wide warning and one unsupported target. Keep the two aliases
    # for the second finding after the lower-priority first finding.
    catalog = read(tmp_path / "catalog.json")
    target, = catalog["targets"]
    record, = read(tmp_path / "db.json")
    records = [dict(record, id=f"TEST-{i}", aliases=[f"CVE-2099-111{i}"]) for i in range(1, 5)]
    catalog["targets"] = [dict(target, qualified_name="inner.core.other", line=2),
                          dict(target, advisory="CVE-2099-1112"), dict(target, advisory="TEST-2"),
                          dict(target, advisory="CVE-2099-1113")]
    write(tmp_path / "db.json", records)
    write(tmp_path / "catalog.json", catalog)
    root = tmp_path / "review"
    assert ci.main(_args(project, root)) == 0
    return root


@pytest.mark.parametrize("limit,order", [(1, [(1, 2)]), (2, [(1, 2), (2, 1)]),
                                          (3, [(1, 2), (2, 1), (1, 1)]), (32, [(1, 2), (2, 1), (1, 1)])])
def test_full_review_before_fair_selection(mixed, tmp_path, limit, order):
    roots = [mixed, _scan(tmp_path / "typed", "typed")]
    before = [snapshot(root) for root in roots]
    runs, items, skipped, digest = collect(roots, limit)
    assert [snapshot(root) for root in roots] == before
    assert digest == _fingerprint(roots)
    assert [(item["run_index"], item["finding_index"]) for item in items] == order
    assert {item["project_index"] for item in items} == {1}
    assert len({item["binding_sha256"] for item in items}) == len(order)
    assert all(re.fullmatch("[a-f0-9]{64}", item["binding_sha256"]) for item in items)
    assert [run["findings"] for run in runs] == [4, 1]
    assert [run["unresolved"] for run in runs] == [2, 1]
    assert [run["scan_exit_code"] for run in runs] == [0, 1]
    assert [run["kev_triggered"] for run in runs] == [None, None]
    assert [run["policy"] for run in runs] == [read(root / "summary.json")["policy"] for root in roots]
    assert skipped == {"unsupported": 1, "witnessed": 1, **({"limit": 3 - limit} if limit < 3 else {})}
    for run in runs:
        assert run["candidates"] == sum(item["run_index"] == run["run_index"] for item in items)
        assert sum(run["omitted"].values()) + run["candidates"] == run["findings"]
        assert run["candidates"] + run["omitted"].get("limit", 0) == run["unresolved"]
    assert items[0]["features"] == {"language": "python", "instances": 1, "limitations": 3,
                                    "identity": True, "partial": True, "dispatch": False, "bounded": False}
    if limit > 1:
        assert items[1]["features"]["language"] == "julia" and items[1]["features"]["dispatch"]
    for private in ("inner", "TEST-", "2099", "ambiguous_reviewed_advisory", "requirements.txt", str(tmp_path)):
        assert private not in json.dumps([runs, items, skipped])


def test_global_order_after_one_turn_per_run(mixed, tmp_path):
    roots = [_scan(tmp_path / "typed", "typed"), mixed]
    assert [i["run_index"] for i in collect(roots, 1)[1]] == [1]
    assert [i["run_index"] for i in collect(roots, 2)[1]] == [2, 1]


def test_unsupported_and_exhausted_search_stay_separate(project, tmp_path):
    plain = tmp_path / "inventory"
    assert ci.main(_args(project, plain, review=False)) == 0
    roots = [plain, *(_scan(tmp_path / case, case) for case in ("direct", "alternate", "other"))]
    runs, items, skipped, _ = collect(roots, 1)
    assert not items and all(run["unresolved"] == run["candidates"] == 0 for run in runs)
    assert skipped == {"inventory_only": 1, "witnessed": 1, "no_path_found": 1, "unsupported": 1}
    assert [r["omitted"] for r in runs] == [{k: 1} for k in skipped]


@pytest.mark.parametrize("enabled,listed,expected", [(True, True, True), (True, False, False), (False, True, None)])
def test_kev_is_only_a_local_record_of_the_original_gate(project, tmp_path, enabled, listed, expected):
    kev = _kev(tmp_path, cve="CVE-2099-1111" if listed else "CVE-2099-2222")
    run = tmp_path / "original"
    args = _args(project, run, entrypoint="app.missing")
    code = int(enabled and listed)
    assert ci.main([*args, "--kev", str(kev), *(["--fail-on-kev"] if enabled else [])]) == code
    runs, items, skipped, _ = collect([run], 1)
    assert not skipped and runs[0]["scan_exit_code"] == code and runs[0]["kev_triggered"] is expected
    assert runs[0]["policy"]["triggered"] is False
    assert "kev" not in json.dumps(items)


def test_classify_exact_row_codes_only_and_saturate_without_copying_text(mixed):
    rows = read(mixed / "findings.json")
    reasons = ["private_call_depth_limit", "private_interface_dispatch", "private_instance_missing",
               "cpp_unverified_dependency", "rust_indirect_call", "call_node_limit"]
    reasons += [f"private_message_{i}" for i in range(92)]
    rows[0]["reviewed_static_evidence"]["reasons"] = reasons + reasons
    _rewrite(mixed, rows)
    flags = collect([mixed], 2)[1][1]["features"]
    assert not any(flags[k] for k in ("bounded", "dispatch", "identity"))
    assert flags["limitations"] == 98 and "private" not in json.dumps(flags)
    rows[0]["reviewed_static_evidence"]["reasons"] = [*reasons, "import_depth_limit", "dynamic_call",
                                                    "reviewed_python_wheel_unverified"]
    _rewrite(mixed, rows)
    flags = collect([mixed], 1)[1][0]["features"]
    assert flags["limitations"] == 100 and all(flags[k] for k in ("bounded", "dispatch", "identity"))


def test_reason_categories_are_disjoint():
    groups = [set.union(*mapping.values()) for mapping in
              (unresolved_rank._DISPATCH, unresolved_rank._BOUNDED, unresolved_rank._IDENTITY)]
    assert len(set.union(*groups)) == sum(map(len, groups))


def test_multiple_npm_instances_form_one_finding_with_capped_count(node_project):
    lock = read(node_project / "package-lock.json")
    packages = lock["packages"]
    for i in range(100):
        name = f"wrapper-{i}"
        packages[""]["dependencies"][name] = "1.0.0"
        packages[f"node_modules/{name}"] = dict(_installed(name, "1.0.0"), dependencies={"inner": "1.2.3"})
        packages[f"node_modules/{name}/node_modules/inner"] = packages["node_modules/inner"]
    write(node_project / "package-lock.json", lock)
    write(node_project / "package.json", packages[""])
    row, root = node_run(node_project)
    runs, items, skipped, _ = collect([root], 32)
    assert len(row["component_refs"]) == 101 and runs[0]["findings"] == 1
    item, = items
    assert not skipped and item["features"]["instances"] == 100
    assert "instance_index" not in item and "entry_index" not in item and "target_index" not in item
    assert item["features"]["partial"] is False


@pytest.mark.parametrize("change", ["coverage", "unsupported", "package", "parser"])
def test_npm_review_and_coverage_must_agree_with_the_inventory(node_project, change):
    (node_project / "main.cjs").write_text("const lib = require('inner');", encoding="utf-8")
    row, root = node_run(node_project)
    review = row["reviewed_static_evidence"]
    assert review["status"] == "unknown"
    if change == "unsupported":
        review["status"] = "unsupported"
    if change == "package":
        row["package"] = "other"
    _rewrite(root, [row])
    summary = read(root / "summary.json")
    project = summary["projects"][0]
    if change == "coverage":
        project["inventory_reasons"] = ["contradiction"]
    elif change == "unsupported":
        project["static_evidence"]["counts"] = {"unsupported": 1}
    elif change == "parser":
        project["static_evidence"]["parser_versions"] = {"private": None}
    write(root / "summary.json", summary)
    with pytest.raises(ValueError):
        collect([root], 32)


@pytest.mark.parametrize("change", ["target", "empty", "wrong_type", "verdict", "witness", "count", "policy",
                                     "exit_code", "inconsistent_copy", "foreign_profile", "package", "lookup",
                                     "unsupported", "missing_reason", "complete", "version", "foreign_target",
                                     "python_version"])
def test_even_excluded_rows_and_runs_must_validate(mixed, tmp_path, change):
    roots = [_scan(tmp_path / "first", "typed"), mixed]
    assert collect(roots, 1)[0][-1]["candidates"] == 0
    rows = read(mixed / "findings.json")
    review = rows[0]["reviewed_static_evidence"]
    if change == "target":
        review["reasons"] = ["no_reviewed_target_for_advisory_version"]
    elif change == "empty":
        review["reasons"] = []
    elif change == "wrong_type":
        review["reasons"] = [True]
    elif change == "verdict":
        review["is_reachable"] = False
    elif change == "witness":
        rows[2]["reviewed_static_evidence"]["witnesses"][0]["component_ref"] = "elsewhere"
    elif change == "foreign_profile":
        rows[3]["invented_call_evidence"] = {"status": "unknown"}
    elif change == "package":
        rows[0]["package"] = "elsewhere"
    elif change == "unsupported":
        review["status"] = "unsupported"
    elif change == "version":
        review["reasons"] = ["finding_version_mismatch"]
    elif change == "foreign_target":
        review["reasons"] = ["no_reviewed_go_target"]
    _rewrite(mixed, rows)
    summary = read(mixed / "summary.json")
    project = summary["projects"][0]
    if change == "count":
        project["static_evidence"]["counts"]["unknown"] += 1
    elif change == "unsupported":
        project["static_evidence"]["counts"].update(unknown=1, unsupported=2)
    elif change == "lookup":
        project["versions_checked"] = summary["versions_checked"] = 1
    elif change == "missing_reason":
        project["inventory_reasons"] = []
    elif change == "complete":
        project["completeness"] = "complete"
    elif change == "python_version":
        summary["python_version"] = "private-target"
    elif change == "policy":
        summary["policy"]["triggered"] = True
    elif change == "exit_code":
        summary.update(status="policy_failed", exit_code=1)
    elif change == "inconsistent_copy":
        write(mixed / "project-0001/findings.json", rows[:-1])
    write(mixed / "summary.json", summary)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect(roots, 1)


def test_bind_omitted_bytes_and_share_batch_limits(mixed, tmp_path, monkeypatch):
    roots = [mixed, _scan(tmp_path / "last", "alternate")]
    runs, items, omitted, digest = collect(roots, 1)
    path = roots[1] / "project-0001/findings.json"
    path.write_bytes(path.read_bytes() + b" ")
    assert collect(roots, 1) == (runs, items, omitted, _fingerprint(roots))
    assert digest != _fingerprint(roots)
    monkeypatch.setattr(fleet_sources, "_MAX_OCCURRENCES", 4)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        collect(roots, 1)


def test_refuse_duplicate_runs_or_invalid_shapes(mixed, tmp_path):
    clone = shutil.copytree(mixed, tmp_path / "clone")
    write(clone / "summary.json", read(mixed / "summary.json"))
    assert collect([mixed], 1)[1]
    with pytest.raises(ValueError):
        shadow_candidates.collect_batch([mixed], 1)
    for roots in ([], [mixed] * 17, [mixed, clone], [mixed, None], [mixed / ".." / mixed.name]):
        with pytest.raises(ValueError):
            collect(roots, 1)
    for limit in (0, 33, True, 2.0):
        with pytest.raises(ValueError):
            collect([mixed], limit)
