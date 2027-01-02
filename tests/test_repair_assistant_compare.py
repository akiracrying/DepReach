"""Offline npm inventory comparisons using authored application copies."""
import pytest

from scripts import repair_assistant_compare as api
from tests.test_ci_npm import installed, read, repo, scan, write
from tests.test_repair_assistant_npm import case, pin, saved


NESTED = "node_modules/parent/node_modules/@example/lib"
DIRECT = "node_modules/@example/lib"


def rescan(repo, **changes):
    path = repo / "package-lock.json"
    lock = read(path)
    for name, value in changes.items():
        if value is None:
            del lock["packages"][name]
        else:
            lock["packages"][name] = value
    write(path, lock)
    report, _ = scan(repo, name="after")
    return dict(report=report, report_sha256=pin(report / "summary.json"), project="project-0001")


@pytest.fixture
def comparison(repo, case):
    return dict(before=case, after=rescan(repo, **{NESTED: installed("1.1.0")}))


def test_pair(comparison):
    view = api.compare(**comparison)
    assert view["original_input"] != view["candidate_input"] and not view["change_authorized"]
    for field in ("report_sha256", "project"):
        with pytest.raises(ValueError):
            api.compare(**dict(comparison, after=dict(comparison["after"], **{field: "other"})))


def test_mapping(comparison):
    view = api.compare(**comparison)
    assert view["mapping"] == "same_slot" and view["candidate_purl"].endswith("@1.1.0")
    assert view["original_purl"].endswith("@1.0.0")
    original = comparison["before"]
    direct = read(original["report"] / "findings.json")[0]["component_refs"][0]
    other = api.compare(**dict(comparison, before=dict(original, component=direct)))
    assert other["candidate_purl"] == other["original_purl"]


def test_removed(repo, case):
    view = api.compare(before=case, after=rescan(repo, **{NESTED: None}))
    assert view["mapping"] == "missing" and view["candidate_purl"] is None


@pytest.mark.parametrize("version, expected", [("1.0.1", "still_affected"), ("1.1.0", "unaffected_in_snapshot")])
def test_version(repo, case, version, expected):
    view = api.compare(before=case, after=rescan(repo, **{NESTED: installed(version)}))
    assert view["status"] == expected and view["risk"] == "open"


def test_empty_advisories(repo, case):
    write(repo.parent / "osv.json", [])
    view = api.compare(before=case, after=rescan(repo, **{NESTED: installed("1.1.0")}))
    assert view["status"] == "unknown"


def test_remaining(comparison):
    result = api.compare(**comparison)
    other, = result["remaining"]["chains"]
    assert other["path"] == [DIRECT] and other["version"] == "1.0.0"
    assert result["remaining"]["affected"] == 1 and result["status"] == "unaffected_in_snapshot"


def test_both_affected(repo, case):
    result = api.compare(before=case, after=rescan(repo, **{NESTED: installed("1.0.1")}))
    assert {tuple(row["path"]) for row in result["remaining"]["chains"]} == {
        (DIRECT,), ("node_modules/parent", NESTED)}


@pytest.mark.parametrize("move", [True, False])
def test_moved_or_missing_copy_leaves_other_advisory_open(repo, case, move):
    package = read(repo / "package.json")
    lock = read(repo / "package-lock.json")
    packages = lock["packages"]
    parent = packages.pop("node_modules/parent")
    child = packages.pop(NESTED)
    dependencies = package["dependencies"]
    spec = dependencies.pop("parent")
    dependencies["other"] = spec
    packages[""]["dependencies"] = dependencies
    packages["node_modules/other"] = parent
    moved = "node_modules/other/node_modules/@example/lib"
    if move:
        packages[moved] = child
    write(repo / "package.json", package)
    write(repo / "package-lock.json", lock)

    result = api.compare(before=case, after=rescan(repo))
    assert result["mapping"] == "missing" and result["status"] == "unmapped"
    assert result["risk"] == "open" and not result["change_authorized"]
    assert result["next_step"] == "complete_comparison"
    expected = {(DIRECT,)}
    if move:
        expected.add(("node_modules/other", moved))
    assert {tuple(row["path"]) for row in result["remaining"]["chains"]} == expected
    assert result["remaining"]["unaccounted"] == 1


def test_maintenance(repo, case):
    path = repo / "package-lock.json"
    parent = "node_modules/parent"
    change = dict(read(path)["packages"][parent], version="2.0.1")
    after = rescan(repo, **{parent: change})
    direct = read(case["report"] / "findings.json")[0]["component_refs"][0]
    view = api.compare(before=dict(case, component=direct), after=after)
    assert view["unrelated_maintenance"] and view["next_step"] == "review_selected_dependency"
    assert not api.compare(before=case, after=after)["unrelated_maintenance"]


def test_parent_versions(repo, case):
    import json

    parent = "node_modules/parent"
    change = dict(read(repo / "package-lock.json")["packages"][parent], version="2.0.1")
    view = api.compare(before=case, after=rescan(repo, **{parent: change, NESTED: installed("1.1.0")}))
    assert view["versions"] == dict(original="1.0.0", candidate="1.1.0", omitted=0, parents=[
        dict(component="npm-instance:" + parent, original="2.0.0", candidate="2.0.1", same_package=True)])
    assert "private.invalid" not in json.dumps(view) and "secret" not in json.dumps(view)


def receipts(comparison, code=0):
    from tests.test_protection_proposal import pair

    view = api.compare(**comparison)
    scope = {k: view[k] for k in api._BIND}
    scope.update(original_source="a" * 64, candidate_source="b" * 64, suite="c" * 64, environment="e" * 64)
    evidence = dict(scope=pair(scope), observed=(scope["original_source"], scope["candidate_source"]))
    for side, exit_code in (("original", 0), ("candidate", code)):
        evidence[side] = pair(dict(scope_sha256=evidence["scope"][1], side=side,
                                   source_sha256=scope[side + "_source"], input_sha256=view[side + "_input"],
                                   status="failed" if exit_code else "passed", exit_code=exit_code, skipped=0, tests=2))
    return evidence


def test_receipts(comparison):
    assert api.compare(**comparison)["application_tests"] == "not_run"
    results = receipts(comparison)
    assert api.compare(**comparison, evidence=results)["application_tests"] == "passed"
    results["candidate"] = results["original"]
    assert api.compare(**comparison, evidence=results)["application_tests"] == "unverified"


def test_actions(comparison):
    assert api.compare(**comparison, evidence=receipts(comparison, 1))["next_step"] == "investigate_failed_upgrade"
    assert api.compare(**comparison)["next_step"] == "review_remaining_copies"


def test_no_candidate(repo):
    from tests.test_repair_assistant_npm import shared

    data = read(repo.parent / "osv.json")
    data[0]["affected"][0]["ranges"][0]["events"].pop()
    write(repo.parent / "osv.json", data)
    before = shared(repo, metadata=False)
    view = api.compare(before=before, after=rescan(repo))
    assert view["status"] == "still_affected" and view["next_step"] == "review_temporary_controls"


def test_mitigation(comparison):
    view = api.compare(**comparison, evidence=receipts(comparison))
    assert view["mitigation"] == dict(if_active="retain", reason="affected_installation", removal_authorized=False)


def test_all_updated(repo, case):
    after = rescan(repo, **{NESTED: installed("1.1.0"), DIRECT: installed("1.1.0")})
    args = dict(before=case, after=after)
    assert api.compare(**args)["mitigation"]["reason"] == "incomplete_verification"
    result = api.compare(**args, evidence=receipts(args))
    assert result["mitigation"]["reason"] == "independent_cleanup_required"
    assert not result["mitigation"]["removal_authorized"]


def test_cli(tmp_path):
    import json
    import subprocess
    import sys
    from tests.test_protection_advice import snapshot

    with pytest.MonkeyPatch.context() as patch:
        root = repo.__wrapped__(tmp_path, patch)
        before = case.__wrapped__(saved.__wrapped__(root))
        after = rescan(root, **{NESTED: installed("1.1.0")})
    initial = snapshot(tmp_path)
    args = [sys.executable, "-B", "-m", "scripts.repair_assistant_compare", str(before["report"]),
            before["report_sha256"], before["project"], before["component"], before["finding"],
            str(after["report"]), after["report_sha256"], after["project"]]
    result = subprocess.run(args, check=True, capture_output=True, timeout=30)
    assert json.loads(result.stdout) == api.compare(before=before, after=after)
    failed = subprocess.run(args[:-1] + ["private"], capture_output=True, timeout=30)
    assert failed.returncode == 1 and b"private" not in failed.stdout
    assert snapshot(tmp_path) == initial


def test_replacement(repo, case):
    after = rescan(repo, **{NESTED: dict(installed("1.1.0"), name="other")})
    view = api.compare(before=case, after=after)
    assert view["mapping"] == "identity_changed" and view["next_step"] == "complete_comparison"


def test_stale_source(comparison):
    proof = receipts(comparison)
    for change in (dict(observed=("a" * 64, "f" * 64)), dict(candidate=None), dict(observed=None)):
        view = api.compare(**comparison, evidence=dict(proof, **change))
        assert view["application_tests"] == "unverified"


def test_missing_sibling(repo, case):
    after = rescan(repo, **{NESTED: None, DIRECT: installed("1.1.0")})
    ref = read(case["report"] / "findings.json")[0]["component_refs"][0]
    args = dict(before=dict(case, component=ref), after=after)
    view = api.compare(**args, evidence=receipts(args))
    assert view["remaining"]["unaccounted"] == 1
    assert view["next_step"] == "complete_comparison" and not view["mitigation"]["removal_authorized"]


def test_directory_scope(comparison):
    for side, service in (("before", "services/old"), ("after", "services/new")):
        path = comparison[side]["report"] / "summary.json"
        write(path, dict(read(path), project_directory=service))
        comparison[side]["report_sha256"] = pin(path)
    with pytest.raises(ValueError):
        api.compare(**comparison)


def test_missing_sibling_finding(repo, case):
    write(repo.parent / "osv.json", [])
    after = rescan(repo, **{NESTED: installed("1.1.0")})
    path = after["report"] / "summary.json"
    original = read(case["report"] / "summary.json")
    write(path, dict(read(path), advisories=original["advisories"]))
    after["report_sha256"] = pin(path)
    args = dict(before=case, after=after)
    view = api.compare(**args, evidence=receipts(args))
    assert view["remaining"]["unconfirmed"] == 1
    assert view["next_step"] == "complete_comparison"
    assert view["mitigation"]["reason"] == "incomplete_verification"
