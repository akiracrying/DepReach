"""Verify the decisions and final files through the public offline CI entry point."""
import pytest

from tests.test_ci import advisory, read, release, repo, run, write
from tests.test_npm_fix import release as npm_release
from tests.test_npm_parent import NEW, parent, project


@pytest.mark.parametrize("reason", ["conflicting_versions", "release_yanked_or_unknown", "incompatible_requires_python"])
def test_python_fallback_rechecks_exact_solution_and_preserves_input_evidence(repo, reason):
    candidate = release()
    records = [advisory()]
    if reason == "conflicting_versions":
        records.append({**advisory(fix="1.4.0"), "id": "TEST-2", "aliases": []})
    elif reason == "release_yanked_or_unknown":
        candidate["info"]["yanked"] = True
    else:
        candidate["info"]["requires_python"] = ">99"
    write(repo.parent / "db.json", records)
    metadata = write(repo.parent / "py.json", [release("1.5.0"), candidate, release("1.4.0")])
    code, out, summary = run(repo, "--apply", "--releases", str(metadata))
    assert code == 0 and summary["applied"] == ["requirements.txt"]
    assert (repo / "requirements.txt").read_bytes() == b"Demo == 1.4.0   # private comment\r\n"
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["selection"] == "minimum_compatible_snapshot" and proposal["direct_reasons"] == [reason]
    assert len(proposal["rescan"]["removed"]) == len(records) and not proposal["rescan"]["remaining"]
    assert read(out / "project-0001/plan.json")["actions"][0]["candidate_version"] != "1.4.0"


@pytest.mark.parametrize("blocked", [False, True])
def test_parent_fallback_requires_target_without_findings(tmp_path, blocked):
    root = tmp_path / "source"
    root.mkdir()
    project(root)
    manifest = (root / "package.json").read_bytes()
    lock = root / "package-lock.json"
    old = lock.read_bytes()
    records = [advisory("npm", "leaf", "1.1.0")]
    if blocked:
        extra = {**advisory("npm", "parent", "2.2.0"), "id": "TEST-2", "aliases": []}
        extra["affected"][0]["ranges"][0]["events"][0]["introduced"] = "2.1.0"
        records.append(extra)
    write(tmp_path / "db.json", records)
    metadata = write(tmp_path / "npm.json", [parent(), parent("2.1.0", NEW), npm_release("leaf", "1.1.0")])
    code, out, summary = run(root, "--apply", "--npm-releases", str(metadata))
    assert code == 0 and summary["findings"] == 1
    assert (root / "package.json").read_bytes() == manifest
    evidence = read(out / "project-0001/proposal.json")
    if blocked:
        assert lock.read_bytes() == old and not summary["applied"]
        assert evidence["reason"] == "dependency_range_mismatch" and evidence["parent_search"]["attempts"]
        return
    assert summary["applied"] == ["package-lock.json"]
    assert evidence["strategy"] == "parent_upgrade" and evidence["rescan"]["remaining"] == []
    assert evidence["direct_reason"] == "dependency_range_mismatch"
    assert read(lock)["packages"]["node_modules/parent"]["version"] == "2.1.0"
    assert read(lock)["packages"]["node_modules/leaf"]["version"] == "1.1.0"
    assert read(out / "project-0001/sbom.json")["dependencies"] == read(
        out / "project-0001/proposed-sbom.json")["dependencies"]
