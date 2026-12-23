"""Check Composer dependency evidence in offline CI and saved-SBOM rechecks."""
import hashlib
import json

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_watch import recheck


_BRIDGE = "pkg:composer/example/bridge@1.0.0"
_LEAF = "pkg:composer/example/leaf@1.2.3"
_TESTER = "pkg:composer/example/tester@1.0.0"
_UNBOUND = "composer_root_requirements_unknown"
_BOUND = ["composer_platform_not_verified"]
_LOCK = "composer.lock"
_MANIFEST = "composer.json"


def _content_hash(manifest):
    # Composer Locker::getContentHash for these three keys. PHP json_encode(0)
    # escapes slashes and uses compact separators. Only root keys are sorted.
    raw = json.dumps(dict(sorted(manifest.items())), separators=(",", ":")).replace("/", r"\/")
    return hashlib.md5(raw.encode(), usedforsecurity=False).hexdigest()


def _project(root, *, nested="^1.0", bridge="^1.0", dev=True):
    # Deliberately write the top-level keys out of order and add whitespace.
    manifest = {"require": {"example/bridge": bridge}, "name": "private-root/app"}
    if dev:
        manifest["require-dev"] = {"example/tester": "1.0.0"}
    lock = {
        "content-hash": _content_hash(manifest),
        "packages": [
            {"name": "example/bridge", "version": "v1.0.0", "require": {"example/leaf": nested}},
            {"name": "example/leaf", "version": "1.2.3"},
        ],
        "packages-dev": [{"name": "example/tester", "version": "1.0.0"}] if dev else [],
    }
    write(root / _LOCK, lock)
    (root / _MANIFEST).write_bytes((json.dumps(manifest, indent=4) + "\n").encode())
    return hashlib.sha256((root / _MANIFEST).read_bytes()).hexdigest()


def _record(name="leaf"):
    return {"id": "TEST-" + name.upper(), "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "Packagist", "name": "example/" + name},
                          "versions": ["1.2.3" if name == "leaf" else "1.0.0"]}]}


def _scan(root, records, *flags, expected=0, name="run"):
    original = snapshot(root)
    out = root.parent / name
    db = write(root.parent / (name + "-osv.json"), records)
    actual = ci.main([str(root), "--offline", "--advisories", str(db), *flags, "-o", str(out)])
    report = read(out / "summary.json")
    assert actual == report["exit_code"] == expected, report
    assert report["coverage"] == "partial" and not report["errors"] and not report["skipped"]
    assert snapshot(root) == original and not report["applied"]
    return out


def _project_report(out):
    report = read(out / "summary.json")
    project, = report["projects"]
    assert project["provider"] == "composer" and project["manifest"] == _LOCK
    assert project["completeness"] == "partial" and project["update"] == "not_requested"
    assert not project["lookup_issues"] and not report["applied"]
    assert not any(b"private-root" in data for data in snapshot(out).values())
    return project


def _paths(out, expected, *, service=None):
    rows = read(out / "findings.json")
    assert len(rows) == len(expected) and {row["purl"] for row in rows} == set(expected)
    assert rows == read(out / "project-0001/findings.json")
    risks = read(out / "project-0001/open-risks.json")
    assert {row["purl"] for row in risks} == set(expected) and all(row["status"] == "open" for row in risks)
    sarif = read(out / "results.sarif")["runs"][0]["results"]
    assert len(sarif) == len(rows)
    html = (out / "index.html").read_text(encoding="utf-8")
    for row, result in zip(rows, sarif):
        assert row["manifest"] == _LOCK and row["reachability"]["status"] == "unsupported"
        assert row["reachability"]["is_reachable"] is None
        route, = row["dependency_paths"]
        assert row["component_refs"] == [route["component_ref"]]
        assert result["properties"]["dependency_paths"] == [route]
        location = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert location["uri"] == (service + "/" + _LOCK if service else _LOCK)
        packages = expected[row["purl"]]
        steps = route["steps"]
        assert [step["purl"] for step in steps] == packages
        if packages:
            assert route["status"] == "resolved" and not route["reasons"]
            assert steps[0]["from"] == "depreach:root" and steps[-1]["to"] == route["component_ref"]
            assert all(prev["to"] == step["from"] for prev, step in zip(steps, steps[1:]))
            assert " → ".join(packages) in html
        else:
            assert route["status"] == "unknown" and "no_dependency_path_from_root" in route["reasons"]
            assert _BRIDGE + " → " + _LEAF not in html


@pytest.mark.parametrize("nested,omit", [("^1.0", False), ("1.2.3", False), ("^1.0", True)])
def test_composer_json_binds_direct_indirect_and_dev_paths_with_real_content_hash(tmp_path, nested, omit):
    root = tmp_path / "checkout"
    digest = _project(root, nested=nested)
    assert read(root / _LOCK)["content-hash"] == "6d5724419860905fe2f9a46d6d57839f"
    records = [_record(name) for name in ("bridge", "leaf", "tester")]
    out = _scan(root, records, "--fail-on", "high", *(["--omit-dev"] if omit else []), expected=1)
    project = _project_report(out)
    assert project["manifest_sha256"] == digest and project["inventory_reasons"] == _BOUND
    assert project["input_sha256"] == hashlib.sha256((root / _LOCK).read_bytes()).hexdigest()
    info = read(out / "project-0001/inventory.json")
    assert info["manifest_sha256"] == digest and info["reasons"] == _BOUND
    assert info["include_dev"] is not omit and info["installed_tree_verified"] is False
    graph = project["composer_graph"]
    assert graph == info["composer_graph"] and len(graph["sha256"]) == 64
    assert graph["direct"] == (1 if omit else 2) and graph["transitive"] == 1
    assert graph["development"] == (0 if omit else 1)
    expected = {_BRIDGE: [_BRIDGE], _LEAF: [_BRIDGE, _LEAF]}
    if not omit:
        expected[_TESTER] = [_TESTER]
    assert set(project["packages"]) == set(expected)
    _paths(out, expected)
    # Reconstruct the path from the stored graph without either source file.
    root.rename(tmp_path / "removed")
    replay, state = recheck(out, records)
    assert not state["events"] and state["coverage"] == "partial"
    saved = _project_report(replay)
    assert saved["manifest_sha256"] == digest and saved["composer_graph"] == graph
    _paths(replay, expected)


@pytest.mark.parametrize("case", ["missing_manifest", "stale_manifest", "no_hash", "root_range", "child_range"])
def test_unconfirmed_graph_keeps_the_locked_finding_and_does_not_infer_a_root(tmp_path, case):
    root = tmp_path / "checkout"
    _project(root, bridge="^2.0" if case == "root_range" else "^1.0",
             nested="1.2.4" if case == "child_range" else "^1.0")
    if case == "missing_manifest":
        (root / _MANIFEST).unlink()
    elif case == "stale_manifest":
        manifest = read(root / _MANIFEST)
        manifest["require"]["example/bridge"] = "1.0.0"  # Compatible but no longer bound to the lock.
        write(root / _MANIFEST, manifest)
    elif case == "no_hash":
        lock = read(root / _LOCK)
        del lock["content-hash"]
        write(root / _LOCK, lock)
    records = [_record()]
    out = _scan(root, records, "--fail-on", "any", expected=1)
    project = _project_report(out)
    assert set(project["packages"]) == {_BRIDGE, _LEAF, _TESTER}
    reasons = project["inventory_reasons"]
    assert _UNBOUND in reasons and "composer_graph" not in project
    if case == "stale_manifest":
        assert "composer_content_hash_mismatch" in reasons
    if case == "no_hash":
        assert "composer_content_hash_missing" in reasons and "composer_content_hash_mismatch" not in reasons
    if case.endswith("_range"):
        assert "composer_constraint_mismatch" in reasons
    _paths(out, {_LEAF: []})
    replay, state = recheck(out, records)
    assert not state["events"] and _UNBOUND in _project_report(replay)["inventory_reasons"]
    _paths(replay, {_LEAF: []})


@pytest.mark.parametrize("omit", [False, True])
def test_read_only_service_rechecks_new_advisory_with_one_scoped_graph_after_checkout_removal(tmp_path, omit):
    workspace = tmp_path / "monorepo"
    service = "services/payments"
    digest = _project(workspace / service)
    _project(workspace / "services/search", dev=False)
    args = ["--scan-directory", service, *(["--omit-dev"] if omit else [])]
    out = _scan(workspace, [], *args)
    assert read(out / "summary.json")["project_directory"] == service
    project = _project_report(out)
    assert project["inventory_reasons"] == _BOUND and project["manifest_sha256"] == digest
    assert (_TESTER in project["packages"]) is not omit
    workspace.rename(tmp_path / "removed")
    for name in ("first", "repeat"):
        out, state = recheck(out, [_record()], name)
        assert state["project_directory"] == read(out / "summary.json")["project_directory"] == service
        assert [event["kind"] for event in state["events"]] == (["new_advisory"] if name == "first" else [])
        assert _project_report(out)["manifest_sha256"] == digest
        _paths(out, {_LEAF: [_BRIDGE, _LEAF]}, service=service)


@pytest.mark.parametrize("stale", [False, True])
def test_service_selection_distinguishes_absent_hash_from_disproved_binding(tmp_path, stale):
    workspace = tmp_path / "monorepo"
    service = "services/payments"
    root = workspace / service
    _project(root)
    _project(workspace / "services/search", dev=False)
    lock = read(root / _LOCK)
    if stale:
        lock["content-hash"] = _content_hash({"require": {"example/bridge": "1.0.0"}})
    else:
        del lock["content-hash"]
    write(root / _LOCK, lock)
    if stale:
        before = snapshot(workspace)
        out = tmp_path / "blocked"
        db = write(tmp_path / "osv.json", [_record()])
        assert ci.main([str(workspace), "--scan-directory", service, "--offline",
                        "--advisories", str(db), "-o", str(out)]) == 4
        summary = read(out / "summary.json")
        assert summary["errors"][0]["stage"] == "project_directory" and not summary["projects"]
        assert not summary["applied"] and snapshot(workspace) == before
        return
    out = _scan(workspace, [_record()], "--scan-directory", service)
    replay, state = recheck(out, [_record()])
    assert not state["events"] and state["project_directory"] == service
    for folder in (out, replay):
        project = _project_report(folder)
        assert {_UNBOUND, "composer_content_hash_missing"} <= set(project["inventory_reasons"])
        assert "composer_graph" not in project
        _paths(folder, {_LEAF: []}, service=service)
