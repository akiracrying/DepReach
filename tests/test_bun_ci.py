"""Bun text locks as data. No Bun installation, hooks, test runs or registry calls."""
import base64
import hashlib
import json
from pathlib import Path
import stat
import sys

import pytest

from scripts import ci, discovery
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_npm import advisory, installed, release, scan
from tests.test_ci_profile import _npm, forbid_side_effects
from tests.test_ci_setup import GH
from tests.test_component_setup import _preview
from tests.test_doctor import _check
from tests.test_doctor_components import _pnpm
from tests.test_fleet import offline
from tests.test_watch import recheck


_BRIDGE = "pkg:npm/bridge@1.2.3"
_LEAF = "pkg:npm/leaf@1.2.3"
_DEV = "pkg:npm/fixture@2.0.0"
_UNVERIFIED = "bun_installation_not_verified"


def _registry(name, version, **metadata):
    identity = f"{name}@{version}"
    digest = base64.b64encode(hashlib.sha512(identity.encode()).digest()).decode()
    return [identity, "", metadata, "sha512-" + digest]


def _save(root, workspace, packages):
    data = {"lockfileVersion": 1, "configVersion": 1, "workspaces": {"": workspace}, "packages": packages}
    encoded = json.dumps(data, indent=2)
    # Include both comment styles and a trailing comma, as in text lockfiles.
    lock = "{\n  // private-secret\n  /* generated fixture */" + encoded[1:-2] + ",\n}\n"
    (root / "bun.lock").write_bytes(lock.encode())


def _project(root, *, local=None):
    workspace = {"name": "app", "dependencies": {"bridge": "^1.0.0"}, "devDependencies": {"fixture": "^2.0.0"}}
    packages = {"bridge": _registry("bridge", "1.2.3", dependencies={"leaf": "^1.0.0"}),
                "leaf": _registry("leaf", "1.2.3"), "fixture": _registry("fixture", "2.0.0")}
    if local:
        workspace["dependencies"]["local"] = local
        packages["local"] = ["local@" + local, {}]
    write(root / "package.json", workspace)
    _save(root, workspace, packages)
    return hashlib.sha256((root / "package.json").read_bytes()).hexdigest()


def _advisory(name="leaf"):
    return {"id": f"TEST-{name.upper()}", "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "npm", "name": name},
                          "versions": ["2.0.0" if name == "fixture" else "1.2.3"]}]}


@pytest.fixture
def app(tmp_path, monkeypatch, offline, forbid_side_effects):
    monkeypatch.setenv("VDB_HOME", str(tmp_path / "absent"))
    root = tmp_path / "private-name"
    root.mkdir()
    write(tmp_path / "alerts.json", [_advisory()])
    return root


def _scan(root, *flags, records=None, code=0):
    before = snapshot(root)
    out = root.parent / "report"
    if records is not None:
        write(root.parent / "alerts.json", records)
    actual = ci.main([str(root), "--offline", "--advisories", str(root.parent / "alerts.json"),
                      "-o", str(out), *flags])
    summary = read(out / "summary.json")
    assert actual == summary["exit_code"] == code, summary
    assert snapshot(root) == before and not summary["applied"] and "delivery" not in summary
    assert all(b"private-secret" not in data for data in snapshot(out).values())
    return out, summary


def _bun(out, packages):
    summary = read(out / "summary.json")
    assert summary["coverage"] == "partial" and not summary["skipped"] and not summary["errors"]
    project, = summary["projects"]
    assert project["provider"] == "bun" and project["manifest"] == "bun.lock"
    assert project["completeness"] == "partial" and project["update"] == "not_requested"
    assert set(project["packages"]) == packages and project["versions_checked"] == len(packages)
    bom = read(out / "project-0001/sbom.json")
    assert {row["purl"] for row in bom["components"]} == packages
    return project


def _paths(out, expected):
    findings = read(out / "findings.json")
    assert findings == read(out / "project-0001/findings.json")
    assert len(findings) == len(expected) and {row["purl"] for row in findings} == set(expected)
    risks = read(out / "project-0001/open-risks.json")
    assert {row["purl"] for row in risks} == set(expected) and all(row["status"] == "open" for row in risks)
    results = read(out / "results.sarif")["runs"][0]["results"]
    assert len(results) == len(findings)
    page = (out / "index.html").read_text(encoding="utf-8")
    for row, result in zip(findings, results):
        assert row["manifest"] == "bun.lock" and row["reachability"]["status"] == "unsupported"
        assert row["reachability"]["is_reachable"] is None and "installation_paths" not in row
        route, = row["dependency_paths"]
        assert row["component_refs"] == [route["component_ref"]]
        assert result["properties"]["dependency_paths"] == [route]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "bun.lock"
        steps = route["steps"]
        packages = expected[row["purl"]]
        assert [step["purl"] for step in steps] == packages
        if packages:
            assert route["status"] == "resolved" and steps[-1]["to"] == route["component_ref"]
            assert all(a["to"] == b["from"] for a, b in zip(steps, steps[1:]))
            assert " → ".join(packages) in page
        else:
            assert route["status"] == "unknown" and route["reasons"]
            assert _BRIDGE + " → " + _LEAF not in page


@pytest.mark.parametrize("omit", [False, True])
def test_text_lock_matches_npm_advisories_and_keeps_paths_through_watch(app, omit):
    digest = _project(app)
    records = [_advisory(name) for name in ("bridge", "leaf", "fixture")]
    flags = ["--omit-dev"] if omit else []
    out, summary = _scan(app, "--fail-on", "high", *flags, records=records, code=1)
    expected = {_BRIDGE: [_BRIDGE], _LEAF: [_BRIDGE, _LEAF]}
    if not omit:
        expected[_DEV] = [_DEV]
    project = _bun(out, set(expected))
    info = read(out / "project-0001/inventory.json")
    assert info["manifest_sha256"] == digest == project["manifest_sha256"]
    assert project["input_sha256"] == hashlib.sha256((app / "bun.lock").read_bytes()).hexdigest()
    assert info["include_dev"] is not omit and info["installed_tree_verified"] is False
    assert _UNVERIFIED in project["inventory_reasons"] and summary["policy"]["triggered"] is True
    _paths(out, expected)
    app.rename(app.parent / "retired")
    for name in ("first", "repeat"):
        out, state = recheck(out, records, name)
        assert not state["events"] and not state["unconfirmed"]
        project = _bun(out, set(expected))
        assert project["manifest_sha256"] == digest and _UNVERIFIED in project["inventory_reasons"]
        _paths(out, expected)


def test_watch_reports_a_new_transitive_advisory_only_once_with_the_saved_production_scope(app):
    _project(app)
    initial, _ = _scan(app, "--omit-dev", records=[])
    assert not read(initial / "findings.json")
    app.rename(app.parent / "removed")
    records = [_advisory(), _advisory("fixture")]
    gate = ["--fail-on-event", "new_advisory"]
    first, state = recheck(initial, records, "first", code=1, options=gate)
    event, = state["events"]
    assert event["kind"] == "new_advisory" and event["purl"] == _LEAF
    last, state = recheck(first, records, "last", options=gate)
    assert not state["events"] and not state["unconfirmed"]
    for folder in (first, last):
        _bun(folder, {_BRIDGE, _LEAF})
        _paths(folder, {_LEAF: [_BRIDGE, _LEAF]})


@pytest.mark.parametrize("case", ["missing", "mismatch"])
def test_unbound_manifest_does_not_authorize_a_path_or_hide_a_finding(app, case):
    _project(app)
    manifest = app / "package.json"
    if case == "missing":
        manifest.unlink()
    else:
        data = read(manifest)
        data["dependencies"]["bridge"] = "^2.0.0"
        write(manifest, data)
    out, _ = _scan(app, "--fail-on", "any", code=1)
    replay, state = recheck(out, [_advisory()])
    assert not state["events"]
    for folder in (out, replay):
        project = _bun(folder, {_BRIDGE, _LEAF, _DEV})
        assert "bun_manifest_" + case in project["inventory_reasons"]
        _paths(folder, {_LEAF: []})


@pytest.mark.parametrize("local", ["file:../private-secret", "link:../private-secret", "workspace:*"])
def test_unsupported_local_records_never_become_registry_packages(app, local):
    _project(app, local=local)
    scripts = {"postinstall": "never-execute-private-secret"}
    write(app.parent / "private-secret/package.json", {"name": "local", "version": "1.0.0", "scripts": scripts})
    out, _ = _scan(app, "--fail-on", "any", code=1)
    project = _bun(out, {_BRIDGE, _LEAF, _DEV})
    assert "bun_source_unsupported" in project["inventory_reasons"]
    finding, = read(out / "findings.json")
    assert finding["purl"] == _LEAF and finding["reachability"]["is_reachable"] is None


def test_doctor_is_ready_for_inventory_only_and_require_complete_records_the_gap(app, capsys):
    _project(app)
    before = snapshot(app)
    check = _check(app, capsys)
    assert check["offline_scan_ready"] and check["discovery"]["inputs"] == 1
    project, = check["projects"]
    assert project["provider"] == "bun" and project["versions"] == 3 and project["completeness"] == "partial"
    assert _UNVERIFIED in project["reasons"] and "bun.lock" in " ".join(check["hints"])
    assert check["autofix"]["profile"] is None and snapshot(app) == before
    assert _check(app, capsys, "--require-autofix", status=3) == {**check, "exit_code": 3}
    out, _ = _scan(app, "--require-complete", code=3)
    _paths(out, {_LEAF: [_BRIDGE, _LEAF]})


def test_binary_lock_is_a_discovery_gap_not_an_empty_success(app, capsys):
    _project(app)
    (app / "bun.lock").unlink()
    (app / "bun.lockb").write_bytes(b"\x00\xffprivate-secret\x00")
    check = _check(app, capsys, status=3)
    assert not check["offline_scan_ready"] and not check["projects"]
    out, summary = _scan(app, code=3)
    assert {"path": "bun.lockb", "reason": "unsupported_or_missing_lock"} in summary["skipped"]
    assert not summary["projects"] and not read(out / "findings.json")


def test_bad_jsonc_is_a_scan_error_without_executing_or_echoing_source(app, capsys):
    _project(app)
    (app / "bun.lock").write_bytes(b'{"lockfileVersion": 1, /* private-secret')
    check = _check(app, capsys, status=4)
    assert not check["offline_scan_ready"] and check["projects"][0]["status"] == "invalid"
    _, summary = _scan(app, code=4)
    assert summary["errors"] and summary["coverage"] == "unknown"


def test_linked_lock_is_skipped_before_opening_its_contents(app, monkeypatch, capsys):
    _project(app)
    lock = app / "bun.lock"
    raw = lock.read_bytes()
    redirected, original = discovery.redirected, Path.open

    def linked(info):
        # Scandir returns DirEntry stat results. Simulate a reparse point even
        # on Windows runners that cannot create real symbolic links.
        return (stat.S_ISREG(info.st_mode) and info.st_size == len(raw)) or redirected(info)

    def guard(path, *args, **kwargs):
        if path == lock:
            pytest.fail("A linked lock must not be opened")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(discovery, "redirected", linked)
    monkeypatch.setattr(Path, "open", guard)
    report = _check(app, capsys, status=3)
    assert report["discovery"]["skipped"]["linked_entry_skipped"] == 1
    out = app.parent / "out"
    assert ci.main([str(app), "--offline", "--advisories", str(app.parent / "alerts.json"), "-o", str(out)]) == 3
    summary = read(out / "summary.json")
    assert not summary["projects"] and {"path": "bun.lock", "reason": "linked_entry_skipped"} in summary["skipped"]


@pytest.mark.parametrize("mode", ["--autopilot", "--autofix"])
@pytest.mark.parametrize("other", ["npm", "pnpm"])
def test_a_second_manager_cannot_turn_a_bun_inventory_into_a_draft_job(app, capsys, other, mode):
    if other == "npm":
        _npm(app)
        _save(app, {"name": "app", "dependencies": {"demo": "^1.0.0"}}, {"demo": _registry("demo", "1.0.1")})
    else:
        _pnpm(app)
        workspace = {k: v for k, v in read(app / "package.json").items() if k in ("name", "dependencies")}
        _save(app, workspace, {name: _registry(name, "1.0.0") for name in workspace["dependencies"]})
    # The other manager by itself is eligible for automatic checks and drafts.
    lock = app / "bun.lock"
    data = lock.read_bytes()
    lock.unlink()
    assert _check(app, capsys, "--require-autofix")["autofix"]["profile"] == "node:test"
    lock.write_bytes(data)
    report = _check(app, capsys, "--require-autofix", status=3)
    assert report["autofix"]["profile"] is None
    workflows, _ = _preview(app, capsys, [str(app), *GH, mode])
    assert len(workflows) == (2 if mode == "--autopilot" else 1)
    for workflow in workflows:
        assert set(workflow["permissions"].values()) == {"read"}
        for job in workflow["jobs"].values():
            assert set(job.get("permissions", {}).values()) <= {"read"}
            for step in job["steps"]:
                inputs = step.get("with", {})
                assert not {"autofix", "github-draft", "verify-node", "allow-npm"} & inputs.keys()
                if step.get("uses", "").startswith("akiracrying/DepReach@"):
                    assert "github-token" not in inputs


def _broken_link(path, monkeypatch):
    try:
        path.symlink_to(path.parent / "missing-target")
    except OSError as exc:
        if sys.platform != "win32" or getattr(exc, "winerror", None) not in (5, 1314):
            raise
        # Windows can deny CreateSymbolicLink. Keep a real directory entry for
        # lstat, but simulate a failed follow and a reparse point in scandir.
        marker = b"unresolved" * 107
        path.write_bytes(marker)
        original, redirected = Path.stat, discovery.redirected

        def dangling(candidate, *, follow_symlinks=True):
            if candidate == path and follow_symlinks:
                return original(path.parent / "missing-target")
            return original(candidate, follow_symlinks=follow_symlinks)

        def linked(info):
            return (stat.S_ISREG(info.st_mode) and info.st_size == len(marker)) or redirected(info)

        monkeypatch.setattr(Path, "stat", dangling)
        monkeypatch.setattr(discovery, "redirected", linked)
    assert not path.exists() and discovery.redirected(path.lstat())


@pytest.mark.parametrize("lock", ["bun.lock", "bun.lockb"])
@pytest.mark.parametrize("dangling", [False, True])
def test_bun_sibling_stops_an_otherwise_eligible_npm_update(app, lock, dangling, monkeypatch):
    manifest = {"name": "app", "dependencies": {"@example/lib": "^1.0.0"}}
    write(app / "package.json", manifest)
    write(app / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": manifest, "node_modules/@example/lib": installed("1.0.0")}})
    write(app.parent / "npm.json", [release("1.1.0")])
    write(app.parent / "osv.json", [advisory()])
    _, initial = scan(app, name="preview")
    assert initial["projects"][0]["update"] == "proposed"
    if dangling:
        _broken_link(app / lock, monkeypatch)
    elif lock == "bun.lock":
        _save(app, manifest, {"@example/lib": _registry("@example/lib", "1.0.0")})
    else:
        (app / lock).write_bytes(b"\x00\xffprivate-secret")
    before = snapshot(app)
    out, summary = scan(app, "--apply")
    assert (app / "package-lock.json").read_bytes() == before[app / "package-lock.json"]
    if dangling:
        assert {"path": lock, "reason": "linked_entry_skipped"} in summary["skipped"]
        assert not (app / lock).exists() and discovery.redirected((app / lock).lstat())
    npm, = [project for project in summary["projects"] if project["provider"] == "npm"]
    assert "bun_lock_conflict" in npm["inventory_reasons"] and npm["update"] == "incomplete_inputs"
    assert not (out / npm["artifacts"] / "proposal.json").exists()
    assert not summary["applied"] and snapshot(app) == before
