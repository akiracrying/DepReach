"""Offline Cargo CI checks with authored locks, sparse index records and OSV ranges."""
import hashlib

import pytest

from scripts import ci
from tests.test_ci import read, write


_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
_OLD = "pkg:cargo/leaf@1.2.0"
_NEW = "pkg:cargo/leaf@1.2.1"
_PARENT = "pkg:cargo/outer@1.0.0"
_MANIFEST = b"""[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
outer = "1"
"""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _checksum(name, version):
    return _sha(f"synthetic {name} {version}".encode())


def _lock(schema, leaf="1.2.0"):
    return f'''version = {schema}

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "outer",
]

[[package]]
name = "leaf"
version = "{leaf}"
source = "{_SOURCE}"
checksum = "{_checksum("leaf", leaf)}"

[[package]]
name = "outer"
version = "1.0.0"
source = "{_SOURCE}"
checksum = "{_checksum("outer", "1.0.0")}"
dependencies = [
 "leaf",
]
'''.encode()


def _release(name, version, *deps):
    return {"name": name, "vers": version, "cksum": _checksum(name, version), "deps": list(deps),
            "features": {}, "yanked": False}


def _records():
    dep = {"name": "leaf", "req": "^1.2", "kind": "normal", "features": [], "optional": False,
           "default_features": True, "target": None, "registry": None}
    return [_release("outer", "1.0.0", dep), _release("leaf", "1.2.0"), _release("leaf", "1.2.1")]


def _advisory(key="TEST-OLD", introduced="1.2.0", fixed="1.2.1"):
    return {
        "id": key, "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "crates.io", "name": "leaf"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": introduced}, {"fixed": fixed}]}]}],
    }


def _project(root, schema):
    (root / "src").mkdir(parents=True)
    (root / "src/main.rs").write_bytes(b"fn main() {} // private-cargo-source\n")
    (root / "Cargo.toml").write_bytes(_MANIFEST)
    (root / "Cargo.lock").write_bytes(_lock(schema))


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or project execution")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    root = tmp_path / "source"
    _project(root, 4)
    write(tmp_path / "sparse.json", _records())
    write(tmp_path / "osv.json", [_advisory()])
    return root


def _scan(root, *opts, name="report", registry=True):
    out = root.parent / name
    releases = ["--cargo-releases", str(root.parent / "sparse.json")] if registry else []
    code = ci.main([str(root), "--offline", "--advisories", str(root.parent / "osv.json"),
                    *releases, *opts, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"]
    assert summary["projects_scanned"] == 1 and summary["versions_checked"] == 2, summary
    project, = summary["projects"]
    assert project["provider"] == "cargo" and project["manifest"] == "Cargo.lock"
    assert "cargo_features_and_target_unknown" in project["inventory_reasons"]
    assert project["completeness"] == "partial"
    assert summary["coverage"] == ("unknown" if summary["errors"] else "partial")
    for path in out.rglob("*"):
        if path.is_file():
            assert b"private-cargo-source" not in path.read_bytes()
    return out, summary


def _proposal(out):
    return read(out / "project-0001/proposal.json")


def _assert_original_path(out):
    row, = read(out / "findings.json")
    assert row["purl"] == _OLD and row["cve"] == "TEST-OLD"
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    path, = row["dependency_paths"]
    assert path["status"] == "resolved" and [step["purl"] for step in path["steps"]] == [_PARENT, _OLD]
    action, = read(out / "project-0001/plan.json")["actions"]
    instance, = action["instances"]
    assert action["purl"] == _OLD and action["candidate_version"] == "1.2.1"
    assert instance["relationship"] == "transitive" and instance["root_dependency"] == _PARENT
    assert instance["component_ref"] == path["component_ref"] and instance["partial"] is True
    return row


def test_inventory_alone_does_not_infer_registry_authorization(repo):
    out, summary = _scan(repo, registry=False)
    assert summary["exit_code"] == 0 and summary["projects"][0]["update"] == "not_requested"
    assert not summary["applied"] and not (out / "project-0001/proposal.json").exists()
    _assert_original_path(out)


def test_mixed_ecosystem_sbom_keeps_cargo_findings_without_inferring_a_lock(repo):
    root = repo.parent / "inventory-only"
    sbom = write(root / "mixed.cdx.json", {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
        "components": [
            {"type": "library", "name": "outer", "purl": "pkg:npm/outer@1.0.0", "bom-ref": "outer"},
            {"type": "library", "name": "leaf", "purl": _OLD, "bom-ref": "leaf"},
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["outer"]}, {"ref": "outer", "dependsOn": ["leaf"]},
                         {"ref": "leaf", "dependsOn": []}],
    })
    original = sbom.read_bytes()
    out = repo.parent / "mixed-report"
    code = ci.main([str(root), "--offline", "--advisories", str(repo.parent / "osv.json"),
                    "--cargo-releases", str(repo.parent / "sparse.json"), "--apply", "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == 0 and not summary["errors"] and not summary["applied"], summary["errors"]
    row, = read(out / "findings.json")
    assert row["purl"] == _OLD and row["dependency_paths"][0]["steps"][0]["purl"] == "pkg:npm/outer@1.0.0"
    assert summary["projects"][0]["update"] == "not_requested"
    assert sbom.read_bytes() == original and not (root / "Cargo.lock").exists()


@pytest.mark.parametrize("schema", [3, 4])
def test_preview_apply_and_repeat_only_change_leaf_version_and_checksum(repo, schema):
    lock = repo / "Cargo.lock"
    before, after = _lock(schema), _lock(schema, "1.2.1")
    lock.write_bytes(before)
    out, preview = _scan(repo)
    assert preview["exit_code"] == 0 and not preview["applied"] and lock.read_bytes() == before
    assert preview["releases"]["cargo"]["mode"] == "snapshot"
    assert preview["releases"]["cargo"]["sha256"] == _sha((repo.parent / "sparse.json").read_bytes())
    assert preview["projects"][0]["update"] == "proposed"
    original = _assert_original_path(out)
    proposal = _proposal(out)
    assert proposal["status"] == "proposed" and proposal["apply_eligible"] is True
    assert proposal["before_sha256"] == _sha(before) and proposal["after_sha256"] == _sha(after)
    assert proposal["manifest_sha256"] == _sha(_MANIFEST)
    assert proposal["verification"] == "metadata_only" and not proposal["archive_verified"]
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "Releases · crates.io" in html and "metadata only" in html
    assert proposal["project_tests"] == "not_run"
    action, = proposal["actions"]
    assert action["purl"] == _OLD and action["target_purl"] == _NEW
    check = proposal["rescan"]
    assert check["status"] == "passed" and not check["remaining"]
    assert check["versions_checked"] == check["instances"] == 2
    assert check["removed"] == [{"advisory": "TEST-OLD", "purl": _OLD}]
    assert check["completeness"] == "partial"
    artifacts = out / "project-0001"
    old_bom, new_bom = read(artifacts / "sbom.json"), read(artifacts / "proposed-sbom.json")
    assert {row["purl"] for row in old_bom["components"]} == {_PARENT, _OLD}
    assert {row["purl"] for row in new_bom["components"]} == {_PARENT, _NEW}
    assert new_bom["dependencies"] == old_bom["dependencies"]

    out, applied = _scan(repo, "--apply", name="applied")
    assert applied["exit_code"] == 0 and applied["applied"] == ["Cargo.lock"]
    assert lock.read_bytes() == after and (repo / "Cargo.toml").read_bytes() == _MANIFEST
    assert _assert_original_path(out) == original
    assert _proposal(out)["after_sha256"] == _sha(lock.read_bytes())
    _, final = _scan(repo, "--apply", "--fail-on", "any", name="final")
    assert final["exit_code"] == 0 and not final["findings"] and not final["applied"]
    assert lock.read_bytes() == after and (repo / "Cargo.toml").read_bytes() == _MANIFEST


@pytest.mark.parametrize("case,reason", [
    ("parent_checksum", "source_checksum_mismatch"), ("leaf_checksum", "source_checksum_mismatch"),
    ("parent_range", "dependency_range_mismatch"), ("candidate_advisory", "candidate_has_findings"),
    ("yanked", "yanked_release"), ("missing_target", "missing_release_metadata"),
])
def test_failed_cross_checks_do_not_write_a_lock_or_claim_a_rescan(repo, case, reason):
    records = _records()
    if case == "parent_checksum":
        records[0]["cksum"] = "b" * 64
    elif case == "leaf_checksum":
        records[1]["cksum"] = "c" * 64
    elif case == "parent_range":
        records[0]["deps"][0]["req"] = "=1.2.0"
    elif case == "yanked":
        records[2]["yanked"] = True
    elif case == "missing_target":
        records.pop()
    else:
        write(repo.parent / "osv.json", [_advisory(), _advisory("TEST-NEW", "1.2.1", "1.2.2")])
    write(repo.parent / "sparse.json", records)
    out, summary = _scan(repo, "--apply")
    assert summary["findings"] == 1 and not summary["applied"] and not summary["errors"]
    _assert_original_path(out)
    proposal = _proposal(out)
    assert proposal["status"] == "blocked" and proposal["reason"] == reason
    assert not proposal["apply_eligible"] and "rescan" not in proposal
    assert proposal["before_sha256"] == proposal["after_sha256"] == _sha(_lock(4))
    assert (repo / "Cargo.lock").read_bytes() == _lock(4)
    assert (repo / "Cargo.toml").read_bytes() == _MANIFEST


@pytest.mark.parametrize("requirement", [b'"=2.0.0"', b'"^1.0"'])
def test_manifest_changed_after_preview_invalidates_the_write(repo, monkeypatch, requirement):
    original = ci.prepare
    # Even a still-compatible new requirement is different from the one reviewed.
    changed = _MANIFEST.replace(b'outer = "1"', b"outer = " + requirement)
    seen = []

    def drift(*args, **kwargs):
        status, proposal = original(*args, **kwargs)
        if status == "proposed" and proposal:
            seen.append(proposal[0])
            (repo / "Cargo.toml").write_bytes(changed)
        return status, proposal

    monkeypatch.setattr(ci, "prepare", drift)
    out, summary = _scan(repo, "--apply")
    assert seen == [repo / "Cargo.lock"] and _proposal(out)["rescan"]["status"] == "passed"
    assert summary["exit_code"] == 4 and summary["errors"][0]["stage"] == "apply"
    assert not summary["applied"] and (repo / "Cargo.lock").read_bytes() == _lock(4)
    assert (repo / "Cargo.toml").read_bytes() == changed


def test_changed_dependency_edges_in_preview_are_caught_by_independent_rescan(repo, monkeypatch):
    from scripts import cargo_fix
    original = cargo_fix.propose_updates
    seen = []

    def graph_drift(*args, **kwargs):
        updated, evidence = original(*args, **kwargs)
        if evidence["status"] == "proposed":
            seen.append(updated)
            # Keep the same component list but change the root's dependency.
            updated = updated.replace(b' "outer",', b' "leaf",')
            evidence["after_sha256"] = _sha(updated)
        return updated, evidence

    monkeypatch.setattr(cargo_fix, "propose_updates", graph_drift)
    out, summary = _scan(repo, "--apply")
    assert seen == [_lock(4, "1.2.1")]
    assert summary["exit_code"] == 4 and summary["errors"][0]["stage"] == "proposal"
    assert not summary["applied"] and (repo / "Cargo.lock").read_bytes() == _lock(4)
    assert not (out / "project-0001/proposed-sbom.json").exists()
    _assert_original_path(out)


@pytest.mark.parametrize("flag,expected", [("--require-complete", 3), ("--fail-on=high", 1)])
def test_policy_is_evaluated_on_original_inputs_even_after_a_clean_rescan(repo, flag, expected):
    out, summary = _scan(repo, "--apply", flag)
    assert _proposal(out)["rescan"]["status"] == "passed"
    assert summary["exit_code"] == expected and not summary["applied"]
    assert (repo / "Cargo.lock").read_bytes() == _lock(4)


def test_same_lock_in_base_checkout_remains_read_only(repo):
    base = repo.parent / "base"
    _project(base, 4)
    out, summary = _scan(repo, "--base-root", str(base), "--new-only", "--fail-on=any")
    assert summary["exit_code"] == 0 and summary["comparison"]["unchanged"] == 1
    assert summary["projects"][0]["update"] == "proposed" and not summary["applied"]
    assert read(out / "base/summary.json")["projects"][0]["update"] == "not_requested"
    assert read(out / "base/findings.json") == read(out / "findings.json")
    assert (base / "Cargo.lock").read_bytes() == (repo / "Cargo.lock").read_bytes() == _lock(4)


@pytest.mark.parametrize("offline", [True, False])
def test_network_and_snapshot_controls_do_not_overlap(repo, capsys, offline):
    out = repo.parent / "invalid"
    conflict = ["--offline"] if offline else ["--cargo-releases", str(repo.parent / "sparse.json")]
    with pytest.raises(SystemExit) as exc:
        ci.main([str(repo), "--allow-cargo", *conflict, "-o", str(out)])
    stderr = capsys.readouterr().err
    assert exc.value.code == 2 and "--allow-cargo" in stderr and "unrecognized arguments" not in stderr
    assert not out.exists()


def test_invalid_release_snapshot_does_not_fall_back_to_a_partial_catalog(repo):
    records = _records()
    records[2]["cksum"] = "private-cargo-checksum"
    snapshot = write(repo.parent / "sparse.json", records)
    out = repo.parent / "invalid-index"
    code = ci.main([str(repo), "--offline", "--advisories", str(repo.parent / "osv.json"),
                    "--cargo-releases", str(snapshot), "--apply", "-o", str(out)])
    assert code == 4
    report = read(out / "summary.json")
    assert report["errors"] and not report["applied"]
    assert (repo / "Cargo.lock").read_bytes() == _lock(4)
    assert (repo / "Cargo.toml").read_bytes() == _MANIFEST
    assert not any(b"private-cargo-checksum" in path.read_bytes() for path in out.rglob("*") if path.is_file())
