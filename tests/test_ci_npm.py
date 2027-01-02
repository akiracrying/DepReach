"""Exercise the npm CI boundary with authored manifests and offline provider doubles."""
import base64
import hashlib
import json

import pytest

from scripts import ci, ci_data


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def read(path):
    return json.loads(path.read_bytes())


def release(version):
    name = "@example/lib"
    digest = base64.b64encode(hashlib.sha512(version.encode()).digest()).decode()
    return {"name": name, "version": version,
            "dist": {"tarball": f"https://registry.npmjs.org/{name}/-/lib-{version}.tgz",
                     "integrity": "sha512-" + digest}}


def installed(version):
    dist = release(version)["dist"]
    return {"version": version, "resolved": dist["tarball"], "integrity": dist["integrity"]}


def advisory():
    return {"id": "TEST-001", "affected": [{"package": {"ecosystem": "npm", "name": "@example/lib"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.1.0"}]}]}]}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls or project execution in fixture scans")

    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    root = tmp_path / "source"
    root.mkdir()
    package = {"name": "app", "dependencies": {"parent": "^2", "@example/lib": "1.x"},
               "scripts": {"preinstall": "never-execute-this"}}
    write(root / "package.json", package)
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": {"name": package["name"], "dependencies": package["dependencies"]},
        "node_modules/parent": {"version": "2.0.0", "dependencies": {"@example/lib": "^1"},
                                "resolved": "https://user:secret@private.invalid/parent"},
        "node_modules/@example/lib": installed("1.0.0"),
        "node_modules/parent/node_modules/@example/lib": installed("1.0.0"),
    }})
    write(tmp_path / "osv.json", [advisory()])
    write(tmp_path / "npm.json", [release("1.1.0")])
    return root


def scan(root, *opts, name="out", network=False):
    out = root.parent / name
    registry = ["--allow-npm"] if network else ["--offline", "--npm-releases", str(root.parent / "npm.json")]
    code = ci.main([str(root), "-o", str(out), "--advisories", str(root.parent / "osv.json"), *registry, *opts])
    report = read(out / "summary.json")
    assert code == report["exit_code"]
    for path in out.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert b"secret" not in contents and b"never-execute-this" not in contents
    return out, report


@pytest.mark.parametrize("target,direct,nested,via_parent", [
    pytest.param("@example/lib", "1.0.0", "1.1.0", False, id="direct-vulnerable"),
    pytest.param("@example/lib", "1.1.0", "1.0.0", True, id="nested-vulnerable"),
    pytest.param("@example/other", "0.9.0", "1.0.0", True, id="wrong-lock-name"),
    pytest.param(None, "0.9.0", "1.0.0", True, id="missing-alias"),
])
def test_alias_advisory_paths(repo, target, direct, nested, via_parent):
    package = {"name": "app", "dependencies": {"friendly": f"npm:@example/lib@{direct}", "parent": "2.0.0"}}
    parent = "node_modules/parent"
    child = parent + "/node_modules/@example/lib"
    alias = "node_modules/friendly"
    packages = {
        "": package,
        parent: {"version": "2.0.0", "dependencies": {"@example/lib": nested}},
        child: installed(nested),
    }
    if target:
        packages[alias] = {"name": target, "version": direct}
    write(repo / "package.json", package)
    write(repo / "package-lock.json", {"lockfileVersion": 3, "packages": packages})

    out, _ = scan(repo)
    finding, = read(out / "findings.json")
    assert finding["purl"] == "pkg:npm/%40example/lib@1.0.0"
    path, = finding["installation_paths"]
    expected = [parent, child] if via_parent else [alias]
    assert finding["component_refs"] == [path["component_ref"]] == ["npm-instance:" + expected[-1]]
    assert path["status"] == "resolved"
    assert [step["to"] for step in path["steps"]] == expected
    step = path["steps"][-1]
    assert step["declared_name"] == ("@example/lib" if via_parent else "friendly")
    assert step["name"] == "@example/lib" and step["version"] == "1.0.0"
    if target is None:
        assert not path["tree_complete"] and "incomplete_lock_tree" in path["reasons"]


def test_offline_preview_apply_and_repeated_scan(repo):
    lock = repo / "package-lock.json"
    package = (repo / "package.json").read_bytes()
    before = lock.read_bytes()
    output, preview = scan(repo)
    assert preview["exit_code"] == 0 and not preview["applied"] and lock.read_bytes() == before
    assert preview["advisories"]["mode"] == preview["releases"]["npm"]["mode"] == "snapshot"
    assert preview["projects"][0]["update"] == "proposed"
    findings = read(output / "findings.json")
    assert len(findings) == 1 and len(findings[0]["component_refs"]) == 2
    assert sorted(len(p["steps"]) for p in findings[0]["installation_paths"]) == [1, 2]
    original = read(output / "project-0001/sbom.json")
    assert len(original["components"]) == 3

    output, applied = scan(repo, "--apply", name="applied")
    assert applied["exit_code"] == 0 and applied["applied"] == ["package-lock.json"]
    assert (repo / "package.json").read_bytes() == package
    expected = json.loads(before)
    for location in ("node_modules/@example/lib", "node_modules/parent/node_modules/@example/lib"):
        expected["packages"][location] = installed("1.1.0")
    assert read(lock) == expected
    proposal = read(output / "project-0001/proposal.json")
    assert proposal["before_sha256"] == hashlib.sha256(before).hexdigest()
    assert proposal["after_sha256"] == hashlib.sha256(lock.read_bytes()).hexdigest()
    assert proposal["status"] == "proposed" and proposal["project_tests"] == "not_run"
    check = proposal["rescan"]
    assert check["status"] == "passed" and check["remaining"] == []
    assert check["instances"] == 3 and check["versions_checked"] == 2
    assert check["removed"] == [{"advisory": "TEST-001", "purl": "pkg:npm/%40example/lib@1.0.0"}]
    proposed_bom = read(output / "project-0001/proposed-sbom.json")
    assert proposed_bom["dependencies"] == original["dependencies"]
    assert read(output / "findings.json") == findings
    _, final = scan(repo, "--apply", "--fail-on", "any", name="final")
    assert final["exit_code"] == 0 and not final["findings"] and not final["applied"]
    assert final["projects"][0]["update"] == "no_changes"


def test_peer_conflict_refuses_every_copy(repo):
    lock = repo / "package-lock.json"
    data = read(lock)
    data["packages"][""]["dependencies"]["plugin"] = "1"
    data["packages"]["node_modules/plugin"] = {"version": "1.0.0", "peerDependencies": {"@example/lib": "~1.0.0"}}
    write(repo / "package.json", data["packages"][""])
    write(lock, data)
    before = lock.read_bytes()
    output, summary = scan(repo, "--apply")
    proposal = read(output / "project-0001/proposal.json")
    assert summary["findings"] == 1 and not summary["applied"]
    assert proposal["status"] == "blocked" and proposal["reason"] == "dependency_range_mismatch"
    assert lock.read_bytes() == before


@pytest.mark.parametrize("fail", [False, True])
def test_explicit_npm_lookup_only_contacts_fixed_metadata_endpoint(repo, monkeypatch, fail):
    calls = []

    def metadata(url, payload=None):
        calls.append((url, payload))
        if fail:
            raise RuntimeError("secret")
        return release("1.1.0")

    monkeypatch.setattr(ci_data, "_fetch_json", metadata)
    lock = repo / "package-lock.json"
    before = lock.read_bytes()
    output, report = scan(repo, "--apply", network=True)
    assert calls == [("https://registry.npmjs.org/@example%2Flib/1.1.0", None)]
    assert report["releases"]["npm"]["mode"] == "network" and report["findings"] == 1
    proposal = read(output / "project-0001/proposal.json")
    if fail:
        assert proposal["status"] == "blocked" and proposal["reason"] == "lookup_failed"
        assert not report["applied"] and lock.read_bytes() == before
    else:
        assert report["applied"] == ["package-lock.json"] and lock.read_bytes() != before


def test_offline_conflicts_with_registry_network(repo):
    with pytest.raises(SystemExit) as exc:
        ci.main([str(repo), "--offline", "--allow-npm"])
    assert exc.value.code == 2


def test_candidate_has_another_advisory(repo):
    record = {"id": "TEST-002", "affected": [
        {"package": {"ecosystem": "npm", "name": "@example/lib"}, "versions": ["1.1.0"]}]}
    write(repo.parent / "osv.json", [advisory(), record])
    lock = repo / "package-lock.json"
    before = lock.read_bytes()
    output, report = scan(repo, "--apply")
    assert report["findings"] == 1 and not report["applied"]
    assert read(output / "project-0001/proposal.json")["reason"] == "candidate_has_findings"
    assert lock.read_bytes() == before


def test_additional_finding_during_full_rescan_aborts_apply(repo, monkeypatch):
    original = ci_data.Advisories.checked

    def changed(self, purl):
        if purl == "pkg:npm/parent@2.0.0":
            return [{"purl": purl, "cve": "TEST-LATE"}]
        return original(self, purl)

    monkeypatch.setattr(ci_data.Advisories, "checked", changed)
    lock = repo / "package-lock.json"
    before = lock.read_bytes()
    output, report = scan(repo, "--apply")
    assert report["exit_code"] == 4 and report["errors"][0]["stage"] == "proposal"
    assert report["findings"] == 1 and not report["applied"]
    assert read(output / "project-0001/proposal.json")["status"] == "error"
    assert lock.read_bytes() == before


def test_failed_advisory_provider_does_not_clear_a_scan(repo):
    write(repo.parent / "osv.json", {"error": "secret"})
    lock = repo / "package-lock.json"
    before = lock.read_bytes()
    _, report = scan(repo, "--apply")
    assert report["exit_code"] == 4 and report["errors"][0]["stage"] == "advisories"
    assert not report["applied"] and lock.read_bytes() == before
