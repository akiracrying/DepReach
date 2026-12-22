"""Recheck one synthetic service after removing the checkout from the report path."""
import hashlib
from copy import deepcopy

import pytest
from packaging.markers import default_environment

from scripts import ci, ci_diff
from tests.test_ci_profile import _npm, _python
from tests.test_pnpm_profile import _project as _pnpm
from tests.test_watch import advisory, read, recheck, write


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    default_environment()  # Cache the Windows platform probe first.

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package metadata, project tests or draft delivery expected")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen",
                      "scripts.ci_data.Releases.lookup", "scripts.ci_data.NpmReleases.lookup",
                      "scripts.github_pr.submit", "scripts.isolated_tests.run_checks"):
        monkeypatch.setattr(operation, forbidden)


def _service(tmp_path, directory):
    root = tmp_path / "workspace"
    _npm(root / "web")
    _python(root / "services/api")
    node = directory == "web"
    # Exercise the actual scoped CLI. It requires draft flags, but these
    # authored advisories have no fix and all external operations are barred.
    flags = (["--verify-node", "--allow-npm", "--download-npm-archives"] if node else
             ["--verify-python", "unittest", "--allow-pypi", "--download-wheels"])
    row = advisory()
    if node:
        row["affected"][0]["package"]["ecosystem"] = "npm"
    snapshot = write(tmp_path / "osv.json", [row])
    out = tmp_path / "service"
    code = ci.main([str(root), "--advisories", str(snapshot), "--project-directory", directory,
                    "--github-draft", *flags, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == 0 and summary["project_directory"] == directory and summary["findings"] == 1, summary
    root.rename(tmp_path / "removed")
    return out, row


def _result(run, directory, manifest):
    assert read(run / "summary.json")["project_directory"] == directory
    finding, = read(run / "findings.json")
    assert finding["manifest"] == manifest and finding["fingerprint"] == ci_diff.fingerprint(finding)
    result, = read(run / "results.sarif")["runs"][0]["results"]
    uri = directory + "/" + manifest
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri
    assert result["partialFingerprints"] == {"depreachFinding/v1": ci_diff.fingerprint(dict(finding, manifest=uri))}
    return result["partialFingerprints"]


@pytest.mark.parametrize("directory,manifest", [("services/api", "requirements.txt"), ("web", "package-lock.json")])
def test_scoped_report_replays_without_double_prefixing_or_losing_open_risk(tmp_path, directory, manifest):
    original, record = _service(tmp_path, directory)
    digest = _result(original, directory, manifest)
    current = original
    for name in ("once", "twice"):
        current, state = recheck(current, [record], name)
        assert state["project_directory"] == directory and not state["events"]
        assert _result(current, directory, manifest) == digest
        assert read(current / "diff.json")["unchanged"][0]["manifest"] == manifest
        assert f"service `{directory}`" in (current / "summary.md").read_text(encoding="utf-8")
    missing, state = recheck(current, [], "missing")
    assert state["project_directory"] == directory and state["unconfirmed"] == 1
    event, = state["events"]
    assert event["kind"] == "advisory_unconfirmed" and event["manifest"] == manifest
    assert not read(missing / "results.sarif")["runs"][0]["results"]
    restored, state = recheck(missing, [record], "restored")
    assert state["unconfirmed"] == 0 and not state["events"]
    assert _result(restored, directory, manifest) == digest


@pytest.mark.parametrize("invalid", [
    None, False, [], "", ".", "../private-input", "/private-input", "private-input/sub dir",
    "private-input\n# title", "private-input`", "private-input\\bad", "one/two/three/four/private-input",
])
def test_reject_unsafe_scope_before_advisory_access(tmp_path, capsys, monkeypatch, invalid):
    original, _ = _service(tmp_path, "services/api")
    summary = read(original / "summary.json")
    write(original / "summary.json", dict(summary, project_directory=invalid))
    monkeypatch.setattr("scripts.watch.Advisories", lambda *a, **k: pytest.fail("Must check saved scope first"))
    capsys.readouterr()
    output, state = recheck(original, [], code=4)
    assert state["error"]["stage"] == "previous_report" and "project_directory" not in state
    assert "private-input" not in "".join(capsys.readouterr()) + str(state)
    assert not (output / "summary.md").exists()


@pytest.mark.parametrize("change", ["provider", "manifest", "both", "skipped", "multiple"])
def test_saved_scope_requires_one_matching_root_inventory(tmp_path, change):
    root = tmp_path / "workspace"
    _python(root / "nested" if change == "manifest" else root)
    if change == "multiple":
        _npm(root / "web")
    elif change == "skipped":
        (root / "package.json").write_bytes(b"{}")
    original = tmp_path / "scan"
    empty = write(tmp_path / "empty.json", [])
    assert ci.main([str(root), "--offline", "--advisories", str(empty), "-o", str(original)]) == 0
    # Establish that the underlying report and its artifacts are valid
    # before claiming this is a single, service-local root inventory.
    recheck(original, [], "unscoped")
    summary = read(original / "summary.json")
    summary["project_directory"] = "services/api"
    if change == "provider":
        summary["projects"][0]["provider"] = "npm"
    elif change == "both":
        summary["projects"][0].update(provider="npm", manifest="package-lock.json")
    write(original / "summary.json", summary)
    _, state = recheck(original, [], code=4)
    assert state["error"]["stage"] == "previous_report" and not state["events"]


@pytest.mark.parametrize("provider", ["npm", "pnpm"])
@pytest.mark.parametrize("change", ["provider", "root", "instance", "identity"])
def test_scoped_npm_and_pnpm_share_purls_but_not_instance_refs(tmp_path, monkeypatch, provider, change):
    root = tmp_path / "workspace"
    _npm(root / "npm")
    _pnpm(root / "pnpm")
    original = tmp_path / "scan"
    empty = write(tmp_path / "empty.json", [])
    assert ci.main([str(root), "--advisories", str(empty), "--project-directory", provider,
                    "--github-draft", "--verify-node", "--allow-npm", "--download-npm-archives",
                    "-o", str(original)]) == 0
    # No findings can pin the manifest name. Both the scan and watch SBOM
    # still have to identify the original provider and its installed copies.
    replay, _ = recheck(original, [], "replay")
    recheck(replay, [], "repeat")
    summary = read(replay / "summary.json")
    project, = summary["projects"]
    assert project["provider"] == provider and project["findings"] == 0
    if change == "provider":
        if provider == "npm":
            project.update(provider="pnpm", manifest="pnpm-lock.yaml")
        else:
            project.update(provider="npm", manifest="package-lock.json")
    else:
        path = replay / project["artifacts"] / "sbom.json"
        bom = read(path)
        if change == "root":
            old = bom["metadata"]["component"]["bom-ref"]
            new = "depreach:root" if provider == "npm" else "npm-instance:root"
        else:
            old = next(c["bom-ref"] for c in bom["components"] if c["name"] == "demo")
            use_npm = (provider == "npm") == (change == "identity")
            new = "npm-instance:node_modules/other" if use_npm else "depreach:pnpm:" + "a" * 64
        # Also update all edge endpoints and the SBOM hash so only the
        # provider-specific identity contract can reveal the mismatch.
        original_bytes = path.read_bytes()
        assert old != new and old.encode() in original_bytes
        path.write_bytes(original_bytes.replace(old.encode(), new.encode()))
        project["sbom_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    write(replay / "summary.json", summary)
    monkeypatch.setattr("scripts.watch.Advisories", lambda *a, **k: pytest.fail("Validate scope first"))
    _, state = recheck(replay, [], "rejected", code=4)
    assert state["error"]["stage"] == "previous_report" and not state["events"]


@pytest.mark.parametrize("scope", ["services/other", "services/API", None])
def test_directory_change_addition_or_removal_cannot_pair_identical_findings(tmp_path, scope):
    original, _ = _service(tmp_path, "services/api")
    run = {"summary": read(original / "summary.json"), "findings": read(original / "findings.json")}
    changed = deepcopy(run)
    if scope is None:
        del changed["summary"]["project_directory"]
    else:
        changed["summary"]["project_directory"] = scope
    for before, after in ((run, changed), (changed, run)):
        diff = ci_diff.compare_runs(before, after)
        assert not diff["comparable"] and diff["coverage_regressions"] == [
            {"manifest": None, "reason": "directory_scope_changed"}]
        assert not any(diff[k] for k in ("unchanged", "new", "resolved", "new_advisories",
                                        "added_instances", "removed_instances"))
        assert sorted(item["diff_side"] for item in diff["uncertain"]) == ["base", "head"]
    assert len(ci_diff.compare_runs(run, run)["unchanged"]) == 1
