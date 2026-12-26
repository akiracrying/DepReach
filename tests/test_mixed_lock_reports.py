"""Replay scoped lock inventories without the checkout and preserve service identity."""
import hashlib
import shutil

import pytest

from scripts import ci, ci_diff, fleet, watch
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_profile import _python
from tests.test_fleet import offline
from tests.test_mixed_locks import services


_SERVICES = {
    "rust": ("cargo", "pkg:cargo/demo@1.2.3", "crates.io", "demo"),
    "net": ("nuget", "pkg:nuget/Demo@1.2.3", "NuGet", "Demo"),
    "ruby": ("bundler", "pkg:gem/demo@1.2.3", "RubyGems", "demo"),
    "php": ("composer", "pkg:composer/example/demo@1.2.3", "Packagist", "example/demo"),
}


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("A scoped lock scan must not resolve updates, run project tests or deliver a draft")

    for function in ("scripts.ci_data.Releases.lookup", "scripts.ci_data.NpmReleases.lookup",
                     "scripts.cargo_registry.CargoReleases.lookup", "scripts.isolated_tests.run_checks",
                     "scripts.github_pr.submit"):
        monkeypatch.setattr(function, forbidden)
    root = tmp_path / "source"
    manifests = services(root)
    _python(root / "services/api")
    return root, manifests


def _dev_packages(root, *, mode="independent"):
    directory = root / "services/php"
    lock = read(directory / "composer.lock")
    manifest = read(directory / "composer.json")
    lock["packages-dev"] = [{"name": "example/dev", "version": "1.2.3"}]
    manifest["require-dev"] = {"example/dev": "1.2.3"}
    if mode == "dev_only":
        lock["packages"] = []
        manifest["require"] = {}
    if mode == "missing_child":
        lock["packages"][0]["require"] = {"example/dev": "1.2.3"}
    write(directory / "composer.lock", lock)
    write(directory / "composer.json", manifest)


def _scan(root, db, folder, name, *, omit_dev=False):
    flags = ["--omit-dev"] if omit_dev else []
    assert ci.main([str(root), "--scan-directory", "services/" + name, "--offline",
                    "--advisories", str(db), *flags, "-o", str(folder)]) == 0


def _check_report(folder, name, filename, omit_dev):
    provider, purl, _, _ = _SERVICES[name]
    directory = "services/" + name
    summary = read(folder / "summary.json")
    assert summary["project_directory"] == directory and summary["projects_scanned"] == 1
    assert not summary["skipped"] and not summary["applied"] and "delivery" not in summary
    project, = summary["projects"]
    assert (project["provider"], project["manifest"], project["packages"]) == (provider, filename, [purl])
    assert summary["include_dev"] is (not omit_dev)
    assert ("dev_scope_not_distinguishable" in project["inventory_reasons"]) == (omit_dev and name != "php")
    assert project["update"] == "not_requested"
    assert not any((folder / path).exists() for path in
                   ("project-0001/proposal.json", "verification.json", "delivery.json"))
    finding, = read(folder / "findings.json")
    assert (finding["purl"], finding["manifest"], finding["cve"]) == (purl, filename, "TEST-" + name.upper())
    assert finding["component_refs"] == [f"depreach:{provider}:1"]
    risk, = read(folder / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["purl"] == purl
    result, = read(folder / "results.sarif")["runs"][0]["results"]
    uri = directory + "/" + filename
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == uri
    assert result["partialFingerprints"] == {"depreachFinding/v1": ci_diff.fingerprint(dict(finding, manifest=uri))}
    return result["partialFingerprints"]


@pytest.mark.parametrize("omit_dev", [False, True])
def test_scoped_lock_reports_can_be_rechecked_and_combined_offline(workspace, tmp_path, omit_dev):
    root, manifests = workspace
    if omit_dev:
        _dev_packages(root)
    records = [{"id": "TEST-" + name.upper(),
                "affected": [{"package": {"ecosystem": ecosystem, "name": package}, "versions": ["1.2.3"]}]}
               for name, (_, _, ecosystem, package) in _SERVICES.items()]
    db = write(tmp_path / "osv.json", records)
    scans, reports = tmp_path / "scans", tmp_path / "rechecks"
    before = snapshot(root)
    for name in _SERVICES:
        _scan(root, db, scans / name, name, omit_dev=omit_dev)
    assert snapshot(root) == before
    root.rename(tmp_path / "retired")
    saved = snapshot(scans)
    for name in _SERVICES:
        filename = manifests["services/" + name]
        identity = _check_report(scans / name, name, filename, omit_dev)
        out = reports / name
        assert watch.main([str(scans / name), "--offline", "--advisories", str(db), "-o", str(out)]) == 0
        state = read(out / "watch.json")
        assert state["project_directory"] == "services/" + name and not state["events"]
        assert _check_report(out, name, filename, omit_dev) == identity
    assert snapshot(scans) == saved

    view = tmp_path / "view"
    assert fleet.main([str(reports), "-o", str(view), "--fail-on", "any"]) == 1
    report = read(view / "fleet.json")
    assert report["counts"]["available"] == report["counts"]["projects"] == report["counts"]["findings"] == 4
    assert report["coverage"] == "partial" and report["counts"]["partial"] == 4
    assert report["counts"]["unavailable"] == report["counts"]["unconfirmed"] == 0
    assert {(item["name"], item["source"]) for item in report["services"]} == {
        (name, "watch") for name in _SERVICES}
    assert len(report["groups"]) == 4
    for group in report["groups"]:
        occurrence, = group["occurrences"]
        name = occurrence["service"]
        assert (group["purl"], group["advisory"]) == (_SERVICES[name][1], "TEST-" + name.upper())
        assert occurrence["manifest"] == manifests["services/" + name]
        assert occurrence["instances"] == 1 and occurrence["state"] == "current"


@pytest.mark.parametrize("mode", ["dev_only", "missing_child"])
def test_scoped_composer_rejects_empty_or_broken_production_graph_before_lookup(workspace, tmp_path, mode, monkeypatch):
    root, _ = workspace
    _dev_packages(root, mode=mode)
    db = write(tmp_path / "empty.json", [])
    # This is an eligible scan service until the dev packages are omitted.
    _scan(root, db, tmp_path / "all", "php")
    before = snapshot(root)

    def forbidden(*args, **kwargs):
        pytest.fail("Check the selected graph before advisory access")

    monkeypatch.setattr("scripts.ci_data.Advisories.prefetch", forbidden)
    monkeypatch.setattr("scripts.ci_data.Advisories.lookup", forbidden)
    out = tmp_path / "production"
    assert ci.main([str(root), "--scan-directory", "services/php", "--offline", "--omit-dev",
                    "--advisories", str(db), "-o", str(out)]) == 4
    summary = read(out / "summary.json")
    assert summary["errors"] and not summary["applied"] and "delivery" not in summary
    assert snapshot(root) == before


def _tamper(folder, change):
    summary = read(folder / "summary.json")
    project, = summary["projects"]
    sbom = folder / "project-0001/sbom.json"
    if change == "directory":
        summary["project_directory"] = "../private-input"
    elif change == "provider":
        project["provider"] = "cargo" if project["provider"] != "cargo" else "nuget"
    elif change == "update":
        project["update"] = "blocked"
    elif change == "applied":
        summary["applied"] = [project["manifest"]]
    elif change == "delivery":
        summary["delivery"] = {"status": "created"}
    elif change == "verification":
        summary["verification"] = "passed"
    elif change == "coverage":
        project.update(completeness="complete", inventory_reasons=[])
    elif change == "dev_scope":
        project["inventory_reasons"].append("dev_scope_not_distinguishable")
    elif change == "edges":
        bom = read(sbom)
        # All except Composer require a connected graph. Composer's lock
        # has no root requirements and must not invent this relationship.
        bom["dependencies"] = ([{"ref": "depreach:root", "dependsOn": [bom["components"][0]["bom-ref"]]}]
                               if project["provider"] == "composer" else [])
        write(sbom, bom)
    elif change in ("root", "ref"):
        bom = read(sbom)
        original = (bom["metadata"]["component"] if change == "root" else bom["components"][0])["bom-ref"]
        replacement = "depreach:alternate-root" if change == "root" else f'depreach:{project["provider"]}:2'
        # Rewrite all adjacent edges as well so generic reference checks pass.
        sbom.write_bytes(sbom.read_bytes().replace(original.encode(), replacement.encode()))
    else:
        bom = read(sbom)
        component, = bom["components"]
        if change == "purl":
            component.update(purl="pkg:pypi/demo@1.2.3", name="demo")
            component.pop("group", None)
        elif change == "namespace":
            kind, coordinate = component["purl"].split("/", 1)
            component["purl"] = kind + "/vendor/" + coordinate
            component["group"] = "vendor/example" if kind == "pkg:composer" else "vendor"
        elif change == "qualifier":
            component["purl"] += "?arch=x64"
        else:
            assert change == "subpath"
            component["purl"] += "#src"
        project["packages"] = [component["purl"]]
        write(sbom, bom)
    project["sbom_sha256"] = hashlib.sha256(sbom.read_bytes()).hexdigest()
    write(folder / "summary.json", summary)


@pytest.mark.parametrize("name", _SERVICES)
def test_reject_inconsistent_scoped_lock_report(workspace, tmp_path, name, monkeypatch):
    root, _ = workspace
    original = tmp_path / "scan"
    # No findings can bind the original provider, package or component ref.
    db = write(tmp_path / "empty.json", [])
    _scan(root, db, original, name)
    reports = tmp_path / "reports"
    assert watch.main([str(original), "--offline", "--advisories", str(db), "-o", str(reports / "valid")]) == 0
    monkeypatch.setattr(watch, "Advisories", lambda *a, **kw: pytest.fail("Validate saved scope before lookup"))
    cases = ("directory", "provider", "purl", "namespace", "qualifier", "subpath", "root", "ref",
             "edges", "coverage", "dev_scope", "update", "applied", "delivery", "verification")
    for change in cases:
        altered = shutil.copytree(original, reports / change)
        _tamper(altered, change)
        out = tmp_path / "recheck" / change
        assert watch.main([str(altered), "--offline", "--advisories", str(db), "-o", str(out)]) == 4, change
        state = read(out / "watch.json")
        assert state["error"]["stage"] == "previous_report" and not state["events"], change
        assert "private-input" not in str(state) and "project_directory" not in state
    view = tmp_path / "view"
    assert fleet.main([str(reports), "-o", str(view)]) == 4
    report = read(view / "fleet.json")
    assert report["counts"]["available"] == 1 and not report["groups"]
    assert {item["name"] for item in report["services"] if item["status"] == "unavailable"} == set(cases)
