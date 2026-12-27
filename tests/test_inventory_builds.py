"""Offline end-to-end inventory checks for declarations, selected builds and SBOMs."""
from pathlib import Path

import pytest

from scripts import ci
from tests import test_ci_gradle as gradle, test_ci_pub_build as pub, test_ci_swift_build as swift
from tests.test_ci import read, write
from tests.test_ci_hex import _pin
from tests.test_ci_mobile import record, SWIFT
from tests.test_ci_spdx import _scan, document
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")


def _hit(out, purl):
    finding, = [r for r in read(out / "findings.json") if r["purl"] == purl]
    assert finding["installed_version"] == purl.rsplit("@", 1)[1]
    assert finding["reachability"]["status"] == "unsupported"
    assert finding["reachability"]["is_reachable"] is None
    return finding


def _route(finding, *expected):
    path, = finding["dependency_paths"]
    assert path["status"] == ("resolved" if expected else "unknown")
    assert [s["purl"] for s in path["steps"]] == list(expected)


@pytest.mark.parametrize("adapter", ["gradle", "pub", "swift"])
def test_selected_graph_binds_the_exact_transitive_version(tmp_path, adapter):
    prepare, purl = {
        "gradle": (gradle._prepare, "pkg:maven/org.demo/codec@1.2.3"),
        "pub": (pub._prepare, "pkg:pub/codec@1.2.3"),
        "swift": (swift._prepare, SWIFT),
    }[adapter]
    args = prepare(tmp_path)
    assert ci.main([*args, "--fail-on", "any"]) == 1
    finding = _hit(Path(args[-1]), purl)
    evidence = finding[adapter + "_build_evidence"]
    if adapter == "gradle":
        evidence, = [i for i in evidence["instances"] if i["status"] == "selected"]
    assert evidence["status"] == "selected" and evidence["component_ref"] in finding["component_refs"]
    if adapter == "pub":
        evidence, = [p for p in evidence["paths"] if p["scope"] == "main"]
    parent, leaf = evidence["steps"]
    assert parent["purl"] != purl and leaf["purl"] == purl


def test_private_hex_package_is_not_the_public_release(tmp_path):
    source, out = tmp_path / "source", tmp_path / "out"
    source.mkdir()
    entry = _pin("local", "public_codec", repo="hexpm:private")
    (source / "mix.lock").write_text("%{" + entry + "}", encoding="utf-8")
    snapshot = write(tmp_path / "osv.json", [record("Hex", "public_codec")])
    assert ci.main([str(source), "--offline", "--advisories", str(snapshot), "-o", str(out)]) == 3
    summary = read(out / "summary.json")
    project, = summary["projects"]
    assert "hex_non_public_registry" in project["inventory_reasons"]
    assert project["packages"] == [] and summary["versions_checked"] == 0
    assert not read(out / "findings.json")


def _nuget(tmp_path, name, data, *, versions=True):
    source, out = tmp_path / "source", tmp_path / "out"
    source.mkdir()
    if name.endswith(".json"):
        write(source / name, data)
    else:
        (source / name).write_text(data, encoding="utf-8")
    snapshot = write(tmp_path / "osv.json", [record("NuGet", "Codec")])
    args = [str(source), "--offline", "--advisories", str(snapshot), "--fail-on", "any", "-o", str(out)]
    assert ci.main(args) == (1 if versions else 3)
    project, = read(out / "summary.json")["projects"]
    assert project["manifest"] == name
    assert project["lookup_issues"] == ([] if versions else ["no_versioned_components"])
    assert project["provider"] == ("nuget" if name.endswith(".json") else "nuget-xml")
    return out, project


@pytest.mark.parametrize("same_target", [True, False])
def test_nuget_child_needs_a_parent_in_the_same_target(tmp_path, same_target):
    gateway = {"type": "Direct", "resolved": "2.0.0", "dependencies": {"Codec": "1.2.3"}}
    lock = {"net8.0": {"Gateway": gateway}, "net9.0": {}}
    lock["net8.0" if same_target else "net9.0"]["Codec"] = {"type": "Transitive", "resolved": "1.2.3"}
    out, project = _nuget(tmp_path, "packages.lock.json", {"version": 2, "dependencies": lock})
    purl = "pkg:nuget/Codec@1.2.3"
    assert project["packages"] == [purl, "pkg:nuget/Gateway@2.0.0"]
    assert ("missing_dependency" in project["inventory_reasons"]) is (not same_target)
    expected = ["pkg:nuget/Gateway@2.0.0", purl] if same_target else []
    _route(_hit(out, purl), *expected)


@pytest.mark.parametrize("name", ["app.fsproj", "packages.config"])
@pytest.mark.parametrize("exact", [True, False])
def test_only_exact_declarations_receive_advisories(tmp_path, name, exact):
    if name == "packages.config":
        version = "1.2.3" if exact else "[1.2.3,2)"
        data = f'<packages><package id="Codec" version="{version}" targetFramework="net461" /></packages>'
        reason = "nuget_package_unmodeled"
    else:
        version = "[1.2.3]" if exact else "1.2.3"
        data = f'<Project><ItemGroup><PackageReference Include="Codec" Version="{version}"/></ItemGroup></Project>'
        reason = "nuget_minimum_version_only"
    out, project = _nuget(tmp_path, name, data, versions=exact)
    assert read(out / project["artifacts"] / "inventory.json")["evidence"] == "declaration"
    if not exact:
        assert reason in project["inventory_reasons"] and not project["packages"]
        assert not project["versions_checked"] and not read(out / "findings.json")
        return
    purl = "pkg:nuget/Codec@1.2.3"
    assert project["packages"] == [purl] and project["versions_checked"] == 1
    if name == "packages.config":
        assert "nuget_packages_config_graph_unknown" in project["inventory_reasons"]
        _route(_hit(out, purl))
    else:
        assert "msbuild_not_evaluated" in project["inventory_reasons"]
        _route(_hit(out, purl), purl)


@pytest.mark.parametrize("edge", [True, False])
def test_cyclonedx_containment_alone_cannot_connect_packages(tmp_path, edge):
    parent, child = "pkg:npm/bridge@2.0.0", "pkg:npm/demo@1.2.0"
    data = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
        "components": [{"name": "bridge", "type": "library", "purl": parent, "bom-ref": "bridge",
                        "components": [{"name": "demo", "type": "library", "purl": child, "bom-ref": "demo"}]}],
        "dependencies": [{"ref": "app", "dependsOn": ["bridge"]},
                         {"ref": "bridge", "dependsOn": ["demo"] if edge else []}],
    }
    _, out, _, code = _scan(tmp_path, "sample.cdx.json", data, "--fail-on", "high")
    assert code == 1
    project, = read(out / "summary.json")["projects"]
    assert project["provider"] == "cyclonedx" and project["packages"] == [parent, child]
    expected = [parent, child] if edge else []
    _route(_hit(out, child), *expected)


def test_spdx_containment_is_not_a_shortcut(tmp_path):
    data = document()
    data["relationships"] = [r for r in data["relationships"] if r["relationshipType"] != "DEPENDS_ON"]
    _, out, _, code = _scan(tmp_path, "spdx.json", data, "--fail-on", "high")
    assert code == 1
    row = _hit(out, "pkg:npm/demo@1.2.0")
    lost, retained = row["dependency_paths"]
    assert lost["status"] == "unknown" and not lost["steps"]
    assert retained["status"] == "resolved"
    assert [s["purl"] for s in retained["steps"]] == ["pkg:npm/right@1.5.0", row["purl"]]
