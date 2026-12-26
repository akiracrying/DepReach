"""Replay authored Maven trees and NuGet assets without a repository or a build tool."""
import hashlib

import pytest

from scripts import ci, fleet, watch
from tests.test_ci import read, write
from tests.test_fleet import offline


_MAVEN = "maven-deps.json"
_NUGET = "obj/project.assets.json"
_SECRET = "private-export-metadata"
_JAVA_PARENT = "pkg:maven/org.example/gateway@2.0.0"
_JAVA_LEAF = "pkg:maven/org.example/codec@1.2.3"
_CLR_PARENT = "pkg:nuget/Sample.Gateway@2.0.0"
_CLR_LEAF = "pkg:nuget/Sample.Codec@1.2.3"
_CLR_NEW = "pkg:nuget/Sample.Codec@1.2.4"


def _jar(name, version, *children, group="org.example", scope="compile"):
    result = {"groupId": group, "artifactId": name, "version": version, "classifier": "",
              "type": "jar", "optional": "false", "scope": scope}
    if children:
        result["children"] = list(children)
    return result


def _tree(root, version="1.2.3"):
    # Same artifact ID from another group must not match the Maven advisory.
    gateway = _jar("gateway", "2.0.0", _jar("codec", version, scope="runtime"))
    other = _jar("codec", "1.2.3", group="org.other")
    return write(root / _MAVEN, _jar("app", "1.0.0", gateway, other, scope=""))


def _assets(root, version="1.2.3", *, missing=False):
    libraries, targets, frameworks = {}, {}, {}
    for target, selected in (("net8.0", version), ("net9.0", "1.2.4"), ("net9.0/linux-x64", "1.2.4")):
        framework = target.partition("/")[0]
        frameworks[framework] = {"targetAlias": framework, "dependencies": {
            "sample.gateway": {"target": "Package", "version": "[2.0.0, )"}}}
        packages = {"Sample.Gateway/2.0.0": {"type": "package", "dependencies": {"SAMPLE.CODEC": "1.0.0"}}}
        if not (missing and target == "net8.0"):
            packages["Sample.Codec/" + selected] = {"type": "package"}
        targets[target] = packages
        for key in packages:
            libraries[key] = {"type": "package", "path": key.lower(), "files": [f"lib/{_SECRET}.dll"]}
    return write(root / _NUGET, {
        "version": 3, "targets": targets, "libraries": libraries,
        "projectFileDependencyGroups": {tfm: ["Sample.Gateway >= 2.0.0"] for tfm in frameworks},
        "packageFolders": {f"C:\\Users\\{_SECRET}\\.nuget\\packages\\": {}},
        "project": {"version": "1.0.0", "frameworks": frameworks, "restore": {
            "projectPath": f"/home/{_SECRET}/demo.csproj",
            "sources": {f"https://packages.invalid/feed?token={_SECRET}": {}}}},
    })


def _advisories(*, second=False):
    def item(identifier, ecosystem, name, versions):
        return {"id": identifier, "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"ecosystem": ecosystem, "name": name}, "versions": versions}]}

    return [item("TEST-JAVA", "Maven", "org.example:codec", ["1.2.3"]),
            item("TEST-WRONG-CASE", "Maven", "org.Example:codec", ["1.2.3"]),
            item("TEST-CLR", "NuGet", "sample.CODEC", ["1.2.3", "1.2.4"] if second else ["1.2.3"])]


def _private_data_absent(directory, checkout):
    forbidden = [_SECRET, "packages.invalid", str(checkout), checkout.as_posix(), checkout.name]
    for path in directory.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert all(text.encode() not in contents for text in forbidden), path.relative_to(directory)


def _scan(root, *args, second=False, code=0):
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    db = write(root.parent / "advisories.json", _advisories(second=second))
    out = root.parent / "scanned"
    result = ci.main([str(root), "--offline", "--advisories", str(db), *args, "-o", str(out)])
    summary = read(out / "summary.json")
    assert result == summary["exit_code"] == code, summary
    assert not summary["applied"] and not summary["errors"] and not summary["skipped"]
    assert before == {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    _private_data_absent(out, root)
    projects = {p["manifest"]: p for p in summary["projects"]}
    assert len(projects) == summary["projects_scanned"] == len(summary["projects"])
    for manifest, project in projects.items():
        inv = read(out / project["artifacts"] / "inventory.json")
        assert project["input_sha256"] == inv["input_sha256"] == hashlib.sha256(before[root / manifest]).hexdigest()
        assert inv["installed_tree_verified"] is False and inv["source_artifacts_verified"] is False
        if project["provider"] in ("nuget-assets", "maven-tree"):
            assert inv["evidence"] == "resolution_export" and inv["resolution_graph"] == project["resolution_graph"]
            assert inv["resolution_graph"]["nodes"] == project["instances"]
    return out, projects


def _route(run, row, *expected, base=False):
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    assert row["purl"] == expected[-1]
    paths = row["dependency_paths"]
    assert sorted(p["component_ref"] for p in paths) == sorted(row["component_refs"]) and paths
    for path in paths:
        assert path["status"] == "resolved" and path["steps"][-1]["to"] == path["component_ref"]
        assert [step["purl"] for step in path["steps"]] == list(expected)
        assert not any(step["alternate_parents"] for step in path["steps"])
    if not base:
        results = read(run / "results.sarif")["runs"][0]["results"]
        result, = [item for item in results if item["properties"]["dependency_paths"] == paths]
        assert "codeFlows" not in result
    return paths


def _platforms(run, row):
    project, = [p for p in read(run / "summary.json")["projects"] if p["manifest"] == row["manifest"]]
    bom = read(run / project["artifacts"] / "sbom.json")
    platforms = {}
    for component in bom["components"]:
        props = {p["name"]: p["value"] for p in component["properties"]}
        assert props.keys() <= {"depreach:framework", "depreach:rid"}
        platforms[component["bom-ref"]] = (props["depreach:framework"], props.get("depreach:rid"))
    selected = []
    for path in _route(run, row, _CLR_PARENT, row["purl"]):
        parent, leaf = (platforms[step["to"]] for step in path["steps"])
        assert parent == leaf
        assert path["target"] == "/".join(part for part in leaf if part)
        selected.append(leaf)
    return selected


def test_watch_reuses_the_recorded_paths_and_fleet_keeps_versions_apart(tmp_path):
    root = tmp_path / "private-checkout"
    _tree(root / "java")
    _assets(root / "dotnet")
    out, projects = _scan(root)
    java, dotnet = projects["java/" + _MAVEN], projects["dotnet/" + _NUGET]
    assert java["provider"] == "maven-tree" and java["versions_checked"] == 3
    assert dotnet["provider"] == "nuget-assets" and dotnet["instances"] == 6 and dotnet["versions_checked"] == 3
    assert java["resolution_graph"]["direct"] == 2 and java["resolution_graph"]["transitive"] == 1
    assert dotnet["resolution_graph"]["targets"] == dotnet["resolution_graph"]["transitive"] == 3
    rows = read(out / "findings.json")
    assert sorted(row["cve"] for row in rows) == ["TEST-CLR", "TEST-JAVA"]
    by_purl = {row["purl"]: row for row in rows}
    original, = _route(out, by_purl[_JAVA_LEAF], _JAVA_PARENT, _JAVA_LEAF)
    assert original["scope"] == "runtime"
    assert _platforms(out, by_purl[_CLR_LEAF]) == [("net8.0", None)]

    root.rename(tmp_path / "removed")
    db = write(tmp_path / "updated.json", _advisories(second=True))
    again = tmp_path / "reports" / "gateway"
    again.parent.mkdir()
    assert watch.main([str(out), "--offline", "--advisories", str(db), "--fail-on-event", "new_advisory",
                       "-o", str(again)]) == 1
    event, = read(again / "watch.json")["events"]
    assert event["kind"] == "new_advisory" and event["purl"] == _CLR_NEW
    assert read(again / "summary.json")["inventory_reused"]
    current = {row["purl"]: row for row in read(again / "findings.json")}
    repeated, = _route(again, current[_JAVA_LEAF], _JAVA_PARENT, _JAVA_LEAF)
    assert repeated == original and repeated["scope"] == "runtime"
    assert current[_CLR_LEAF]["dependency_paths"] == by_purl[_CLR_LEAF]["dependency_paths"]
    assert _platforms(again, current[_CLR_LEAF]) == [("net8.0", None)]
    platforms = _platforms(again, current[_CLR_NEW])
    assert len(platforms) == 2 and set(platforms) == {("net9.0", "linux-x64"), ("net9.0", None)}
    _private_data_absent(again, root)

    view = tmp_path / "overview"
    assert fleet.main([str(again.parent), "-o", str(view)]) == 0
    report = read(view / "fleet.json")
    assert report["counts"]["findings"] == report["counts"]["groups"] == 3
    assert report["services"][0]["source"] == "watch" and report["services"][0]["exit_code"] == 1
    assert {g["purl"]: g["occurrences"][0]["instances"] for g in report["groups"]} == {
        _JAVA_LEAF: 1, _CLR_LEAF: 1, _CLR_NEW: 2}
    _private_data_absent(view, root)


@pytest.mark.parametrize(("generate", "parent", "leaf"), [
    (_tree, _JAVA_PARENT, _JAVA_LEAF), (_assets, _CLR_PARENT, _CLR_LEAF),
])
@pytest.mark.parametrize("introduce", [True, False])
def test_compare_resolved_graphs_by_exact_version(tmp_path, generate, parent, leaf, introduce):
    base, head = tmp_path / "private-base", tmp_path / "private-head"
    generate(base, "1.2.2" if introduce else "1.2.3")
    generate(head, "1.2.3" if introduce else "1.2.5")
    out, _ = _scan(head, "--base-root", str(base), "--new-only", "--fail-on", "any", code=int(introduce))
    diff = read(out / "diff.json")
    assert diff["comparable"] and not diff["uncertain"]
    assert not diff["resolved" if introduce else "new"]
    item, = diff["new" if introduce else "resolved"]
    run = out if introduce else out / "base"
    row, = read(run / "findings.json")
    assert item["purl"] == leaf and item["dependency_paths"] == _route(run, row, parent, leaf, base=not introduce)
    _private_data_absent(out, base)


@pytest.mark.parametrize("provider", ["maven-tree", "nuget-assets"])
def test_stale_resolved_export_does_not_hide_an_exact_declaration(tmp_path, provider):
    root = tmp_path / "private-stale"
    if provider == "maven-tree":
        _tree(root, "1.2.5")
        export, declaration, kind, leaf = _MAVEN, "pom.xml", "maven", _JAVA_LEAF
        xml = """<project xmlns="http://maven.apache.org/POM/4.0.0">
          <modelVersion>4.0.0</modelVersion><dependencies><dependency>
          <groupId>org.example</groupId><artifactId>codec</artifactId><version>[1.2.3]</version>
          </dependency></dependencies></project>"""
    else:
        _assets(root, "1.2.5")
        export, declaration, kind, leaf = _NUGET, "demo.csproj", "nuget-xml", _CLR_LEAF
        xml = """<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
          <PackageReference Include="Sample.Codec" Version="[1.2.3]"/>
          </ItemGroup></Project>"""
    (root / declaration).write_text(xml + f"<!-- {_SECRET} -->", encoding="utf-8")
    out, projects = _scan(root, "--fail-on", "high", code=1)
    assert set(projects) == {export, declaration}
    assert projects[export]["provider"] == provider and projects[export]["findings"] == 0
    assert projects[declaration]["provider"] == kind and projects[declaration]["findings"] == 1
    assert "transitive_closure_not_established" in projects[declaration]["inventory_reasons"]
    row, = read(out / "findings.json")
    assert row["manifest"] == declaration
    _route(out, row, leaf)


def test_missing_nuget_dependency_is_never_satisfied_from_a_sibling_target(tmp_path):
    root = tmp_path / "private-dotnet"
    _assets(root, missing=True)
    out, projects = _scan(root, "--require-complete", second=True, code=3)
    assert projects[_NUGET]["completeness"] == "partial" and projects[_NUGET]["inventory_reasons"]
    finding, = read(out / "findings.json")
    assert finding["purl"] == _CLR_NEW
    assert set(_platforms(out, finding)) == {("net9.0", None), ("net9.0", "linux-x64")}


@pytest.mark.parametrize("change", ["framework", "rid", "cross_framework", "cross_rid", "unrelated_property"])
def test_watch_binds_platform_fields_to_component_identity_even_with_updated_file_hash(tmp_path, change):
    root = tmp_path / "private-dotnet"
    _assets(root)
    out, _ = _scan(root, second=True)
    summary = read(out / "summary.json")
    project, = summary["projects"]
    path = out / project["artifacts"] / "sbom.json"
    bom = read(path)
    target, = [c for c in bom["components"] if c["purl"] == _CLR_NEW and
               any(p["name"] == "depreach:rid" for p in c["properties"])]
    if change == "unrelated_property":
        target["properties"].append({"name": "external:workspace", "value": _SECRET})
    elif change in ("cross_framework", "cross_rid"):
        # Point a gateway on a different framework or runtime at this leaf
        # without touching the target fields or references of either package.
        framework = "net8.0" if change == "cross_framework" else "net9.0"
        parent, = [c for c in bom["components"] if c["purl"] == _CLR_PARENT and
                   c["properties"] == [{"name": "depreach:framework", "value": framework}]]
        edge, = [edge for edge in bom["dependencies"] if edge["ref"] == parent["bom-ref"]]
        assert target["bom-ref"] not in edge["dependsOn"]
        edge["dependsOn"] = [target["bom-ref"]]
    else:
        field, = [p for p in target["properties"] if p["name"] == "depreach:" + change]
        field["value"] = "net8.0" if change == "framework" else "linux-arm64"
    write(path, bom)
    project["sbom_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    write(out / "summary.json", summary)

    again = tmp_path / "watched"
    code = watch.main([str(out), "--offline", "--advisories", str(tmp_path / "advisories.json"), "-o", str(again)])
    _private_data_absent(again, root)
    if change != "unrelated_property":
        assert code == 4 and read(again / "watch.json")["error"]["stage"] == "previous_report"
        assert not (again / "findings.json").exists()
    else:
        assert code == 0
        row, = [item for item in read(again / "findings.json") if item["purl"] == _CLR_NEW]
        assert set(_platforms(again, row)) == {("net9.0", None), ("net9.0", "linux-x64")}


def test_unsupported_maven_parent_preserves_the_open_finding_without_inventing_a_path(tmp_path):
    root = tmp_path / "private-java"
    parent = _jar("gateway", "2.0.0-SNAPSHOT", _jar("codec", "1.2.3"))
    write(root / _MAVEN, _jar("app", "1.0.0", parent, scope=""))
    out, projects = _scan(root, "--require-complete", code=3)
    graph = projects[_MAVEN]
    assert "maven_version_unresolved" in graph["inventory_reasons"]
    assert graph["resolution_graph"]["disconnected"] == 1
    row, = read(out / "findings.json")
    assert row["purl"] == _JAVA_LEAF and row["reachability"]["is_reachable"] is None
    path, = row["dependency_paths"]
    assert path["status"] == "unknown" and not path["steps"]
    risk, = read(out / graph["artifacts"] / "open-risks.json")
    assert risk["status"] == "open" and risk["purl"] == _JAVA_LEAF
