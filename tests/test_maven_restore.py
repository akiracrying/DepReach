"""Compare both verified POMs with an offline Maven tree from a private test repository."""
import hashlib
import os
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET
import zipfile

import pytest
from packaging.markers import default_environment

from scripts import ci, ci_data
from tests.maven_example import GROUP, build
from tests.test_ci import read
from tests.test_ci_explain import snapshot
from tests.test_native_exports import _PLUGIN, _plugin_repository, _tools


_GROUP_PATH = Path(*GROUP.split("."))
_BRIDGE = f"pkg:maven/{GROUP}/bridge@1.0.0"
_LEAF = f"pkg:maven/{GROUP}/leaf@1.0.0"
_UPDATED = f"pkg:maven/{GROUP}/leaf@1.0.1"
_NS = "{http://maven.apache.org/POM/4.0.0}"


@pytest.fixture
def offline(monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("The offline Maven scan must not run a build or contact a remote repository")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo",
                      "subprocess.Popen", "os.system"):
        monkeypatch.setattr(operation, forbidden)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _normalize(node):
    # The plugin can serialize false as a string and omit an empty children list.
    assert node["type"] == "jar" and node["classifier"] == ""
    assert node["optional"] is False or node["optional"] == "false"
    return (node["groupId"], node["artifactId"], node["version"], node["scope"],
            [_normalize(child) for child in node.get("children", [])])


def _expected(version, transitive):
    child = (GROUP, "leaf", version, "compile", [])
    if transitive:
        child = (GROUP, "bridge", "1.0.0", "compile", [child])
    return GROUP, "app", "1.0.0", "", [child]


def _check_sbom(bom, leaf, transitive):
    root = bom["metadata"]["component"]["bom-ref"]
    refs = {item["purl"]: item["bom-ref"] for item in bom["components"]}
    packages = [_BRIDGE, leaf] if transitive else [leaf]
    assert sorted(refs) == packages and len(refs) == len(bom["components"])
    chain = [root, *(refs[package] for package in packages)]
    edges = [(row["ref"], child) for row in bom["dependencies"] for child in row["dependsOn"]]
    assert sorted(edges) == sorted(zip(chain, chain[1:]))


def _transition(project, repo, releases, transitive):
    from scripts import maven_contract, maven_packages

    original = (project / "pom.xml").read_bytes()
    packages = maven_packages.Feed(repo, releases, outside=(project,))
    before = maven_contract.resolve(original, lookup=packages.lookup)
    updated, proof = maven_contract.prepare(original, GROUP, "leaf", "1.0.1", lookup=packages.lookup)
    after = maven_contract.resolve(updated, lookup=packages.lookup)
    assert (project / "pom.xml").read_bytes() == original
    assert _normalize(before) == _expected("1.0.0", transitive)
    assert _normalize(after) == _expected("1.0.1", transitive)
    assert proof["strategy"] == ("maven_transitive_management" if transitive else "maven_direct_pin")
    assert proof["previous_version"] == "1.0.0" and proof["incoming_requirements"] == 1
    assert proof["packages_checked"] == (3 if transitive else 2)
    if transitive:
        # Keep the original root declaration intact. Only manage the indirect version.
        split = original.index(b"  <dependencies>")
        assert updated.startswith(original[:split]) and updated.endswith(original[split:])
        path = "/".join(_NS + name for name in ("dependencyManagement", "dependencies", "dependency"))
        managed, = ET.fromstring(updated).findall(path)
        assert [managed.findtext(_NS + field) for field in ("groupId", "artifactId", "version")] == [
            GROUP, "leaf", "1.0.1"]
    else:
        prefix, version, suffix = original.rpartition(b"<version>1.0.0</version>")
        assert version and updated == prefix + b"<version>1.0.1</version>" + suffix
    return (original, before), (updated, after), proof


def test_local_release_records_cover_each_pom_and_manifest_only_jar(tmp_path, offline):
    project, repo, releases, advisories = build(tmp_path)
    assert [item.name for item in project.iterdir()] == ["pom.xml"]
    _, duplicate, other_records, _ = build(tmp_path / "direct", transitive=False)
    assert other_records.read_bytes() == releases.read_bytes()
    assert all((duplicate / path.relative_to(repo)).read_bytes() == data for path, data in snapshot(repo).items())
    database = ci_data.Advisories(snapshot=advisories, offline=True)
    alert, = database.checked(_LEAF)
    assert alert["cve"] == "TEST-MAVEN-01" and alert["osv_fix_versions"] == ["1.0.1"]
    assert not database.checked(_UPDATED) and not database.checked(_BRIDGE)
    records = read(releases)
    assert {(row["artifactId"], row["version"]) for row in records} == {
        ("bridge", "1.0.0"), ("leaf", "1.0.0"), ("leaf", "1.0.1")}
    assert len(records) == 3 and len(snapshot(repo)) == 6
    for row in records:
        name, version = row["artifactId"], row["version"]
        assert row["groupId"] == GROUP
        folder = repo / _GROUP_PATH / name / version
        for ext in ("pom", "jar"):
            path = folder / f"{name}-{version}.{ext}"
            assert _sha(path.read_bytes()) == row[ext + "_sha256"]
        with zipfile.ZipFile(folder / f"{name}-{version}.jar") as archive:
            assert archive.namelist() == ["META-INF/MANIFEST.MF"]
            assert archive.read("META-INF/MANIFEST.MF").startswith(b"Manifest-Version: 1.0\r\n")


@pytest.mark.parametrize("transitive", [False, True])
def test_local_selection_and_proposed_pom_match_both_graphs(tmp_path, transitive, offline):
    project, repo, releases, _ = build(tmp_path, transitive=transitive)
    original = snapshot(tmp_path)
    _transition(project, repo, releases, transitive)
    assert snapshot(tmp_path) == original


def test_other_valid_jar_cannot_substitute_for_the_new_release(tmp_path, offline):
    from scripts import maven_contract, maven_packages

    project, repo, releases, _ = build(tmp_path)
    leaf = repo / _GROUP_PATH / "leaf"
    candidate = leaf / "1.0.1/leaf-1.0.1.jar"
    candidate.write_bytes((leaf / "1.0.0/leaf-1.0.0.jar").read_bytes())
    original = snapshot(project)
    with pytest.raises(ValueError, match="^maven_jar_hash_mismatch$"):
        packages = maven_packages.Feed(repo, releases, outside=(project,))
        maven_contract.prepare((project / "pom.xml").read_bytes(), GROUP, "leaf", "1.0.1", lookup=packages.lookup)
    assert snapshot(project) == original


@pytest.mark.parametrize("transitive", [False, True])
def test_ci_preview_rescans_the_same_selected_versions_without_writing_the_application(tmp_path, transitive, offline):
    project, repo, releases, db = build(tmp_path / "inputs", transitive=transitive)
    before = snapshot(project.parent)
    (original, _), (updated, _), proof = _transition(project, repo, releases, transitive)
    out = tmp_path / "preview"
    code = ci.main([str(project), "--offline", "--advisories", str(db), "--maven-repo", str(repo),
                    "--maven-releases", str(releases), "-o", str(out)])
    assert snapshot(project.parent) == before
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 0 and not summary["applied"] and not summary["errors"]
    record, = summary["projects"]
    assert record["manifest"] == "pom.xml" and record["provider"] == "maven-repository"
    assert record["update"] == "proposed" and summary["findings"] == 1
    row, = read(out / "findings.json")
    assert row["purl"] == _LEAF and row["reachability"]["is_reachable"] is None
    route, = row["dependency_paths"]
    assert route["status"] == "resolved" and route["projection"] == "local_repository"
    assert [step["purl"] for step in route["steps"]] == ([_BRIDGE, _LEAF] if transitive else [_LEAF])
    artifacts = out / record["artifacts"]
    action, = read(artifacts / "plan.json")["actions"]
    assert action["status"] == "review_candidate" and action["candidate_version"] == "1.0.1"
    instance, = action["instances"]
    assert instance["relationship"] == ("transitive" if transitive else "direct")
    assert instance["root_dependency"] == (_BRIDGE if transitive else _LEAF)
    proposal = read(artifacts / "proposal.json")
    assert proposal["status"] == "proposed" and proposal["strategy"] == proof["strategy"]
    assert proposal["manifest_sha256"] == _sha(releases.read_bytes())
    assert proposal["before_sha256"] == _sha(original) and proposal["after_sha256"] == _sha(updated)
    assert proposal["rescan"]["status"] == "passed"
    assert not proposal["rescan"]["remaining"] and not proposal["apply_eligible"]
    _check_sbom(read(artifacts / "sbom.json"), _LEAF, transitive)
    _check_sbom(read(artifacts / "proposed-sbom.json"), _UPDATED, transitive)
    assert all(str(tmp_path).encode() not in data for data in snapshot(out).values())


@pytest.mark.parametrize("transitive", [False, True])
def test_offline_maven_plugin_agrees_with_resolved_and_updated_trees(tmp_path, transitive):
    work, invoke = _tools(tmp_path, "MAVEN")
    project, repo, releases, _ = build(tmp_path / "inputs", transitive=transitive)
    before = snapshot(project.parent)
    initial, updated, _ = _transition(project, repo, releases, transitive)
    local = _plugin_repository(Path(os.environ["DEPREACH_MAVEN_SMOKE_CACHE"]), tmp_path / "plugin-cache")
    # Refuse to merge fixture coordinates with anything in the plugin cache.
    shutil.copytree(repo / _GROUP_PATH, local / _GROUP_PATH)
    settings = tmp_path / "settings.xml"
    settings.write_bytes(b"<settings><offline>true</offline></settings>\n")
    for step, (pom, tree) in (("before", initial), ("after", updated)):
        (work / "pom.xml").write_bytes(pom)
        invoke("-B", "-o", "-ntp", "-s", str(settings), f"-Dmaven.repo.local={local}",
               _PLUGIN, "-Dverbose=false", "-DoutputType=json", f"-DoutputFile={step}.json")
        assert (work / "pom.xml").read_bytes() == pom
        assert _normalize(read(work / f"{step}.json")) == _normalize(tree)
    assert snapshot(project.parent) == before
