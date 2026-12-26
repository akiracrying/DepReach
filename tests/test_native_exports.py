"""Produce real dependency exports from local, test-authored packages only."""
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from scripts import ci, doctor
from tests.test_ci import read, write


_PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin:3.9.0:tree"
_GROUP = "depreach.fixture"


def _tools(tmp_path, name):
    key = f"DEPREACH_{name}_SMOKE_BINARY"
    if sys.platform != "linux" or not os.environ.get(key):
        pytest.skip(f"Requires Linux with an explicit {name} executable")
    command = Path(os.environ[key])
    assert command.is_absolute() and command.is_file()
    root = tmp_path / "example"
    root.mkdir()
    home = tmp_path / "home"
    home.mkdir()
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
           "DOTNET_CLI_HOME": str(home), "DOTNET_NOLOGO": "1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
           "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE": "true"}
    if "JAVA_HOME" in os.environ:
        env["JAVA_HOME"] = os.environ["JAVA_HOME"]

    def invoke(*args):
        return subprocess.run([command, *args], cwd=root, env=env, stdin=subprocess.DEVNULL,
                              check=True, stdout=subprocess.PIPE, text=True, timeout=90).stdout

    return root, invoke


def _check(tmp_path, monkeypatch, capsys, source, provider, ecosystem, coordinate, packages):
    def offline(*args, **kwargs):
        pytest.fail("The scanner must not invoke a build or contact a remote server")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request"):
        monkeypatch.setattr(operation, offline)
    exported = tmp_path / "selected"
    exported.mkdir()
    copy = shutil.copyfile(source, exported / source.name)
    db = write(tmp_path / "advisories.json", [{"id": "TEST-LEAF", "affected": [
        {"package": {"ecosystem": ecosystem, "name": coordinate}, "versions": ["1.2.3"]}]}])
    report = tmp_path / "report"
    args = [str(exported), "--advisories", str(db)]
    assert doctor.main([*args, "--json"]) == 0
    preflight, = json.loads(capsys.readouterr().out)["projects"]
    assert ci.main([*args, "--offline", "--fail-on", "any", "-o", str(report)]) == 1
    assert copy.read_bytes() == source.read_bytes()
    project, = read(report / "summary.json")["projects"]
    assert preflight["provider"] == project["provider"] == provider
    metrics = project["resolution_graph"]
    assert metrics == preflight["resolution_graph"]
    assert (metrics["nodes"], metrics["direct"], metrics["transitive"], metrics["disconnected"]) == (2, 1, 1, 0)
    assert "1 transitive" in (report / "index.html").read_text(encoding="utf-8")
    finding, = read(report / "findings.json")
    path, = finding["dependency_paths"]
    assert finding["purl"] == packages[-1] and finding["reachability"]["is_reachable"] is None
    assert path["status"] == "resolved" and [step["purl"] for step in path["steps"]] == packages
    for artifact in report.rglob("*"):
        if artifact.is_file():
            assert str(tmp_path).encode() not in artifact.read_bytes()


def _pom(name, version, dependency=None):
    dependencies = ""
    if dependency:
        child, release = dependency
        dependencies = (f"<dependencies><dependency><groupId>{_GROUP}</groupId><artifactId>{child}</artifactId>"
                        f"<version>{release}</version></dependency></dependencies>")
    return ('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
            f"<groupId>{_GROUP}</groupId><artifactId>{name}</artifactId><version>{version}</version>"
            f"{dependencies}</project>")


def _plugin_repository(seed, local):
    """Keep authored packages out of the reusable plugin cache, including on a warm run."""
    assert seed.is_absolute() and seed.is_dir() and not seed.is_symlink()
    # Early test-branch caches also contain our synthetic depreach.fixture group.
    # Copy the dependency plugin, never the group under test.
    return shutil.copytree(seed, local, ignore=lambda path, _: {"depreach"} if Path(path) == seed else set())


def test_repeat_runs_do_not_share_or_reuse_synthetic_maven_packages(tmp_path):
    seed = tmp_path / "cache"
    plugin = Path("org/apache/maven/plugin.jar")
    jar = Path("depreach/fixture/leaf/example.jar")
    for path in (plugin, jar):
        (seed / path).parent.mkdir(parents=True)
        (seed / path).write_bytes(b"old")
    for index in range(2):
        local = _plugin_repository(seed, tmp_path / f"repository-{index}")
        assert (local / plugin).read_bytes() == b"old"
        assert not (local / "depreach").exists()
        (local / jar).parent.mkdir(parents=True)
        (local / jar).write_bytes(b"new")
        (local / plugin).write_bytes(b"changed")
        assert (seed / jar).read_bytes() == (seed / plugin).read_bytes() == b"old"


def test_maven_tree_from_an_offline_local_repository(tmp_path, monkeypatch, capsys):
    root, invoke = _tools(tmp_path, "MAVEN")
    local = _plugin_repository(Path(os.environ["DEPREACH_MAVEN_SMOKE_CACHE"]), tmp_path / "repository")
    fixtures = local / "depreach/fixture"
    fixtures.mkdir(parents=True, exist_ok=False)
    for artifact, version, dep in (("leaf", "1.2.3", None), ("bridge", "2.0.0", ("leaf", "1.2.3"))):
        folder = fixtures / artifact / version
        folder.mkdir(parents=True)
        (folder / f"{artifact}-{version}.pom").write_text(_pom(artifact, version, dep), encoding="utf-8")
        with zipfile.ZipFile(folder / f"{artifact}-{version}.jar", "x") as archive:
            archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n\n")
    (root / "pom.xml").write_text(_pom("demo", "1.0-SNAPSHOT", ("bridge", "2.0.0")), encoding="utf-8")
    invoke("-B", "-o", "-ntp", f"-Dmaven.repo.local={local}", _PLUGIN,
           "-DoutputType=json", "-DoutputFile=maven-deps.json")
    _check(tmp_path, monkeypatch, capsys, root / "maven-deps.json", "maven-tree", "Maven", f"{_GROUP}:leaf",
           [f"pkg:maven/{_GROUP}/bridge@2.0.0", f"pkg:maven/{_GROUP}/leaf@1.2.3"])


def _dotnet(tmp_path):
    root, invoke = _tools(tmp_path, "DOTNET")
    sdks = re.findall(r"^((?:8|9|10)\.\d+\.\d+) ", invoke("--list-sdks"), re.M)
    assert sdks, "Expected a preinstalled .NET SDK"
    version = min(sdks, key=lambda value: tuple(map(int, value.split("."))))
    framework = "net" + version.split(".")[0] + ".0"
    write(root / "global.json", {"sdk": {"version": version, "rollForward": "disable"}})
    (root / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>", encoding="utf-8")
    return root, invoke, framework


def test_nuget_restore_from_an_offline_local_feed(tmp_path, monkeypatch, capsys):
    root, invoke, framework = _dotnet(tmp_path)
    feed = tmp_path / "feed"
    feed.mkdir()
    child = '<dependencies><dependency id="Fixture.Leaf" version="[1.2.3]" /></dependencies>'
    for package, release, deps in (("Fixture.Leaf", "1.2.3", ""), ("Fixture.Bridge", "2.0.0", child)):
        with zipfile.ZipFile(feed / f"{package}.{release}.nupkg", "x") as archive:
            archive.writestr(f"{package}.nuspec",
                             '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
                             f"<metadata><id>{package}</id><version>{release}</version><authors>Fixture</authors>"
                             f"<description>Offline test</description>{deps}</metadata></package>")
            archive.writestr(f"lib/{framework}/_._", b"")
    (root / "demo.csproj").write_text(
        f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>{framework}</TargetFramework>'
        '</PropertyGroup><ItemGroup><PackageReference Include="Fixture.Bridge" Version="[2.0.0]" />'
        '</ItemGroup></Project>', encoding="utf-8")
    invoke("restore", "demo.csproj", "--configfile", "NuGet.Config", "--source", feed,
           "--packages", tmp_path / "packages", "-p:NuGetAudit=false")
    _check(tmp_path, monkeypatch, capsys, root / "obj/project.assets.json", "nuget-assets", "NuGet",
           "fixture.leaf", ["pkg:nuget/Fixture.Bridge@2.0.0", "pkg:nuget/Fixture.Leaf@1.2.3"])
