"""Local declaration fixtures, without Maven, MSBuild, downloads or project execution."""
import hashlib
import json
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from scripts import xml_inventory
from scripts.xml_inventory import read_xml_inventory


POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.1</version>
  <properties>
    <lib.version>${revision}</lib.version>
    <revision>1.2.3</revision>
    <lib.name>lib</lib.name>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>example</groupId><artifactId>lib</artifactId><version>${lib.version}</version>
      </dependency>
      <dependency>
        <groupId>example</groupId><artifactId>unused</artifactId><version>9.9.9</version>
      </dependency>
      <dependency>
        <groupId>example</groupId><artifactId>test</artifactId><scope>test</scope><version>0.1</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>${project.groupId}</groupId><artifactId>${lib.name}</artifactId>
    </dependency>
    <dependency>
      <groupId>tools</groupId><artifactId>adapter</artifactId><version>${project.version}</version>
    </dependency>
    <dependency>
      <groupId>example</groupId><artifactId>strict</artifactId><version>[2.0.0]</version>
    </dependency>
    <dependency><groupId>example</groupId><artifactId>test</artifactId></dependency>
  </dependencies>
</project>"""


def read(tmp_path, name, text, **opts):
    path = tmp_path / name
    raw = text.encode("utf-8")
    path.write_bytes(raw)
    bom = read_xml_inventory(path, **opts)
    meta = bom["depreach"]
    assert bom["specVersion"] == "1.5" and bom["bomFormat"] == "CycloneDX"
    assert meta["provider"] == ("maven" if name == "pom.xml" else "nuget-xml")
    assert meta["evidence"] == "declaration" and meta["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert "transitive_closure_not_established" in meta["reasons"]
    assert meta["installed_tree_verified"] is False
    assert meta["completeness"] == ("partial" if bom["components"] else "unknown")
    return bom


def purls(bom):
    return [c["purl"] for c in bom["components"]]


def root_edges(bom):
    assert bom["dependencies"] == [{"ref": bom["metadata"]["component"]["bom-ref"],
                                    "dependsOn": sorted(c["bom-ref"] for c in bom["components"])}]


@pytest.mark.parametrize("include_dev", [True, False])
def test_maven_management_properties_and_scopes(tmp_path, include_dev):
    bom = read(tmp_path, "pom.xml", POM, include_dev=include_dev)
    assert purls(bom) == (["pkg:maven/example/lib@1.2.3", "pkg:maven/tools/adapter@1.0.1",
                           "pkg:maven/example/strict@2.0.0"] + (["pkg:maven/example/test@0.1"] if include_dev else []))
    assert {"name": "depreach:version_source", "value": "dependencyManagement"} in bom["components"][0]["properties"]
    assert {"name": "depreach:requirement", "value": "exact"} in bom["components"][2]["properties"]
    assert "maven_version_mediation_unknown" in bom["depreach"]["reasons"]
    root_edges(bom)


def test_maven_direct_version_takes_precedence(tmp_path):
    pom = POM.replace("<artifactId>${lib.name}</artifactId>", "<artifactId>lib</artifactId><version>4.1.0</version>")
    assert purls(read(tmp_path, "pom.xml", pom))[0] == "pkg:maven/example/lib@4.1.0"


@pytest.mark.parametrize("field", ["<classifier>tests</classifier>", "<type>test-jar</type>"])
def test_maven_variant_cannot_supply_a_plain_jar_version(tmp_path, field):
    pom = POM.replace("<version>${lib.version}</version>", f"<version>1.0.0</version>{field}")
    bom = read(tmp_path, "pom.xml", pom)
    assert not any("example/lib@" in purl for purl in purls(bom))
    assert {"maven_variant_unmodeled", "maven_version_unresolved"}.issubset(bom["depreach"]["reasons"])


@pytest.mark.parametrize("value", ["[1,2)", "(,1]", "1.0-SNAPSHOT", "LATEST", "RELEASE", "${env.SECRET}",
                                   "${project.parent.version}", "${loop}", "1.+", "1.x"])
def test_maven_dynamic_versions_not_guessed(tmp_path, value):
    xml = f"""<project><properties><loop>${{loop}}</loop></properties><dependencies><dependency>
      <groupId>test</groupId><artifactId>lib</artifactId><version>{value}</version>
    </dependency></dependencies></project>"""
    bom = read(tmp_path, "pom.xml", xml)
    assert not bom["components"] and "maven_version_unresolved" in bom["depreach"]["reasons"]


def test_parent_bom_profiles_plugins_not_read(tmp_path, monkeypatch):
    xml = """<project>
      <parent><relativePath>../secret.xml</relativePath></parent>
      <dependencyManagement><dependencies><dependency>
        <groupId>demo</groupId><artifactId>bom</artifactId><type>pom</type><scope>import</scope><version>1.0</version>
      </dependency></dependencies></dependencyManagement>
      <profiles><profile><dependencies><dependency>
        <groupId>demo</groupId><artifactId>conditional</artifactId><version>2.0</version>
      </dependency></dependencies></profile></profiles>
      <build><plugins><plugin><dependencies><dependency>
        <groupId>demo</groupId><artifactId>plugin-lib</artifactId><version>1.0</version>
      </dependency></dependencies></plugin></plugins></build>
      <dependencies><dependency>
        <groupId>demo</groupId><artifactId>lib</artifactId>
      </dependency></dependencies>
    </project>"""
    original = Path.open

    def only_input(path, *args, **kwargs):
        assert path == tmp_path / "pom.xml"
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", only_input)
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: pytest.fail("No network expected"))
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("No processes expected"))
    bom = read(tmp_path, "pom.xml", xml)
    assert not bom["components"] and not bom["dependencies"] and "secret" not in json.dumps(bom)
    assert {"maven_bom_import_not_resolved", "maven_build_not_evaluated", "maven_parent_not_evaluated",
            "maven_profiles_not_evaluated", "maven_version_unresolved"}.issubset(bom["depreach"]["reasons"])


def test_nuget_packages_config_is_flat_with_separate_frameworks(tmp_path):
    config = """<packages>
      <package id="Lib" version="1.2.0" targetFramework="net461" allowedVersions="[1,2)" />
      <package id="Lib" version="1.3.0" targetFramework="net472" />
      <package id="Tool" version="2.0.0-preview.1" developmentDependency="true" />
      <package id="Range" version="[2.0,)" />
    </packages>"""
    bom = read(tmp_path, "packages.config", config)
    assert purls(bom) == ["pkg:nuget/Lib@1.2.0", "pkg:nuget/Lib@1.3.0", "pkg:nuget/Tool@2.0.0-preview.1"]
    assert not bom["dependencies"]
    assert {"nuget_packages_config_graph_unknown", "nuget_package_unmodeled"}.issubset(bom["depreach"]["reasons"])
    prod = read(tmp_path, "packages.config", config, include_dev=False)
    assert purls(prod) == purls(bom)[:2]


@pytest.mark.parametrize("name", ["app.csproj", "lib.fsproj", "web.vbproj"])
def test_msbuild_only_explicit_exact_package_references(tmp_path, name):
    text = """<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
      <ItemGroup>
        <PackageReference Include="Exact" Version="[1.2.3]" />
        <PackageReference Include="Nested"><Version>[2.1.0-beta.3]</Version></PackageReference>
        <PackageReference Include="Minimum" Version="1.2.3" />
        <PackageReference Include="Range" Version="[1.2.3,2.0)" />
        <PackageReference Include="Floating" Version="1.*" />
        <PackageReference Include="Central" />
        <PackageReference Include="Property" Version="[$(Version)]" />
        <PackageReference Include="Conditional" Condition="maybe" Version="[1.0.0]" />
        <ProjectReference Include="../secret.csproj" />
      </ItemGroup>
      <ItemGroup Condition="maybe">
        <PackageReference Include="ConditionalGroup" Version="[1.2.3]" />
      </ItemGroup>
      <Import Project="../secret.props" />
      <Target Name="after"><ItemGroup><PackageReference Include="Dynamic" Version="[2.0]" /></ItemGroup></Target>
    </Project>"""
    bom = read(tmp_path, name, text)
    assert purls(bom) == ["pkg:nuget/Exact@1.2.3", "pkg:nuget/Nested@2.1.0-beta.3"]
    assert "secret" not in json.dumps(bom)
    assert {"nuget_minimum_version_only", "nuget_version_unresolved", "msbuild_external_or_dynamic_input",
            "nuget_package_reference_unmodeled"}.issubset(bom["depreach"]["reasons"])
    root_edges(bom)


@pytest.mark.parametrize("extra", [
    '<PackageReference Include="LIB" Version="[9.0.0]"/>',
    '<PackageReference Update="Lib" Version="[2.0.0]"/>',
    '<PackageReference Remove="lib"/>',
    '<PackageReference Include="Lib" VersionOverride="1.2.3"/>',
])
def test_conflicting_package_declarations_are_not_a_unique_pin(tmp_path, extra):
    text = f'<Project><ItemGroup><PackageReference Include="Lib" Version="[1.0.0]"/>{extra}</ItemGroup></Project>'
    assert not read(tmp_path, "app.csproj", text)["components"]


@pytest.mark.parametrize("xml", [
    "<!DOCTYPE project><project/>",
    '<!DOCTYPE project SYSTEM "file:///secret"><project/>',
    '<!DOCTYPE project [<!ENTITY x "x">]><project>&x;</project>',
    '<!DOCTYPE project [<!ENTITY x SYSTEM "https://secret.invalid/x">]><project>&x;</project>',
    '<project xmlns="https://invalid.example/"/>',
    '<project><dependencies xmlns="unknown"/></project>',
    "<project><x></project>",
    "<project>" + "<item>" * 80 + "</item>" * 80 + "</project>",
    "<project>" + "x" * 8193 + "</project>",
    "<project><properties><one>x</one><one>y</one></properties></project>",
])
def test_unsafe_malformed_or_ambiguous_documents(tmp_path, xml):
    with pytest.raises(ValueError) as exc:
        read(tmp_path, "pom.xml", xml)
    assert "secret" not in str(exc.value)


@pytest.mark.parametrize("budget", ["_MAX_BYTES", "_MAX_ELEMENTS"])
def test_budgets_are_hard_limits(tmp_path, monkeypatch, budget):
    monkeypatch.setattr(xml_inventory, budget, 5)
    with pytest.raises(ValueError, match="limit"):
        read(tmp_path, "pom.xml", POM)


def test_linked_inputs_not_opened(tmp_path, monkeypatch):
    original = Path.lstat

    def linked(path):
        return SimpleNamespace(st_mode=stat.S_IFLNK) if path == tmp_path else original(path)

    monkeypatch.setattr(Path, "lstat", linked)
    with pytest.raises(ValueError, match="Linked"):
        read_xml_inventory(tmp_path / "pom.xml")
