"""Compare version ordering with the installed Maven and .NET tools on authored inputs."""
import itertools
import os
from pathlib import Path

from tests.test_native_exports import _dotnet, _tools


_MAVEN = ("0", "0.0", "0.9", "1.0", "01.0.0", "1-ga", "1.Final", "1.0.RELEASE",
          "1.0-a1", "1alpha1", "1.0-alpha-1", "1.0-B2", "1.M1", "1.0-RC1", "1.0.cr01",
          "1.0-RC10", "1-SNAPSHOT", "1", "1.0.SP1", "1.0.1", "1.0.1-RC1", "1.9", "1.10",
          "2.0.0", "2.0.0.0.0", "2.0.1.0.0", "2.0.12", "1.0-alpha0", "1-alpha", "1.A001", "1-sp-1",
          "1.0-rc-1", "1.0-CR1", "1.0-rc", "1.0.RC", "1.0.1-beta", "1.0.1.SP")
_NUGET = ("0.0.0", "1", "1.0", "1.0.0.0", "1.0.0+build", "1.0.0+build.004", "1.0.0.1-alpha",
          "1.1.0.1", "1.1.0.2", "1.2.0-rc.2", "1.2.0-RC.10", "1.2.0-0", "1.2.0-beta", "1.2.0-BETA",
          "1.2.0-beta.0", "1.2.0-beta.1", "1.2.0-beta.12", "1.2.0-beta.dev", "1.2.0", "1.2.0.1-beta",
          "1.9.0", "1.10.0", "01.010.00", "1.10.0.1", "2.0.0")


def _compare(raw, versions, key):
    # Compare all ordered pairs, including normalization aliases.
    native = [int(x) for x in raw.splitlines()]
    assert len(native) == len(versions) ** 2
    for result, (left, right) in zip(native, itertools.product(versions, repeat=2)):
        a, b = key(left), key(right)
        assert (a > b) - (a < b) == result, (left, right, result)


def test_maven_comparable_version(tmp_path):
    root, java = _tools(tmp_path, "JAVA")
    from scripts.maven_version import key

    home = Path(os.environ["DEPREACH_MAVEN_SMOKE_BINARY"]).resolve(strict=True).parents[1]
    artifact, = (home / "lib").glob("maven*-artifact*.jar")
    source = root / "Order.java"
    source.write_text("""
import org.apache.maven.artifact.versioning.ComparableVersion;

class Order {
    public static void main(String[] args) {
        for (String left : args) {
            for (String right : args) {
                int sign = new ComparableVersion(left).compareTo(new ComparableVersion(right));
                System.out.println(Integer.signum(sign));
            }
        }
    }
}
""", encoding="utf-8")
    _compare(java("--class-path", artifact, source, *_MAVEN), _MAVEN, key)


def test_nuget_version_release(tmp_path):
    root, dotnet, framework = _dotnet(tmp_path)
    from scripts.nuget_version import key

    (root / "Order.csproj").write_text(
        f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>{framework}</TargetFramework>'
        '<OutputType>Exe</OutputType></PropertyGroup><ItemGroup><Reference Include="NuGet.Versioning">'
        '<HintPath>$(MSBuildToolsPath)/NuGet.Versioning.dll</HintPath></Reference></ItemGroup></Project>',
        encoding="utf-8")
    (root / "Program.cs").write_text("""
using System;
using NuGet.Versioning;

foreach (var left in args)
    foreach (var right in args)
        Console.WriteLine(Math.Sign(VersionComparer.VersionRelease.Compare(
            NuGetVersion.Parse(left), NuGetVersion.Parse(right))));
""", encoding="utf-8")
    dotnet("restore", "Order.csproj", "--configfile", "NuGet.Config", "-p:NuGetAudit=false")
    dotnet("build", "--no-restore", "-o", "out")
    _compare(dotnet("out/Order.dll", *_NUGET), _NUGET, key)
