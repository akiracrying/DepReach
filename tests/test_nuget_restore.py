"""Use only synthetic packages. The native oracle requires a trusted Linux .NET SDK."""
import base64
import hashlib
import json
from pathlib import Path
import re
import zipfile

import pytest

from scripts import ci_data
from tests.nuget_example import build
from tests.test_native_exports import _tools


_CODEC = "Sample.Codec"
_GATEWAY = "Sample.Gateway"
_FRAMEWORK = "net8.0"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The NuGet fixture must never contact remote services")

    for operation in ("socket.socket.connect", "socket.getaddrinfo", "requests.Session.request"):
        monkeypatch.setattr(operation, forbidden)


def _read(path):
    return json.loads(path.read_bytes())


def _sha(data):
    return base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


def _update(project, feed, manifest, transitive):
    from scripts import nuget_contract, nuget_packages

    csproj, lock = project / "Sample.csproj", project / "packages.lock.json"
    original, raw = csproj.read_bytes(), lock.read_bytes()
    packages = nuget_packages.Feed(feed, manifest, outside=(project,))
    updated, resolved, proof = nuget_contract.prepare(
        original, raw, _CODEC, "1.2.4", lookup=packages.lookup)
    assert isinstance(proof, dict) and csproj.read_bytes() == original and lock.read_bytes() == raw
    expected = json.loads(raw)
    entry = expected["dependencies"][_FRAMEWORK][_CODEC]
    entry.update(type="Direct", requested="[1.2.4, 1.2.4]", resolved="1.2.4",
                 contentHash=_sha((feed / "sample.codec.1.2.4.nupkg").read_bytes()))
    if transitive:
        pin = b'    <PackageReference Include="Sample.Codec" Version="[1.2.4]" />\n'
        assert updated == original.replace(b"  </ItemGroup>", pin + b"  </ItemGroup>")
    else:
        assert updated == original.replace(b'Version="1.2.3"', b'Version="[1.2.4]"')
    assert json.loads(resolved) == expected
    csproj.write_bytes(updated)
    lock.write_bytes(resolved)


@pytest.mark.parametrize("transitive", [False, True])
def test_fixture_and_advisory_match_the_locked_artifact_before_and_after(tmp_path, transitive, monkeypatch):
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("No native tools in the offline replay"))
    project, feed, manifest, advisories = build(tmp_path, transitive=transitive)
    database = ci_data.Advisories(snapshot=advisories, offline=True)
    row, = database.checked("pkg:nuget/Sample.Codec@1.2.3")
    assert row["cve"] == "TEST-NUGET-01"
    assert database.checked("pkg:nuget/Sample.Codec@1.2.4") == []
    records = _read(manifest)["packages"]
    assert len(records) == len(list(feed.iterdir())) == 3
    for record in records:
        filename = record["id"].lower() + "." + record["version"] + ".nupkg"
        assert record["listed"] and _sha((feed / filename).read_bytes()) == record["sha512"]
        with zipfile.ZipFile(feed / filename) as archive:
            assert archive.namelist() == [record["id"] + ".nuspec", "lib/net8.0/_._"]
            assert archive.read("lib/net8.0/_._") == b""
    _update(project, feed, manifest, transitive)


def _restore(invoke, project, feed, config, stage, version, transitive):
    packages, obj = stage / "packages", stage / "obj"
    csproj, lock = project / "Sample.csproj", project / "packages.lock.json"
    before = csproj.read_bytes(), lock.read_bytes()
    # Use separate intermediates and global package directories on each side.
    # Neither a cached assets file nor a previous install can satisfy this check.
    invoke("restore", csproj, "--locked-mode", "--configfile", config, "--source", feed, "--packages", packages,
           "-p:NuGetAudit=false", "-p:RestorePackagesWithLockFile=true", "-p:RestoreNoCache=true",
           "-p:ImportDirectoryBuildProps=false", "-p:ImportDirectoryBuildTargets=false",
           "-p:ImportDirectoryPackagesProps=false", "-p:DisableImplicitNuGetFallbackFolder=true",
           f"-p:BaseIntermediateOutputPath={obj}/", f"-p:MSBuildProjectExtensionsPath={obj}/")
    assert (csproj.read_bytes(), lock.read_bytes()) == before
    assets = _read(obj / "project.assets.json")
    source, = assets["project"]["restore"]["sources"]
    assert Path(source).resolve() == feed.resolve()
    expected = {_CODEC: version}
    if transitive:
        expected[_GATEWAY] = "2.0.0"
    selected = assets["targets"][_FRAMEWORK]
    assert selected.keys() == assets["libraries"].keys() == {f"{name}/{v}" for name, v in expected.items()}
    declarations = assets["project"]["frameworks"][_FRAMEWORK]["dependencies"]
    direct = {_GATEWAY if transitive else _CODEC}
    if version == "1.2.4":
        direct.add(_CODEC)
    assert set(declarations) == direct
    if transitive:
        assert set(selected["Sample.Gateway/2.0.0"]["dependencies"]) == {_CODEC}
    locked = _read(lock)["dependencies"][_FRAMEWORK]
    for name, v in expected.items():
        library = assets["libraries"][f"{name}/{v}"]
        archive = feed / f"{name.lower()}.{v}.nupkg"
        assert library["type"] == "package"
        assert library["sha512"] == locked[name]["contentHash"] == _sha(archive.read_bytes())
        assert (packages / name.lower() / v / archive.name).read_bytes() == archive.read_bytes()


@pytest.mark.parametrize("transitive", [False, True])
def test_locked_restore_on_both_sides_with_an_isolated_local_feed(tmp_path, transitive):
    root, invoke = _tools(tmp_path, "DOTNET")
    sdks = re.findall(r"^(8\.0\.\d+) ", invoke("--list-sdks"), re.M)
    assert sdks, "The offline net8.0 oracle requires a preinstalled .NET 8 SDK"
    sdk = max(sdks, key=lambda version: int(version.split(".")[-1]))
    (root / "global.json").write_text(json.dumps({"sdk": {"version": sdk, "rollForward": "disable"}}),
                                      encoding="utf-8")
    config = root / "NuGet.Config"
    config.write_text("<configuration><packageSources><clear /></packageSources>"
                      "<fallbackPackageFolders><clear /></fallbackPackageFolders></configuration>", encoding="utf-8")
    project, feed, manifest, _ = build(root, transitive=transitive)
    _restore(invoke, project, feed, config, tmp_path / "before", "1.2.3", transitive)
    _update(project, feed, manifest, transitive)
    _restore(invoke, project, feed, config, tmp_path / "after", "1.2.4", transitive)
