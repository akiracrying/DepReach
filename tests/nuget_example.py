"""Reproducible local NuGet feed, lock and advisory for the net8.0 restore tests."""
import base64
import hashlib
import json
from pathlib import Path
import zipfile


_CODEC = "Sample.Codec"
_GATEWAY = "Sample.Gateway"
_PACKAGES = ((_CODEC, "1.2.3"), (_CODEC, "1.2.4"), (_GATEWAY, "2.0.0"))


def _package(feed, name, version):
    child = ""
    if name == _GATEWAY:
        child = ('<dependencies><group targetFramework="net8.0">'
                 '<dependency id="Sample.Codec" version="1.2.3" exclude="Build,Analyzers" />'
                 '</group></dependencies>')
    manifest = ('<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
                f"<metadata><id>{name}</id><version>{version}</version><authors>Fixture</authors>"
                f"<description>Offline test</description>{child}</metadata></package>")
    path = feed / f"{name.lower()}.{version}.nupkg"
    # Explicit ZipInfo timestamps make the lock hashes reproducible on all hosts.
    with zipfile.ZipFile(path, "x") as archive:
        for filename, raw in ((name + ".nuspec", manifest.encode()), ("lib/net8.0/_._", b"")):
            info = zipfile.ZipInfo(filename)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, raw)
    return base64.b64encode(hashlib.sha512(path.read_bytes()).digest()).decode("ascii")


def _json(path, value):
    path.write_bytes(json.dumps(value, indent=2).encode())
    return path


def build(root: Path, *, transitive=True) -> tuple[Path, Path, Path, Path]:
    """Create only synthetic data. The available update changes no package dependencies."""
    project, feed = root / "project", root / "feed"
    project.mkdir(parents=True)
    feed.mkdir()
    hashes = {(name, version): _package(feed, name, version) for name, version in _PACKAGES}
    manifest = _json(root / "manifest.json", {"schema_version": 1, "packages": [
        {"id": name, "version": version, "sha512": digest, "listed": True}
        for (name, version), digest in hashes.items()
    ]})
    package, version = (_GATEWAY, "2.0.0") if transitive else (_CODEC, "1.2.3")
    (project / "Sample.csproj").write_bytes(f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="{package}" Version="{version}" />
  </ItemGroup>
</Project>
""".encode())
    dependencies = {package: {
        "type": "Direct", "requested": f"[{version}, )", "resolved": version, "contentHash": hashes[package, version],
    }}
    if transitive:
        dependencies[package]["dependencies"] = {_CODEC: "1.2.3"}
        dependencies[_CODEC] = {
            "type": "Transitive", "resolved": "1.2.3", "contentHash": hashes[_CODEC, "1.2.3"],
        }
    _json(project / "packages.lock.json", {"version": 1, "dependencies": {"net8.0": dependencies}})
    advisories = _json(root / "advisories.json", [{"id": "TEST-NUGET-01", "affected": [{
        "package": {"ecosystem": "NuGet", "name": _CODEC},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.4"}]}],
    }]}])
    return project, feed, manifest, advisories
