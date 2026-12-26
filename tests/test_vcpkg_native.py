"""Compare authored installation snapshots with the trusted vcpkg reader offline."""
import json
import os
from pathlib import Path
import subprocess

import pytest


_VCPKG = Path(os.environ.get("DEPREACH_VCPKG_BINARY", ""))
pytestmark = pytest.mark.skipif(not _VCPKG.is_absolute(), reason="requires explicitly provisioned vcpkg")


def _snapshot(root, *, version="1.2.3", state="installed", newline="\n"):
    (root / ".vcpkg-root").touch()
    database = root / "installed" / "vcpkg"
    info = database / "info"
    info.mkdir(parents=True)
    for port, release, target in (("gateway", "1.0", "x64-linux"), ("codec", "1.2.3", "x64-linux"),
                                  ("codec", version, "arm64-linux")):
        (info / f"{port}_{release}_{target}.list").write_bytes(f"{target}/\n".encode("ascii"))

    def paragraph(name, fields, triplet="x64-linux", *, extra="", status="installed"):
        return (f"Package: {name}\n{fields}\nArchitecture: {triplet}\nMulti-Arch: same\n"
                f"{extra}Status: install ok {status}\n\n")

    status = (
        paragraph("codec", "Version: 1.2.3\nPort-Version: 2",
                  extra=f"Abi: {'a' * 64}\nDescription: A codec\n    Second line\nDefault-Features: speed\n")
        + paragraph("codec", "Feature: slow\nDepends: codec, codec:arm64-linux")
        + paragraph("codec", f"Version: {version}", "arm64-linux", status=state)
        + paragraph("gateway", "Version: 1.0\nDepends: codec")
        + paragraph("gateway", "Feature: tools\nDepends: gateway, codec:arm64-linux")
        + paragraph("gateway", "Feature: extra\nDepends: gateway, codec")
    ).replace("\n", newline)
    (database / "status").write_bytes(status.encode("ascii"))
    return status


def _read(root, *args):
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC") if key in os.environ}
    home = str(root)
    env.update(HOME=home, USERPROFILE=home, APPDATA=home, LOCALAPPDATA=home, TMPDIR=home, TMP=home, TEMP=home,
               VCPKG_ROOT=home, VCPKG_DISABLE_METRICS="1", PATH=home, LANG="C.UTF-8",
               http_proxy="http://127.0.0.1:1", https_proxy="http://127.0.0.1:1")
    result = subprocess.run([_VCPKG, *args, "--classic", "--x-json", f"--vcpkg-root={root}"],
                            cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            check=True, timeout=30)
    return json.loads(result.stdout)


@pytest.mark.parametrize("version,newline", [("1.2.3", "\n"), ("2.0.0", "\r\n")])
def test_native_triplet_versions_and_feature_edges(tmp_path, version, newline):
    from scripts.vcpkg_status import parse

    status = _snapshot(tmp_path, version=version, newline=newline)
    listed = _read(tmp_path, "list")
    graph = _read(tmp_path, "x-package-info", "--x-installed", "--x-transitive", "gateway:x64-linux")["results"]
    assert (tmp_path / "installed/vcpkg/status").read_bytes() == status.encode("ascii")
    assert set(graph) == set(listed) == {"codec:x64-linux", "codec:arm64-linux", "gateway:x64-linux"}
    assert listed["codec:x64-linux"]["features"] == ["slow"]
    assert listed["codec:arm64-linux"]["features"] == []
    assert graph["codec:x64-linux"]["dependencies"] == ["codec:arm64-linux"]
    assert set(graph["gateway:x64-linux"]["dependencies"]) == {"codec:x64-linux", "codec:arm64-linux"}
    expected = []
    for spec, entry in sorted(listed.items()):
        package = graph[spec]
        assert entry["version"] == package["version-string"]
        assert entry["port_version"] == package["port-version"]
        assert sorted(entry["features"]) == sorted(package.get("features", []))
        expected.append({
            "name": entry["package_name"], "version": entry["version"], "triplet": entry["triplet"],
            "port_version": entry["port_version"], "features": sorted(entry["features"]),
            "abi": package["abi"] or None,
            "dependencies": sorted(tuple(dep.split(":")) for dep in package.get("dependencies", [])),
        })
    assert parse(status) == expected


@pytest.mark.parametrize("state", ["half-installed", "not-installed"])
def test_incomplete_database_cannot_supply_a_complete_selection(tmp_path, state):
    from scripts.vcpkg_status import parse

    status = _snapshot(tmp_path, state=state)
    assert set(_read(tmp_path, "list")) == {"codec:x64-linux", "gateway:x64-linux"}
    with pytest.raises(ValueError):
        parse(status)
