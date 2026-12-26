"""Use a trusted Go tool to list authored imports. DepReach only sees the JSON export."""
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from scripts import ci
from scripts.go_releases import GoReleases
from tests.test_ci import read, write


_GO = Path(os.environ.get("DEPREACH_GO_SMOKE_BINARY", ""))
_BRIDGE = "pkg:golang/example.org/bridge@v1.0.0"
_LEAF = "pkg:golang/example.org/leaf@v1.2.3"


def _module(proxy, name, version, files):
    directory = proxy / name / "@v"
    directory.mkdir(parents=True, exist_ok=True)
    write(directory / f"{version}.info", {"Version": version, "Time": "2025-01-01T00:00:00Z"})
    with (directory / "list").open("ab") as versions:
        versions.write(f"{version}\n".encode())
    (directory / f"{version}.mod").write_bytes(files["go.mod"])
    with zipfile.ZipFile(directory / f"{version}.zip", "x") as archive:
        for path, data in files.items():
            archive.writestr(f"{name}@{version}/{path}", data)


def _fixture(root):
    proxy = root / "proxy"
    _module(proxy, "example.org/leaf", "v1.2.3", {
        "go.mod": b"module example.org/leaf\n\ngo 1.22.0\n",
        "codec/codec.go": b"package codec\n",
    })
    _module(proxy, "example.org/bridge", "v1.0.0", {
        "go.mod": b"module example.org/bridge\n\ngo 1.22.0\n\nrequire example.org/leaf v1.2.3\n",
        "bridge.go": b'package bridge\n\nimport _ "example.org/leaf/codec"\n',
        "plain/plain.go": b"package plain\n",
    })
    app = root / "app"
    app.mkdir()
    (app / "go.mod").write_bytes(
        b"module example.org/app\n\ngo 1.22.0\n\nrequire example.org/bridge v1.0.0\n\n"
        b"require example.org/leaf v1.2.3 // indirect\n")
    # No inherited Go settings, credentials or tools. The sole proxy is a local
    # directory containing only these invented modules, with no direct fallback.
    config = root / "config"
    mode = config / "go/telemetry/mode"
    mode.parent.mkdir(parents=True)
    mode.write_bytes(b"off\n")
    env = {
        "HOME": str(root), "XDG_CONFIG_HOME": str(config), "TMPDIR": str(root),
        "PATH": str(root / "no-tools"), "GOPATH": str(root / "gopath"),
        "GOMODCACHE": str(root / "modules"), "GOCACHE": str(root / "cache"),
        "GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0",
        "GOPROXY": proxy.as_uri(), "GONOPROXY": "none", "GOSUMDB": "off",
        "GOVCS": "*:off", "GOAUTH": "off",
    }
    return app, env


def test_local_go_proxy_is_self_contained(tmp_path, monkeypatch):
    monkeypatch.setenv("GOPROXY", "https://unused.invalid,direct")
    monkeypatch.setenv("GOPRIVATE", "*")
    monkeypatch.setenv("GOMODCACHE", "external")
    app, env = _fixture(tmp_path)
    proxy = tmp_path / "proxy"
    assert env["GOPROXY"] == proxy.as_uri() and "GOPRIVATE" not in env
    assert Path(env["GOMODCACHE"]).parent == tmp_path
    assert b"replace" not in (app / "go.mod").read_bytes()
    archives = sorted(proxy.rglob("*.zip"))
    assert len(archives) == 2
    for path in archives:
        prefix = path.parent.parent.relative_to(proxy).as_posix() + "@" + path.stem + "/"
        with zipfile.ZipFile(path) as archive:
            assert all(member.startswith(prefix) for member in archive.namelist())
            assert archive.read(prefix + "go.mod") == path.with_suffix(".mod").read_bytes()
        assert read(path.with_suffix(".info"))["Version"] == path.stem


@pytest.mark.skipif(sys.platform != "linux" or not _GO.is_absolute(),
                    reason="requires an explicitly provisioned absolute Go binary path on Linux")
def test_go_list_tracks_imports_with_unchanged_module_files(tmp_path, monkeypatch):
    app, env = _fixture(tmp_path)
    db = write(tmp_path / "osv.json", [{"id": "TEST-GO-LEAF", "affected": [
        {"package": {"ecosystem": "Go", "name": "example.org/leaf"}, "versions": ["1.2.3"],
         "ecosystem_specific": {"imports": [{"path": "example.org/leaf/codec", "symbols": ["Encode"]}]}}]}])

    def forbidden(*args, **kwargs):
        pytest.fail("The offline scanner must not access the network or run the Go tool")

    def scan(name, package, mode, expected_code, modules):
        (app / "app.go").write_bytes(f'package app\n\nimport _ "{package}"\n'.encode())
        result = subprocess.run(
            [_GO, "list", "-deps", "-json", "./..."], cwd=app, timeout=60, check=True,
            env={**env, "GOFLAGS": f"-buildvcs=false -modcacherw -mod={mode}"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
        capture, report = tmp_path / name, tmp_path / f"{name}-report"
        capture.mkdir()
        (capture / "go-deps.json").write_bytes(result.stdout)
        with monkeypatch.context() as blocked:
            for operation in ("subprocess.Popen", "os.system", "socket.socket.connect",
                              "socket.getaddrinfo", "requests.Session.request"):
                blocked.setattr(operation, forbidden)
            code = ci.main([str(capture), "--offline", "--advisories", str(db), "--require-complete",
                            "--fail-on", "any", "-o", str(report)])
        summary = read(report / "summary.json")
        assert code == summary["exit_code"] == expected_code, summary
        assert summary["coverage"] == "complete_for_inputs"
        project, = summary["projects"]
        assert project["provider"] == "go-list" and project["manifest"] == "go-deps.json"
        assert summary["versions_checked"] == len(modules) and project["packages"] == modules
        assert (capture / "go-deps.json").read_bytes() == result.stdout
        return read(report / "findings.json")

    # Let Go record checksums for the two local archives on the initial list.
    finding, = scan("before", "example.org/bridge", "mod", 1, [_BRIDGE, _LEAF])
    assert finding["purl"] == _LEAF and finding["cve"] == "TEST-GO-LEAF"
    evidence = finding["go_package_evidence"]
    assert evidence["status"] == "imported" and evidence["symbols_declared"]
    assert evidence["imported_refs"] == ["go-import:example.org/leaf/codec"]
    assert evidence["calls_evaluated"] is False and evidence["is_reachable"] is None
    path, = finding["dependency_paths"]
    assert path["status"] == "resolved"
    assert [(step["to"], step["purl"]) for step in path["steps"]] == [
        ("go-import:example.org/bridge", _BRIDGE),
        ("go-import:example.org/leaf/codec", _LEAF),
    ]
    assert finding["reachability"]["is_reachable"] is None
    module, sums = app / "go.mod", app / "go.sum"
    before = module.read_bytes(), sums.read_bytes()
    assert all(b"example.org/leaf v1.2.3" in data for data in before)
    # Another package in exactly the same bridge archive does not import leaf.
    assert scan("after", "example.org/bridge/plain", "readonly", 0, [_BRIDGE]) == []
    # Keep the module present at exactly the same version but import only
    # its other package. Module policy remains independent of package scope.
    write(db, [{"id": "TEST-GO-BRIDGE", "affected": [
        {"package": {"ecosystem": "Go", "name": "example.org/bridge"}, "versions": ["1.0.0"],
         "ecosystem_specific": {"imports": [{"path": "example.org/bridge"}]}}]}])
    other, = scan("other", "example.org/bridge/plain", "readonly", 1, [_BRIDGE])
    assert other["purl"] == _BRIDGE and other["go_package_evidence"]["status"] == "not_in_export"
    assert other["go_package_evidence"]["imported_refs"] == []
    assert other["reachability"]["is_reachable"] is None
    assert (module.read_bytes(), sums.read_bytes()) == before

    receipt = subprocess.run(
        [_GO, "mod", "download", "-json", "example.org/bridge@v1.0.0", "example.org/leaf@v1.2.3"],
        cwd=app, timeout=60, check=True, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    capture = tmp_path / "downloads.json"
    capture.write_bytes(receipt.stdout)
    registry = GoReleases(capture, outside=(app,))
    for name, version in (("example.org/bridge", "v1.0.0"), ("example.org/leaf", "v1.2.3")):
        entry = registry.lookup(name, version)
        assert f"{name} {version} {entry['Sum']}".encode() in before[1].splitlines()
        assert f"{name} {version}/go.mod {entry['GoModSum']}".encode() in before[1].splitlines()
    assert (module.read_bytes(), sums.read_bytes()) == before
