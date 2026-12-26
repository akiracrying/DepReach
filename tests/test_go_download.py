"""The public downloader is exercised only through stubs or a networkless test container."""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import go_artifacts, go_download, go_downloads, go_releases, isolated_tests
from tests.test_go_native import _fixture, _module


_REQUESTS = (("example.org/bridge", "v1.0.0"), ("example.org/leaf", "v1.2.3"), ("example.org/leaf", "v1.2.4"))
_ID = b"a1" * 32


def _frame(raw):
    return str(len(raw)).encode() + b"\n" + raw


def _proxy(root):
    app, _ = _fixture(root)
    proxy = root / "proxy"
    _module(proxy, *_REQUESTS[-1], {"go.mod": b"module example.org/leaf\n\ngo 1.22.0\n",
                                    "codec/codec.go": b"package codec\n"})
    return app, proxy


def _artifacts(proxy):
    return b"".join(_frame((proxy / name / "@v" / (version + ext)).read_bytes())
                    for name, version in _REQUESTS for ext in (".mod", ".zip"))


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    app = tmp_path / "checkout"
    app.mkdir()
    (app / ".env").write_bytes(b"synthetic-token")
    monkeypatch.setattr(go_download, "_SUPPORTED", True)
    monkeypatch.setattr(isolated_tests, "_docker", lambda path: "/trusted/docker" if path == app else pytest.fail())
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("unexpected process"))
    return app


def test_only_coordinates_enter_the_pinned_container(checkout, monkeypatch):
    for key in ("DOCKER_HOST", "DOCKER_CONFIG", "HTTP_PROXY", "GITHUB_TOKEN", "GOPROXY", "GOPRIVATE", "GOFLAGS"):
        monkeypatch.setenv(key, "synthetic-token")
    calls = []

    def fake(args, **kw):
        private = kw["cwd"]
        assert not private.is_relative_to(checkout) and not list(private.iterdir())
        assert kw["env"] == {"HOME": str(private), "DOCKER_CONFIG": str(private),
                             **({"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" else {})}
        assert kw["shell"] is kw["check"] is False
        assert kw["stdin"] == kw["stderr"] == subprocess.DEVNULL and kw["timeout"] == 10
        assert args[:4] == ["/trusted/docker", "--host", "unix:///var/run/docker.sock", "run"]
        assert re.fullmatch("depreach-download-[a-f0-9]{32}", args[args.index("--name") + 1])
        assert Path(args[args.index("--cidfile") + 1]).parent == private
        assert {"--pull=never", "--platform=linux/amd64", "--rm", "--read-only", "--cap-drop=ALL",
                "--security-opt=no-new-privileges", "--user=65534:65534", "--pids-limit=128", "--cpus=1",
                "--memory=1g", "--memory-swap=1g", "--log-driver=none", "--workdir=/tmp"} <= set(args)
        assert args[args.index("--network") + 1] == "bridge"
        assert args[args.index("--tmpfs") + 1] == "/tmp:rw,noexec,nosuid,nodev,size=512m,mode=1777"
        assert not any(arg.startswith(("--mount", "--volume", "--env", "--privileged", "-v")) for arg in args)
        assert all(value not in str(args) for value in (str(checkout), "synthetic-token", "direct"))
        start, end = args.index("--entrypoint"), args.index("/bin/sh")
        assert args[start:start + 4] == ["--entrypoint", "/usr/bin/env", isolated_tests.GO_IMAGE, "-i"]
        assert set(args[start + 4:end]) == {
            "PATH=/usr/local/go/bin:/usr/bin:/bin", "GOMODCACHE=/tmp/modules", "HOME=/tmp", "GOENV=off",
            "GOWORK=off", "GOFLAGS=", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOVCS=*:off", "GOAUTH=off",
            "GOPROXY=https://proxy.golang.org", "GOSUMDB=sum.golang.org", "GOMAXPROCS=2",
        }
        assert args[end + 1:] == ["-euc", go_download._SCRIPT, "depreach", *[f"{a}@{b}" for a, b in _REQUESTS]]
        assert 'go mod download -json "$@"' in go_download._SCRIPT and "example.org" not in go_download._SCRIPT
        calls.append(private)
        kw["stdout"].write(b"3\n\x00\xff\n")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", fake)
    assert go_download.fetch(checkout, _REQUESTS, timeout=10) == b"3\n\x00\xff\n"
    private, = calls
    assert not private.exists()
    assert [item.name for item in checkout.iterdir()] == [".env"]


@pytest.mark.parametrize("requests", [
    (), list(_REQUESTS), _REQUESTS * 2, (("example.org/leaf",),), (None,), (["example.org/leaf", "v1.2.3"],),
    (("example.org/Leaf", "v1.2.3"),), (("example.org/../leaf", "v1.2.3"),), (("example.org/leaf;exit", "v1.2.3"),),
    (("example.org/leaf", "latest"),), (("example.org/leaf", "v1.2.3\n"),), (("example.org/leaf", "v2.0.0"),),
    tuple(("example.org/leaf", f"v1.2.{i}") for i in range(65)),
])
def test_reject_invalid_or_duplicate_coordinates_before_docker(checkout, monkeypatch, requests):
    monkeypatch.setattr(isolated_tests, "_docker", lambda *_: pytest.fail())
    with pytest.raises(ValueError, match="^go_download_invalid_request$"):
        go_download.fetch(checkout, requests, timeout=10)


@pytest.mark.parametrize("timeout", [0, -1, 3601, True, 1.0])
def test_invalid_timeout(checkout, timeout):
    with pytest.raises(ValueError, match="^go_download_invalid_request$"):
        go_download.fetch(checkout, _REQUESTS, timeout=timeout)


def test_require_supported_worker_and_external_temporary_directory(checkout, monkeypatch):
    monkeypatch.setattr(go_download, "_SUPPORTED", False)
    with pytest.raises(ValueError, match="^go_download_unsupported_platform$"):
        go_download.fetch(checkout, _REQUESTS, timeout=10)
    monkeypatch.setattr(go_download, "_SUPPORTED", True)
    monkeypatch.setattr(go_download.tempfile, "gettempdir", lambda: str(checkout))
    with pytest.raises(ValueError, match="^go_download_unavailable$"):
        go_download.fetch(checkout, _REQUESTS, timeout=10)


@pytest.mark.parametrize("failure,identity,expected", [
    ("timeout", _ID + b"\n", "timeout"), ("overflow", _ID, "limit"),
    ("timeout", None, "cleanup_failed"), ("timeout", _ID[:-1], "cleanup_failed"),
    ("timeout", b"unrelated-container-name", "cleanup_failed"), ("rm", _ID, "cleanup_failed"),
    ("empty", None, "failed"), ("partial", None, "failed"), ("unavailable", None, "failed"),
])
def test_errors_never_return_partial_output_and_cleanup_requires_own_id(
        checkout, monkeypatch, capsys, failure, identity, expected):
    calls = []
    assert go_download._OUTPUT_LIMIT == 74 * 1024 * 1024
    monkeypatch.setattr(go_download, "_OUTPUT_LIMIT", 32)

    def fake(args, private, timeout, *, stdout=subprocess.DEVNULL):
        calls.append(args[3])
        if args[3] == "rm":
            assert args[4:] == ["--force", _ID.decode()] and timeout == 10 and stdout == subprocess.DEVNULL
            return int(failure == "rm")
        if identity:
            Path(args[args.index("--cidfile") + 1]).write_bytes(identity)
        if failure == "unavailable":
            raise OSError("private-error")
        if failure == "empty":
            return 0
        stdout.write(b"private-data" if failure != "overflow" else b"x" * 33)
        if failure in ("timeout", "rm"):
            raise subprocess.TimeoutExpired(["private-arguments"], timeout)
        return int(failure == "partial")

    monkeypatch.setattr(isolated_tests, "_invoke", fake)
    with pytest.raises(ValueError, match=f"^go_download_{expected}$"):
        go_download.fetch(checkout, _REQUESTS, timeout=10)
    assert calls == (["run", "rm"] if identity in (_ID, _ID + b"\n") else ["run"])
    assert capsys.readouterr() == ("", "")


@pytest.mark.skipif(sys.platform != "linux", reason="requires the trusted system /bin/sh")
@pytest.mark.parametrize("wrong_version", [False, True])
def test_real_shell_reads_only_request_ordered_files(tmp_path, wrong_version):
    private = tmp_path / "sandbox"
    private.mkdir()
    _, proxy = _proxy(private)
    receipts = b'{"Zip":"/ignore-this-location"}'
    version = "unexpected" if wrong_version else isolated_tests.GO_VERSION
    shim = f"""
go() {{
    if test "$1" = version; then
        printf 'go version go{version} linux/amd64\\n'
    else
        test "$*" = "mod download -json {' '.join(f'{a}@{b}' for a, b in _REQUESTS)}"
        printf '%s' '{receipts.decode()}'
    fi
}}
"""
    script = go_download._SCRIPT.replace("/tmp/modules/cache/download/", "./proxy/").replace("/tmp/", "./")
    result = subprocess.run(["/bin/sh", "-euc", shim + script, "depreach", *[f"{a}@{b}" for a, b in _REQUESTS]],
                            cwd=private, env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=10)
    if wrong_version:
        assert result.returncode != 0 and result.stdout == b""
    else:
        assert result.returncode == 0 and result.stdout == _frame(receipts) + _artifacts(proxy)


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv("DEPREACH_GO_CHECKER_IMAGE"),
                    reason="requires the pinned Go image in the local Docker daemon")
def test_networkless_container_with_only_an_authored_file_proxy(tmp_path, monkeypatch):
    assert os.environ["DEPREACH_GO_CHECKER_IMAGE"] == isolated_tests.GO_IMAGE
    app, proxy = _proxy(tmp_path)
    invoke = isolated_tests._invoke

    def offline(args, *pos, **kwargs):
        if args[3] == "run":
            args = list(args)
            args[args.index("--network") + 1] = "none"
            args[args.index("GOPROXY=https://proxy.golang.org")] = "GOPROXY=file:///proxy"
            args[args.index("GOSUMDB=sum.golang.org")] = "GOSUMDB=off"
            entry = args.index("--entrypoint")
            args[entry:entry] = ["--mount", f"type=bind,source={proxy},target=/proxy,readonly"]
            assert "bridge" not in args and "direct" not in args
        else:
            assert args[3] == "rm"
        return invoke(args, *pos, **kwargs)

    monkeypatch.setattr(isolated_tests, "_invoke", offline)
    data = go_download.fetch(app, _REQUESTS, timeout=60)
    count, rest = data.split(b"\n", 1)
    assert count == str(int(count)).encode() and 0 < int(count) <= 8 * 1024 * 1024
    assert set(go_releases._index(rest[:int(count)])) == set(_REQUESTS)
    assert rest[int(count):] == _artifacts(proxy)
    target = tmp_path / "fresh"
    target.mkdir()
    files, snapshot = go_downloads.materialize(target, _REQUESTS, data)
    releases = go_releases.GoReleases(snapshot, outside=(app,))
    artifacts = go_artifacts.Artifacts(files, releases, outside=(app,))
    for name, version in _REQUESTS:
        assert artifacts.lookup(name, version)[0] == (proxy / name / "@v" / (version + ".mod")).read_bytes()
