"""Synthetic Cargo index entries and an offline HTTP transport."""
import hashlib
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from scripts import cargo_registry as registry
from scripts.cargo_registry import CargoReleases


_PRIVATE = "private-do-not-export"


def _row(name="demo", vers="1.0.0", **fields):
    return {"name": name, "vers": vers, "deps": [], "features": {},
            "cksum": "a" * 64, "yanked": False, **fields}


def _sparse(*rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


def _snapshot(tmp_path, rows):
    path = tmp_path / "releases.json"
    path.write_bytes(rows if isinstance(rows, bytes) else json.dumps(rows, indent=2).encode())
    return path


class _Body:
    def __init__(self, blocks):
        self.blocks = blocks
        self.closed = self.read = False

    def stream(self, size, decode_content):
        assert 0 < size <= 65536
        self.read = True
        for block in self.blocks:
            if isinstance(block, Exception):
                raise block
            yield block

    def close(self):
        self.closed = True

    release_conn = close


@pytest.fixture(autouse=True)
def transport(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or ambient credentials")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.sessions.get_netrc_auth", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setenv("HTTPS_PROXY", "https://proxy.invalid")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", _PRIVATE)
    calls, responses = [], []
    original = requests.Session.__init__

    def seed_cookie(session):
        original(session)
        session.cookies.set("session", _PRIVATE)

    def send(adapter, request, **kwargs):
        calls.append((request, kwargs))
        if not responses:
            pytest.fail("Unexpected HTTP request")
        response = responses.pop(0)
        if isinstance(response, Exception):
            raise response
        response.request = request
        response.url = request.url
        return response

    def queue(*blocks, status=200, headers=None):
        response = requests.Response()
        response.status_code = status
        response.raw = _Body(blocks)
        response.headers.update(headers or {})
        responses.append(response)
        return response

    monkeypatch.setattr(requests.Session, "__init__", seed_cookie)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    return SimpleNamespace(calls=calls, queue=queue, responses=responses)


def test_snapshot_is_immutable_and_has_no_network_fallback(tmp_path, transport):
    dependency = {"name": "alias", "package": "other", "req": "^2", "kind": "normal",
                  "target": "cfg(windows)", "registry": "https://private.invalid/" + _PRIVATE}
    old = _row(deps=[dependency], yanked=True)
    new = _row(vers="1.2.0-rc.3+build", v=2, features2={"opt": ["dep:extra"]}, links="lib",
               pubtime="2025-02-01T04:05:06Z", rust_version="1.82")
    other = _row("other")
    del other["features"]
    path = _snapshot(tmp_path, [old, new, other])
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    provider = CargoReleases(path, network=True)
    assert provider.info == {"source": "cargo", "mode": "snapshot", "sha256": digest, "records": 3}
    path.write_text("changed after load", encoding="utf-8")
    result = provider.lookup("demo", "1.0.0")
    assert result == old
    result["deps"][0].clear()
    assert provider.lookup("demo", "1.0.0") == old
    assert provider.lookup("demo", new["vers"]) == new
    assert provider.lookup("other", "1.0.0") == other
    assert provider.lookup("demo", "1.2.0-rc.3") is None
    assert provider.lookup("Demo", "1.0.0") is None
    assert provider.lookup("missing", "1.0.0") is None
    assert not transport.calls


def test_disabled_and_empty_snapshot_cannot_enable_network(tmp_path, transport):
    provider = CargoReleases()
    assert provider.info["mode"] == "disabled"
    provider.info["mode"] = "network"
    assert provider.lookup("demo", "1.0.0") is None
    assert CargoReleases(_snapshot(tmp_path, [])).lookup("demo", "1.0.0") is None
    with pytest.raises(ValueError):
        CargoReleases(network="false")
    assert not transport.calls


@pytest.mark.parametrize("data", [
    b"", b"[", b"[] []", b"\xff", b'[{"name":"private-do-not-export","name":"demo"}]',
    b'[{"deps": [{"req":"1","req":"2"}]}]', b"[NaN]", b"[1.5]", _sparse(_row(), _row("second")),
    None, {}, _row(), [None], [_row(), _row()], [_row(), _row(vers="1.0.0+build")],
    [_row("Demo"), _row("demo", "2.0.0")], [_row("my-demo"), _row("my_demo")],
    [_row(name="../invalid")], [_row(vers="~1.0")], [_row(cksum=None)], [_row(cksum="f" * 63)],
    [_row(cksum="A" * 64)], [_row(cksum="z" * 64)], [_row(yanked=1)], [_row(yanked="false")],
    [_row(v=True)], [_row(v=3)], [_row(features2={})], [_row(features=[])], [_row(features={"a": [1]})],
    [_row(deps={})], [_row(deps=[None])], [_row(deps=[{"name": "other"}])],
    [_row(deps=[{"name": "other", "req": "*", "optional": 0}])], [_row(rust_version=">=1")],
    [_row(pubtime="2025-02-30T00:00:00Z")], [_row(download="https://invalid/" + _PRIVATE)],
])
def test_invalid_snapshot_rejected_before_first_lookup(tmp_path, data):
    with pytest.raises(ValueError, match="^Invalid Cargo release snapshot$"):
        CargoReleases(_snapshot(tmp_path, data))


@pytest.mark.parametrize("key", ["name", "vers", "cksum", "yanked", "deps"])
def test_required_release_fields_cannot_be_omitted(tmp_path, key):
    row = _row()
    del row[key]
    with pytest.raises(ValueError):
        CargoReleases(_snapshot(tmp_path, [row]))


def test_local_source_is_bounded_regular_and_unlinked(tmp_path, monkeypatch):
    path = _snapshot(tmp_path, [_row()])
    for location in (tmp_path, tmp_path / _PRIVATE, tmp_path / "dir" / ".." / path.name):
        with pytest.raises(ValueError):
            CargoReleases(location)
    with monkeypatch.context() as limited:
        limited.setattr(registry, "_MAX_SNAPSHOT", path.stat().st_size - 1)
        with pytest.raises(ValueError):
            CargoReleases(path)
    with monkeypatch.context() as limited:
        limited.setattr(registry, "_MAX_RECORDS", 0)
        with pytest.raises(ValueError):
            CargoReleases(path)
    if os.name == "posix":
        link = tmp_path / "ref"
        link.symlink_to(path)
        directory = tmp_path / "directory"
        directory.symlink_to(tmp_path, target_is_directory=True)
        for location in (link, directory / path.name):
            with pytest.raises(ValueError):
                CargoReleases(location)
        os.link(path, tmp_path / "linked")
        with pytest.raises(ValueError):
            CargoReleases(path)


@pytest.mark.parametrize("changes", [
    {"st_nlink": 2}, {"st_file_attributes": stat.FILE_ATTRIBUTE_REPARSE_POINT},
    {"st_mode": stat.S_IFLNK}, {"st_mode": stat.S_IFIFO}, {"st_ino": 0},
])
def test_link_device_or_identity_change_without_os_link_privileges(tmp_path, monkeypatch, changes):
    path = _snapshot(tmp_path, [_row()])
    original = Path.lstat

    def altered(item):
        info = original(item)
        if item != path:
            return info
        attrs = {key: getattr(info, key) for key in ("st_mode", "st_nlink", "st_dev", "st_ino",
                                                     "st_size", "st_ctime_ns", "st_mtime_ns")}
        return SimpleNamespace(**{**attrs, **changes})

    monkeypatch.setattr(Path, "lstat", altered)
    with pytest.raises(ValueError):
        CargoReleases(path)


@pytest.mark.parametrize("name", [
    "", "a" * 65, "1abc", "_abc", "-abc", "nul", "Con", "LPT1", "com0", "abc\n", "α", "../abc",
    "https://index.crates.io/1/a", "a\\b", "abc%2Fdef", "a?key=secret", "a.b", [], None,
])
def test_bad_names_never_generate_a_request(transport, name):
    with pytest.raises(ValueError, match="coordinates"):
        CargoReleases(network=True).lookup(name, "1.0.0")
    assert not transport.calls


@pytest.mark.parametrize("version", [
    "", "v1.0.0", "1", "2.1", "1.2.3\n", "1.2.03", "1.2.3-00", "1.2.３", ">=1.2.3",
    "1.2.3+bad/path", "1.2.3-" + "x" * 260, f"{2**64}.0.0", {}, None,
])
def test_bad_versions_never_generate_a_request(transport, version):
    with pytest.raises(ValueError, match="coordinates"):
        CargoReleases(network=True).lookup("demo", version)
    assert not transport.calls


@pytest.mark.parametrize("name,path", [
    ("A", "1/a"), ("Ab", "2/ab"), ("A_C", "3/a/a_c"), ("DEMO", "de/mo/demo"),
    ("My-Demo_123", "my/-d/my-demo_123"),
])
def test_only_one_sparse_get_per_name_no_archive_credentials_or_redirect(transport, name, path):
    first, second = _row(name), _row(name, "1.0.1", yanked=True)
    data = _sparse(first, second).replace(b"\n", b"\r\n")
    response = transport.queue(data[:3], data[3:], headers={"Content-Length": str(len(data))})
    provider = CargoReleases(network=True)
    assert provider.info == {"source": "cargo", "mode": "network"}
    assert not transport.calls
    with ThreadPoolExecutor(max_workers=4) as executor:
        versions = ["2.0.0", "1.0.1", "1.0.0", "1.0.1"]
        rows = list(executor.map(lambda version: provider.lookup(name, version), versions))
    assert rows == [None, second, first, second]
    assert response.raw.read and response.raw.closed
    (request, options), = transport.calls
    assert request.method == "GET" and request.url == "https://index.crates.io/" + path and request.body is None
    assert "Authorization" not in request.headers and "Cookie" not in request.headers
    assert _PRIVATE not in str(request.headers) and request.headers["Accept-Encoding"] == "identity"
    assert not options["proxies"] and options["verify"] is True
    assert options["stream"] is True and options["timeout"] == (5, 15)


def _failed(provider, name="demo"):
    with pytest.raises(ValueError, match="^Cargo index unavailable or invalid$"):
        provider.lookup(name, "1.0.0")


def test_sparse_file_is_frozen_without_substituting_a_name_collision(transport):
    transport.queue(_sparse(_row("Demo")))
    provider = CargoReleases(network=True)
    assert provider.lookup("Demo", "1.0.0") == _row("Demo")
    _failed(provider, "demo")
    assert len(transport.calls) == 1


@pytest.mark.parametrize("status", [404, 410, 451, 206, 301, 302, 307, 308, 401, 403, 429, 500, 503])
def test_absence_is_distinct_from_failed_request(transport, status):
    response = transport.queue(_PRIVATE.encode(), status=status, headers={"Location": "https://example.invalid/"})
    provider = CargoReleases(network=True)
    for _ in range(2):
        if status in (404, 410):
            assert provider.lookup("demo", "1.0.0") is None
        else:
            _failed(provider)
    assert len(transport.calls) == 1 and response.raw.closed and not response.raw.read


@pytest.mark.parametrize("data", [
    b"", b"\n", b"[]", b"\xff", _sparse(_row()) + b"\n", _sparse(_row()) + b"{",
    _sparse(_row(), _row("other")), _sparse(_row("Demo")), _sparse(_row(), _row()),
    _sparse(_row(), _row(vers="1.0.0+other")), _sparse(_row(), _row(vers="1.0.1", cksum="")),
    _sparse(_row()).replace(b'"deps":', b'"deps":[],"deps":'), requests.Timeout(_PRIVATE),
])
def test_partial_or_misdirected_index_never_authorizes_a_release(transport, data):
    response = transport.queue(data)
    provider = CargoReleases(network=True)
    _failed(provider)
    _failed(provider)
    assert response.raw.closed and len(transport.calls) == 1


@pytest.mark.parametrize("headers", [
    {"Content-Length": "abc"}, {"Content-Length": "-1"}, {"Content-Length": "1"}, {"Content-Length": "5000"},
    {"Content-Range": "bytes 0-5/100"}, {"Content-Encoding": "gzip"}, {"Transfer-Encoding": "gzip"},
    {"Transfer-Encoding": "chunked", "Content-Length": "100"},
])
def test_invalid_lengths_ranges_and_encodings(transport, headers):
    response = transport.queue(_sparse(_row()), headers=headers)
    _failed(CargoReleases(network=True))
    assert response.raw.closed


def test_aggregate_request_and_byte_limits_and_cache(transport, monkeypatch):
    demo = _sparse(_row())
    monkeypatch.setattr(registry, "_MAX_NETWORK", len(demo))
    transport.queue(demo)
    provider = CargoReleases(network=True)
    assert provider.lookup("demo", "1.0.0") == _row()
    _failed(provider, "second")
    assert provider.lookup("demo", "1.0.0") == _row()
    monkeypatch.setattr(registry, "_MAX_REQUESTS", 1)
    transport.responses.append(requests.ConnectionError(_PRIVATE))
    provider = CargoReleases(network=True)
    _failed(provider)
    _failed(provider, "second")
    assert len(transport.calls) == 2


def test_oversized_and_expired_streams_rejected(transport, monkeypatch):
    data = _sparse(_row())
    with monkeypatch.context() as limited:
        limited.setattr(registry, "_MAX_CRATE", len(data) - 1)
        response = transport.queue(data[:-1], data[-1:])
        _failed(CargoReleases(network=True))
        assert response.raw.closed
    times = iter((0, 0, registry._TIMEOUT, registry._TIMEOUT))
    monkeypatch.setattr(registry, "time", SimpleNamespace(monotonic=lambda: next(times)))
    response = transport.queue(data)
    provider = CargoReleases(network=True)
    _failed(provider)
    _failed(provider, "second")
    assert response.raw.closed and len(transport.calls) == 2
