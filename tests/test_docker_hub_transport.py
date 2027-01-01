"""Replay the HTTP/1.1 encoder and reader against synthetic registry exchanges only."""
import io
import socket
import ssl
from unittest.mock import Mock

import pytest

from scripts import docker_hub_transport as api, oci_export as oci
from tests.test_docker_hub_publish import REPO, TAG
from tests.test_release_image_transfer import transfer


HOST = "registry-1.docker.io"
BASE = "/v2/akiracry/depreach/"
UPLOAD = BASE + "blobs/uploads/"
LOCATION = "https://" + HOST + UPLOAD + "abc-123?_state=opaque%3D"
WRITE, READ = "synthetic.writer", "synthetic.reader"


def reply(status, body=b"", **headers):
    headers.setdefault("Content-Length", str(len(body)))
    fields = "".join(f"{key}: {value}\r\n" for key, value in headers.items())
    return f"HTTP/1.1 {status} Test\r\n{fields}\r\n".encode() + body


def stored(digest):
    return reply(201, **{"Docker-Content-Digest": digest})


def found(digest, body):
    return reply(200, body, **{"Docker-Content-Digest": digest, "Content-Type": oci._MANIFEST})


class Wire:
    def __init__(self, response):
        self.raw = bytearray()
        self.response = response

    def sendall(self, data):
        self.raw.extend(data)

    def makefile(self, mode):
        assert mode == "rb"
        return io.BytesIO(self.response)

    def close(self):
        pass


@pytest.fixture
def host(tmp_path, monkeypatch):
    pins, files = transfer(tmp_path)
    image = api.hub.verify_transfer(*pins)
    digest = image.manifest_digest
    success = found(digest, image.manifest)
    replies = [reply(404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')]
    for ref in (image.config_digest, *image.layer_digests):
        replies.extend([reply(202, Location=LOCATION), stored(ref)])
    replies.extend([stored(digest), success, success])
    wires = []

    def offline(*args, **kwargs):
        pytest.fail("No network")

    def connect(client):
        assert (client.host, client.port) == (HOST, 443)
        assert client._context.check_hostname and client._context.verify_mode == ssl.CERT_REQUIRED
        assert 0 < client.timeout <= 60 and client.debuglevel == 0
        client.sock = Wire(replies.pop(0))
        wires.append(client.sock)

    monkeypatch.setattr(socket, "getaddrinfo", offline)
    monkeypatch.setattr(socket.socket, "connect", offline)
    monkeypatch.setattr(api.HTTPSConnection, "connect", connect)
    monkeypatch.setattr(ssl.SSLContext, "load_default_certs", lambda self: None)
    options = dict(approve=Mock(return_value=True), immutable=Mock(return_value=True),
                   repository_bearer=WRITE, anonymous_bearer=READ)

    def publish():
        return api.publish(*pins, **options)

    return publish, options, replies, wires, image, files


def test_exact_child_streams_and_anonymous_readback(host):
    publish, options, replies, wires, image, files = host
    assert publish() == f"docker.io/{REPO}@{image.manifest_digest}"
    assert not replies
    options["immutable"].assert_called_once_with(REPO, TAG)
    for index, wire in enumerate(wires):
        headers, body = bytes(wire.raw).split(b"\r\n\r\n", 1)
        token = READ if index >= len(wires) - 2 else WRITE
        assert b"Host: registry-1.docker.io\r\n" in headers
        assert headers.count(b"Authorization:") == 1
        assert f"Authorization: Bearer {token}\r\n".encode() in headers
    for i, digest in enumerate((image.config_digest, *image.layer_digests)):
        start, put = wires[1 + 2*i:3 + 2*i]
        assert start.raw.startswith(f"POST {UPLOAD} HTTP/1.1\r\n".encode())
        head, body = bytes(put.raw).split(b"\r\n\r\n", 1)
        assert head.startswith(f"PUT {UPLOAD}abc-123?_state=opaque%3D&digest={digest} HTTP/1.1".encode())
        assert b"Transfer-Encoding: chunked" in head
        blocks = []
        while body != b"0\r\n\r\n":
            size, body = body.split(b"\r\n", 1)
            n = int(size, 16)
            assert 0 < n <= 65536 and body[n:n+2] == b"\r\n"
            blocks.append(body[:n])
            body = body[n+2:]
        assert b"".join(blocks) == files[oci._name(digest)]
    assert wires[-3].raw.startswith(f"PUT {BASE}manifests/{TAG} HTTP/1.1".encode())
    assert wires[-3].raw.endswith(image.manifest)
    for wire, ref in zip(wires[-2:], (image.manifest_digest, TAG)):
        assert wire.raw.startswith(f"GET {BASE}manifests/{ref} HTTP/1.1".encode())


def refused(publish):
    with pytest.raises(ValueError) as error:
        publish()
    assert str(error.value) == "Docker Hub publication could not be verified."
    assert error.value.__context__ is None


@pytest.mark.parametrize("location", [
    "https://other.example" + UPLOAD + "x", "//other.example" + UPLOAD + "x",
    "http://" + HOST + UPLOAD + "x", "https://" + HOST + "@other.example" + UPLOAD + "x",
    UPLOAD + "abc?digest=other", UPLOAD + "../other", UPLOAD + "abc%2Fother", "/v2/other/blobs/uploads/x",
])
def test_untrusted_location_stops_before_blob(host, location):
    publish, _, replies, wires, *_ = host
    replies[1] = reply(202, Location=location)
    refused(publish)
    assert len(wires) == 2


@pytest.mark.parametrize("proof", [False, None, 1, PermissionError(WRITE)])
def test_enforcement_must_be_live_on_connected_socket(host, proof):
    publish, options, _, wires, *_ = host
    observed = []

    def confirm(repo, tag):
        observed.append((repo, tag, len(wires), bytes(wires[-1].raw)))
        if isinstance(proof, Exception):
            raise proof
        return proof

    options["immutable"] = confirm
    refused(publish)
    assert observed == [(REPO, TAG, 8, b"")]
    assert not wires[-1].raw


@pytest.mark.parametrize("index,response", [
    (0, reply(404, b"{}")), (0, reply(401)), (1, reply(307, Location=LOCATION)),
    (2, stored("sha256:" + "a" * 64)), (7, reply(409)), (7, reply(412)),
    (8, reply(302, Location=LOCATION)), (9, reply(200, **{"Content-Length": "1048577"})),
    (9, found("sha256:" + "b" * 64, b"different")),
])
def test_failure_never_retries(host, index, response):
    publish, _, replies, wires, *_ = host
    replies[index] = response
    refused(publish)
    assert len(wires) == index + 1


def test_off_origin_completion_location_blocks_manifest(host):
    publish, _, replies, wires, image, _ = host
    replies[2] = reply(201, Location="https://other.example/blob",
                       **{"Docker-Content-Digest": image.config_digest})
    refused(publish)
    assert len(wires) == 3


@pytest.mark.parametrize("index", [8, 9])
def test_consistent_but_different_public_bytes_withhold_pin(host, index):
    publish, _, replies, wires, *_ = host
    other = b"other manifest"
    replies[index] = found("sha256:" + api.sha256(other).hexdigest(), other)
    refused(publish)
    assert len(wires) == index + 1


def test_existing_tag_only_reads_and_conflict_stops(host):
    publish, options, replies, wires, image, _ = host
    replies[:] = [replies[-1]] * 3
    assert publish().endswith(image.manifest_digest)
    assert len(wires) == 3 and all(w.raw.startswith(b"GET ") for w in wires)
    options["immutable"].assert_not_called()
    replies.append(found("sha256:" + api.sha256(b"other").hexdigest(), b"other"))
    refused(publish)
    assert len(wires) == 4


@pytest.mark.parametrize("change", [
    dict(anonymous_bearer=WRITE), dict(repository_bearer="bad\r\nX: injected"), dict(immutable=None),
])
def test_invalid_capabilities_never_connect(host, change):
    publish, options, _, wires, *_ = host
    options.update(change)
    refused(publish)
    assert not wires
