"""Opt-in Docker Hub adapter for a trusted host with registry-enforced immutable tags."""
from contextlib import closing
from hashlib import sha256
from http.client import HTTPSConnection
import re
import ssl

from scripts import docker_hub_publish as hub
from scripts import oci_export as oci


_HOST = "registry-1.docker.io"
_BASE = "/v2/" + hub._REPO + "/"
_UPLOAD = _BASE + "blobs/uploads/"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")


def _require(ok):
    if not ok:
        raise ValueError(hub._ERROR)


def _request(token, method, path, *, body=None, media=None, guard=None):
    headers = {"Authorization": "Bearer " + token, "Accept": oci._MANIFEST,
               "Accept-Encoding": "identity", "Cache-Control": "no-cache", "Connection": "close"}
    if media:
        headers["Content-Type"] = media
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    context.set_alpn_protocols(["http/1.1"])
    with closing(HTTPSConnection(_HOST, context=context, timeout=30)) as client:
        client.set_debuglevel(0)
        client.connect()
        client.auto_open = False
        if guard is not None:
            _require(guard() is True)
        client.request(method, path, body=body, headers=headers, encode_chunked=media == "application/octet-stream")
        with client.getresponse() as reply:
            _require(reply.status in (200, 201, 202, 404))
            fields = {}
            budget = 32 * 1024
            for key, value in reply.getheaders():
                key = key.lower()
                budget -= len(key) + len(value)
                _require(budget >= 0 and key not in fields)
                fields[key] = value
            _require(fields.get("content-encoding", "identity") == "identity")
            limit = oci._METADATA if method == "GET" else 8192
            length = fields.get("content-length")
            if length is not None:
                _require("transfer-encoding" not in fields and re.fullmatch("[0-9]{1,7}", length)
                         and int(length) <= limit)
            else:
                _require(fields.get("transfer-encoding", "").lower() == "chunked")
            raw = reply.read(limit + 1)
            _require(len(raw) <= limit and (length is None or len(raw) == int(length)))
            return reply.status, fields, raw


def _manifest(token, reference, *, lookup=False):
    _require(_TAG.fullmatch(reference) or _DIGEST.fullmatch(reference))
    status, fields, raw = _request(token, "GET", _BASE + "manifests/" + reference)
    _require("location" not in fields)
    if lookup and status == 404:
        error, = oci._json(raw)["errors"]
        _require(error["code"] == "MANIFEST_UNKNOWN")
        return None
    _require(status == 200 and fields["content-type"] == oci._MANIFEST)
    digest = "sha256:" + sha256(raw).hexdigest()
    _require(fields["docker-content-digest"] == digest)
    return digest, raw


def _stored(status, fields, digest, path):
    _require(status == 201 and fields["docker-content-digest"] == digest)
    if "location" in fields:
        _require(fields["location"] in (path, "https://" + _HOST + path))
    return digest


def _destination(location, digest):
    # Only an origin-relative or exact HTTPS upload resource and opaque state.
    path = location.removeprefix("https://" + _HOST)
    _require(len(path) <= 8192 and re.fullmatch(
        _UPLOAD + r"[A-Za-z0-9_-]{1,128}(?:\?_state=[A-Za-z0-9_-]+(?:=|%3D){0,2})?", path))
    return path + ("&" if "?" in path else "?") + "digest=" + digest


class _Writer:
    def __init__(self, token, immutable):
        self._token = token
        self._immutable = immutable

    def lookup(self, repository, tag):
        _require(repository == hub._REPO and _TAG.fullmatch(tag))
        result = _manifest(self._token, tag, lookup=True)
        return None if result is None else result[0]

    def upload(self, repository, digest, blocks):
        _require(repository == hub._REPO and _DIGEST.fullmatch(digest))
        status, fields, _ = _request(self._token, "POST", _UPLOAD, body=b"")
        _require(status == 202)
        path = _destination(fields["location"], digest)

        def stream():
            actual = sha256()
            for block in blocks:
                actual.update(block)
                yield block
            _require("sha256:" + actual.hexdigest() == digest)

        status, fields, _ = _request(self._token, "PUT", path, body=stream(), media="application/octet-stream")
        return _stored(status, fields, digest, _BASE + "blobs/" + digest)

    def create(self, repository, tag, manifest):
        _require(repository == hub._REPO and _TAG.fullmatch(tag))
        # The registry must reject competing replacements atomically. A GET is not a lock.
        status, fields, _ = _request(
            self._token, "PUT", _BASE + "manifests/" + tag, body=manifest, media=oci._MANIFEST,
            guard=lambda: self._immutable(repository, tag))
        digest = "sha256:" + sha256(manifest).hexdigest()
        return _stored(status, fields, digest, _BASE + "manifests/" + digest)


def publish(directory, receipt_sha256, version, revision, wheel_sha256, *,
            approve, immutable, repository_bearer, anonymous_bearer):
    """Use separate host-issued credentials and a live, exact-tag enforcement check."""
    try:
        _require(callable(immutable) and callable(approve))
        for token in (repository_bearer, anonymous_bearer):
            _require(type(token) is str and 0 < len(token) <= 16384
                     and re.fullmatch(r"[a-zA-Z0-9._~+/-]+=*", token))
        _require(repository_bearer != anonymous_bearer)

        def anonymous(repository, reference):
            _require(repository == hub._REPO)
            return _manifest(anonymous_bearer, reference)

        return hub.publish(directory, receipt_sha256, version, revision, wheel_sha256,
                           approve=approve, registry=_Writer(repository_bearer, immutable), anonymous=anonymous)
    except Exception:
        # Keep host exceptions, authorization values and upload state out of diagnostics.
        pass
    raise ValueError(hub._ERROR)
