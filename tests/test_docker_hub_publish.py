"""Exercise publication without a daemon, credentials or registry access."""
from unittest.mock import Mock, call

import pytest

from scripts import oci_export as oci
from scripts.docker_hub_publish import publish
from scripts.release_image_transfer import verify_transfer
from tests.test_release_image_transfer import REVISION, VERSION, WHEEL, transfer
from tests.test_oci_export import _digest


REPO = "akiracry/depreach"
TAG = "v1.2.3"


class Hub:
    def __init__(self):
        self.tags = {}
        self.blobs = {}
        self.writes = []
        self.reads = []

    def lookup(self, repo, tag):
        return self.tags.get((repo, tag))

    def upload(self, repo, digest, blocks):
        data = b"".join(blocks)
        self.writes.append((repo, digest))
        self.blobs[digest] = data
        return _digest(data)

    def create(self, repo, tag, body):
        self.writes.append((repo, tag))
        self.body = body
        return self.tags.setdefault((repo, tag), _digest(body))

    def public(self, repo, ref):
        self.reads.append((repo, ref))
        return self.tags.get((repo, ref), ref), self.body


@pytest.fixture
def release(tmp_path):
    pins, files = transfer(tmp_path)
    image = verify_transfer(*pins)
    hub = Hub()
    options = dict(approve=Mock(return_value=True), registry=hub, anonymous=hub.public)
    return pins, files, image, hub, options


def test_publish_exact_child_and_repeat_without_writes(release):
    pins, files, image, hub, options = release
    digest = image.manifest_digest
    for attempt in (1, 2):
        assert publish(*pins, **options) == f"docker.io/{REPO}@{digest}"
        approval = call(REPO, VERSION, REVISION, WHEEL, pins[1], digest)
        assert options["approve"].call_args_list == [approval] * attempt
        assert hub.tags == {(REPO, TAG): digest}
        blobs = (image.config_digest, *image.layer_digests)
        assert hub.writes == [(REPO, ref) for ref in (*blobs, TAG)]
        assert hub.blobs == {ref: files[oci._name(ref)] for ref in blobs}
        assert hub.body == files[oci._name(digest)]
        assert hub.reads == [(REPO, digest), (REPO, TAG)] * attempt


@pytest.mark.parametrize("slot,value", [(1, None), (1, "f" * 64), (2, "latest"), (2, "1.2.4"),
                                        (3, "a" * 40), (4, "b" * 64)])
def test_wrong_release_never_reaches_host(release, slot, value):
    pins, _, _, hub, options = release
    with pytest.raises(ValueError):
        publish(*pins[:slot], value, *pins[slot + 1:], **options)
    options["approve"].assert_not_called()
    assert not hub.writes and not hub.reads


@pytest.mark.parametrize("approval", [None, False, 1, PermissionError("private")])
def test_requires_positive_host_authorization(release, approval):
    pins, _, _, hub, options = release
    options["approve"] = Mock(side_effect=[approval])
    with pytest.raises(ValueError, match="^Docker Hub publication could not be verified[.]$"):
        publish(*pins, **options)
    assert not hub.writes and not hub.reads


@pytest.mark.parametrize("race", [False, True])
def test_preserve_other_tag_even_if_created_during_upload(release, race):
    pins, _, _, hub, options = release
    hub.tags[REPO, TAG] = _digest(b"other")
    if race:
        hub.lookup = lambda *_: None
    with pytest.raises(ValueError):
        publish(*pins, **options)
    assert hub.tags == {(REPO, TAG): _digest(b"other")}
    assert not hub.reads
    if not race:
        assert not hub.writes


def test_layer_changed_after_authorization(release):
    pins, files, image, hub, options = release
    first = image.layer_digests[0]

    def change(*args):
        path = pins[0] / "image.tar"
        raw = files[oci._name(first)]
        path.write_bytes(path.read_bytes().replace(raw, raw[::-1]))
        return True

    options["approve"] = change
    with pytest.raises(ValueError):
        publish(*pins, **options)
    assert first not in hub.blobs and not hub.tags


@pytest.mark.parametrize("fault", ["short", "wrong", "lookup"])
def test_failed_transport_never_creates_tag(release, fault):
    pins, _, _, hub, options = release
    if fault == "lookup":
        hub.lookup = Mock(side_effect=TimeoutError())
    elif fault == "short":
        hub.upload = lambda repo, digest, blocks: digest
    else:
        hub.upload = lambda repo, digest, blocks: _digest(b"".join(blocks) + b"x")
    with pytest.raises(ValueError):
        publish(*pins, **options)
    assert not hub.tags and not hub.reads


@pytest.mark.parametrize("by_tag", [True, False])
@pytest.mark.parametrize("fault", ["digest", "body", "unavailable"])
def test_anonymous_verification_required_even_on_retry(release, by_tag, fault):
    pins, _, image, hub, options = release

    def read(repo, ref):
        digest, body = hub.public(repo, ref)
        if (ref == TAG) != by_tag:
            return digest, body
        if fault == "unavailable":
            raise PermissionError()
        return (image.index_digest, body) if fault == "digest" else (digest, body + b" ")

    options["anonymous"] = read
    for _ in range(2):
        with pytest.raises(ValueError):
            publish(*pins, **options)
        assert hub.tags == {(REPO, TAG): image.manifest_digest}
