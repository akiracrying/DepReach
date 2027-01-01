"""Opt-in Docker Hub publication through trusted, host-owned capabilities."""
from collections.abc import Callable, Iterator
from typing import Protocol

from scripts.release_image_transfer import verify_transfer


_REPO = "akiracry/depreach"
_ERROR = "Docker Hub publication could not be verified."


class Registry(Protocol):
    def lookup(self, repository: str, tag: str) -> str | None:
        """Return the digest, or None only for a confirmed absent tag."""
        ...

    def upload(self, repository: str, digest: str, blocks: Iterator[bytes]) -> str:
        """Drain the verified stream synchronously and confirm the stored digest."""
        ...

    def create(self, repository: str, tag: str, manifest: bytes) -> str:
        """Atomically create an absent tag or confirm identical content. Never replace."""
        ...


def _require(ok):
    if not ok:
        raise ValueError(_ERROR)


def _upload(registry, digest, blocks):
    complete = False

    def stream():
        nonlocal complete
        yield from blocks
        complete = True

    chunks = stream()
    try:
        stored = registry.upload(_REPO, digest, chunks)
        _require(complete and type(stored) is str and stored == digest)
    finally:
        chunks.close()


def publish(directory, receipt_sha256: str, version: str, revision: str, wheel_sha256: str, *,
            approve: Callable[[str, str, str, str, str, str], bool],
            registry: Registry, anonymous: Callable[[str, str], tuple[str, bytes]]) -> str:
    """Require independent release authorization and anonymous tag and digest reads."""
    try:
        _require(all(type(pin) is str for pin in (receipt_sha256, version, revision, wheel_sha256)))
        image = verify_transfer(directory, receipt_sha256, version, revision, wheel_sha256)
        digest = image.manifest_digest
        tag = "v" + version
        _require(approve(_REPO, version, revision, wheel_sha256, receipt_sha256, digest) is True)
        existing = registry.lookup(_REPO, tag)
        if existing is None:
            _upload(registry, image.config_digest, iter((image.config,)))
            for layer in dict.fromkeys(image.layer_digests):
                _upload(registry, layer, image.iter_layer(layer))
            existing = registry.create(_REPO, tag, image.manifest)
        _require(type(existing) is str and existing == digest)
        for reference in (digest, tag):
            reported, body = anonymous(_REPO, reference)
            _require(type(reported) is str and reported == digest
                     and type(body) is bytes and body == image.manifest)
        return f"docker.io/{_REPO}@{digest}"
    except Exception:
        raise ValueError(_ERROR) from None
