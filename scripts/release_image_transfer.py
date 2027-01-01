"""Read the exact verified linux/amd64 child from a release image transfer."""
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
from tarfile import TarError
from types import MappingProxyType
from typing import Iterator, Mapping

from scripts import oci_export as oci


def _receiver():
    # Only the trusted checkout supplies code. Never import from the transfer.
    path = Path(__file__).resolve().parents[1] / "tests/containers/verify-image-export.py"
    spec = spec_from_file_location("_release_export_receiver", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_verify = _receiver()
_ERROR = "Invalid or changed release image transfer."


def _require(ok):
    if not ok:
        raise ValueError(_ERROR)


@contextmanager
def _archive(folder, snapshot):
    path = folder / "image.tar"
    _require(_verify._snapshot(folder) == snapshot)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb", buffering=0) as stream:
        identity = snapshot[path][0]
        _require(_verify._identity(os.fstat(stream.fileno())) == identity)
        yield stream
        _require(_verify._identity(os.fstat(stream.fileno())) == identity)
    _require(_verify._snapshot(folder) == snapshot)


@dataclass(frozen=True)
class _Layer:
    offset: int
    size: int
    chunks: tuple[bytes, ...]


def _bind_layer(stream, member, descriptor):
    offset, remaining = member
    _require(remaining == descriptor["size"])
    stream.seek(offset)
    digest, chunks = sha256(), []
    while remaining:
        size = min(remaining, oci._CHUNK)
        data = stream.read(size)
        _require(len(data) == size)
        digest.update(data)
        chunks.append(sha256(data).digest())
        remaining -= size
    _require("sha256:" + digest.hexdigest() == descriptor["digest"])
    return _Layer(offset, member[1], tuple(chunks))


@dataclass(frozen=True, repr=False)
class ReleaseImage(oci.ResolvedImage):
    """Immutable metadata and bounded access to the selected compressed layers."""

    _folder: Path = field(repr=False)
    _snapshot: Mapping = field(repr=False)
    _layers: Mapping[str, _Layer] = field(repr=False)

    def iter_layer(self, digest: str) -> Iterator[bytes]:
        """Yield authenticated compressed bytes in manifest order within one layer."""
        try:
            _require(type(digest) is str and digest in self._layers)
            layer = self._layers[digest]
            with _archive(self._folder, self._snapshot) as stream:
                stream.seek(layer.offset)
                remaining = layer.size
                for expected in layer.chunks:
                    size = min(remaining, oci._CHUNK)
                    data = stream.read(size)
                    # Verify before yielding, even if a writer restored the timestamp.
                    _require(len(data) == size and sha256(data).digest() == expected)
                    remaining -= size
                    yield data
                _require(remaining == 0)
        except (OSError, ValueError):
            raise ValueError(_ERROR) from None


def verify_transfer(directory, receipt_sha256, version, revision, wheel_sha256) -> ReleaseImage:
    """Verify independently supplied release pins and bind one local image for reading."""
    try:
        folder = Path(directory)
        pins = folder, receipt_sha256, version, revision, wheel_sha256
        index, kit = _verify.verify_evidence(*pins)
        snapshot = _verify._snapshot(folder)
        path = folder / "image.tar"
        image = oci.resolve_export(path, index)
        runtime = oci._json(image.config)["config"]
        labels = runtime["Labels"]
        _require(runtime["User"] == "10001:10001"
                 and labels["org.opencontainers.image.source"] == "https://github.com/akiracrying/DepReach"
                 and labels["org.opencontainers.image.version"] == version
                 and labels["org.opencontainers.image.revision"] == revision
                 and labels["io.github.akiracrying.depreach.kit-manifest-sha256"] == kit)
        with _archive(folder, snapshot) as stream:
            members = oci._members(stream, os.fstat(stream.fileno()).st_size)
            layers = {d["digest"]: _bind_layer(stream, members[oci._name(d["digest"])], d)
                      for d in oci._json(image.manifest)["layers"]}
        # Close the interval between receipt authentication and indexing the archive.
        _require(_verify.verify_evidence(*pins) == (index, kit) and _verify._snapshot(folder) == snapshot)
        return ReleaseImage(image.index_digest, image.manifest_digest, image.config_digest,
                            image.manifest, image.config, image.layer_digests, folder,
                            MappingProxyType(snapshot), MappingProxyType(layers))
    except (OSError, ValueError, TypeError, LookupError, AttributeError, RecursionError, OverflowError, TarError):
        raise ValueError(_ERROR) from None
