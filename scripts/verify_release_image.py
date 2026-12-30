"""Compare a trusted Docker inspect snapshot on stdin with independent release inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from scripts import ci_setup, release_check
from scripts.polyglot import _invalid_constant, _unique


_MAX_BYTES = 1024 * 1024
_SOURCE = "https://github.com/akiracrying/DepReach"
_ERROR = "DepReach release image verification failed."

# A single deployable image only. Index selection and artifact manifests are outside this check.
_OCI = "application/vnd.oci.image.manifest.v1+json"
_DOCKER = "application/vnd.docker.distribution.manifest.v2+json"
_CONFIG = {
    _OCI: "application/vnd.oci.image.config.v1+json",
    _DOCKER: "application/vnd.docker.container.image.v1+json",
}
_OCI_TAR = "application/vnd.oci.image.layer.v1.tar"
_LAYERS = {
    _OCI: (_OCI_TAR, _OCI_TAR + "+gzip", _OCI_TAR + "+zstd"),
    _DOCKER: ("application/vnd.docker.image.rootfs.diff.tar.gzip",),
}


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # Argument errors can contain private registry data.
        raise ValueError(_ERROR)


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


def _require_digest(value):
    _require(isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value)
             and len(set(value.removeprefix("sha256:"))) > 1)


def _pin_digest(pin):
    _require(isinstance(pin, str) and ci_setup._image(pin))
    registry = pin.split("/", 1)[0]
    _require(registry == "localhost" or "." in registry or ":" in registry)
    digest = pin.split("@", 1)[1]
    _require_digest(digest)
    return digest


def validate_approval(pin, version, revision):
    """Reject missing or invalid release inputs before inspecting a local image."""
    digest = _pin_digest(pin)
    _require(isinstance(version, str) and isinstance(revision, str))
    _require(len(version) <= 63 and release_check._TAG.fullmatch("v" + version) and version != "0.0.0")
    _require(release_check._SHA.fullmatch(revision) and revision != "0" * 40)
    return digest


def verified_image(raw, pin, version, revision):
    """Return the single checked record so a caller can use its exact local Id."""
    digest = validate_approval(pin, version, revision)
    _require(0 < len(raw) <= _MAX_BYTES)
    records = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
    _require(isinstance(records, list) and len(records) == 1 and isinstance(records[0], dict))
    image = records[0]
    # Id identifies the local configuration. Only RepoDigests binds the repository.
    local = image.get("Id")
    _require_digest(local)
    _require(local != digest)
    _require(image.get("RepoDigests") == [pin])
    if "Descriptor" in image:
        descriptor = image["Descriptor"]
        _require(isinstance(descriptor, dict) and descriptor.get("digest") == digest)
        if "platform" in descriptor:
            platform = descriptor["platform"]
            _require(isinstance(platform, dict) and platform.get("os") == "linux"
                     and platform.get("architecture") == "amd64")
    _require(image.get("Os") == "linux" and image.get("Architecture") == "amd64")
    config = image.get("Config")
    _require(isinstance(config, dict))
    labels = config.get("Labels")
    _require(isinstance(labels, dict) and labels.get("org.opencontainers.image.source") == _SOURCE
             and labels.get("org.opencontainers.image.version") == version
             and labels.get("org.opencontainers.image.revision") == revision)
    return image


def _manifest_fields(value, fields, media):
    _require(isinstance(value, dict))
    if media == _OCI and "annotations" in value:
        annotations = value["annotations"]
        _require(isinstance(annotations, dict))
        for key, text in annotations.items():
            _require(isinstance(text, str))
            # JSON escapes can introduce unpaired surrogates even in valid UTF-8 input.
            key.encode("utf-8")
            text.encode("utf-8")
        fields = fields | {"annotations"}
    _require(value.keys() == fields)


def _descriptor(value, media, allowed):
    _manifest_fields(value, {"mediaType", "size", "digest"}, media)
    _require(value["mediaType"] in allowed)
    _require(type(value["size"]) is int and 0 < value["size"] < 2**63)
    _require_digest(value["digest"])


def _checked_manifest(raw, pin, image_id):
    """Return the parsed manifest only after checking its exact bytes and descriptors."""
    digest = _pin_digest(pin)
    _require_digest(image_id)
    _require(image_id != digest and type(raw) is bytes and 0 < len(raw) <= _MAX_BYTES)
    _require("sha256:" + hashlib.sha256(raw).hexdigest() == digest)
    try:
        manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                              parse_constant=_invalid_constant, parse_float=_invalid_constant)
        _require(isinstance(manifest, dict))
        media = manifest.get("mediaType")
        _require(isinstance(media, str) and media in _CONFIG)
        _manifest_fields(manifest, {"schemaVersion", "mediaType", "config", "layers"}, media)
        _require(type(manifest["schemaVersion"]) is int and manifest["schemaVersion"] == 2)
        _descriptor(manifest["config"], media, (_CONFIG[media],))
        _require(manifest["config"]["digest"] == image_id)
        layers = manifest["layers"]
        _require(isinstance(layers, list) and layers)
        for layer in layers:
            _descriptor(layer, media, _LAYERS[media])
            _require(layer["digest"] not in (digest, image_id))
    except (ValueError, RecursionError):
        raise ValueError(_ERROR) from None
    return manifest


def verified_manifest(raw, pin, image_id):
    """Bind exact manifest bytes to an approved pin and the independent ID used for smoke.

    The caller authenticates the repository, Linux platform and smoke result.
    No blob contents are read or verified here.
    """
    _checked_manifest(raw, pin, image_id)
    return pin


def _config_integer(token):
    _require(len(token) <= 20)
    return int(token)


def verified_oci_config(raw, config, pin, image_id):
    """Check exact OCI manifest and config bytes against independent pin and smoke evidence.

    The caller authenticates the repository and passing smoke ID. No layer blobs are read.
    """
    _require(type(pin) is str and type(image_id) is str)
    manifest = _checked_manifest(raw, pin, image_id)
    _require(manifest["mediaType"] == _OCI)
    _require(type(config) is bytes and 0 < len(config) <= _MAX_BYTES)
    _require(len(config) == manifest["config"]["size"])
    _require("sha256:" + hashlib.sha256(config).hexdigest() == image_id)
    try:
        image = json.loads(config.decode("utf-8"), object_pairs_hook=_unique, parse_int=_config_integer,
                           parse_constant=_invalid_constant, parse_float=_invalid_constant)
        _require(isinstance(image, dict))
        # Also reject escaped lone surrogates in nested metadata.
        json.dumps(image, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise ValueError(_ERROR) from None

    _require(image.keys() <= {"os", "architecture", "rootfs", "config", "history", "author", "created"})
    _require(image.get("os") == "linux" and image.get("architecture") == "amd64")
    _require(isinstance(image.get("config", {}), dict))
    history = image.get("history", [])
    _require(isinstance(history, list) and all(isinstance(item, dict) for item in history))
    root = image.get("rootfs")
    _require(isinstance(root, dict) and root.keys() == {"type", "diff_ids"} and root["type"] == "layers")
    layers, diffs = manifest["layers"], root["diff_ids"]
    _require(isinstance(diffs, list) and len(diffs) == len(layers))
    manifest_digest = pin.split("@", 1)[1]
    for layer, diff in zip(layers, diffs):
        _require_digest(diff)
        _require(diff not in (image_id, manifest_digest))
        # Compressed descriptors and DiffIDs hash different representations.
        if layer["mediaType"] == _OCI_TAR:
            _require(layer["digest"] == diff)
    return pin


def verified_pull(name, pin, version, revision, smoke_id, *, inspect, oci_config=None):
    """Check the manifest and optional OCI config around one inspection.

    The trusted caller supplies the pre-upload smoke ID and a callback that
    returns raw Docker inspection bytes for the approved pin.
    """
    from scripts import discovery, review_files

    digest = validate_approval(pin, version, revision)
    _require_digest(smoke_id)
    snapshot = {}
    files = {}

    def capture(filename, expected):
        path = Path(filename)
        review_files._location(path)
        discovery.check_path(path)
        initial = path.lstat()
        identity = initial.st_dev, initial.st_ino
        _require(path not in snapshot and identity not in files)
        snapshot[path] = review_files._identity(initial)
        with discovery._declaration_stream(path, _MAX_BYTES, expected_file=identity) as (stream, size):
            raw = stream.read(size + 1)
        _require(len(raw) == size == initial.st_size)
        files[identity] = (path, size, expected.removeprefix("sha256:"))
        return raw

    def recheck():
        for identity, (path, size, expected) in files.items():
            _require(discovery.declaration_digest(path, size, expected_file=identity) == expected)
        for path in snapshot:
            discovery.check_path(path)
        review_files.check_stable(snapshot)

    raw = capture(name, digest)
    if oci_config is None:
        verified_manifest(raw, pin, smoke_id)
    else:
        config = capture(oci_config, smoke_id)
        verified_oci_config(raw, config, pin, smoke_id)
        # Neither file may change while the other is being checked.
        recheck()

    image = verified_image(inspect(pin), pin, version, revision)
    _require(image["Id"] == smoke_id)
    recheck()
    return image


def main(argv=None):
    parser = _Parser(prog="python -m scripts.verify_release_image", description=__doc__, allow_abbrev=False)
    parser.add_argument("--pin", action="append", required=True, help="Approved registry/repository@sha256 digest")
    parser.add_argument("--version", action="append", required=True, help="Approved X.Y.Z release version")
    parser.add_argument("--revision", action="append", required=True, help="Approved full lowercase Git SHA")
    parser.add_argument("--manifest", action="append", default=[], help="Absolute path to the raw image manifest")
    parser.add_argument("--smoke-id", action="append", default=[], help="Full local ID used by the passing smoke test")
    parser.add_argument("--oci-config", action="append", default=[],
                        help="Absolute path to the raw OCI config. Requires --manifest and --smoke-id.")
    try:
        args = parser.parse_args(argv)
        _require(len(args.pin) == len(args.version) == len(args.revision) == 1)
        _require(len(args.manifest) == len(args.smoke_id) <= 1)
        _require(len(args.oci_config) <= len(args.manifest))
        pin = args.pin[0]
        if args.manifest:
            verified_pull(args.manifest[0], pin, args.version[0], args.revision[0], args.smoke_id[0],
                          inspect=lambda _: sys.stdin.buffer.read(_MAX_BYTES + 1),
                          oci_config=args.oci_config[0] if args.oci_config else None)
        else:
            verified_image(sys.stdin.buffer.read(_MAX_BYTES + 1), pin, args.version[0], args.revision[0])
    except (AttributeError, OSError, ValueError, RecursionError):
        print(_ERROR, file=sys.stderr)
        return 4
    print(pin)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
