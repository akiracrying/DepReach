"""Compare a trusted Docker inspect snapshot on stdin with independent release inputs."""
import argparse
import json
import re
import sys

from scripts import ci_setup, release_check
from scripts.polyglot import _invalid_constant, _unique


_MAX_BYTES = 1024 * 1024
_SOURCE = "https://github.com/akiracrying/DepReach"
_ERROR = "DepReach release image verification failed."


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # Argument errors can contain private registry data.
        raise ValueError(_ERROR)


def _require(condition):
    if not condition:
        raise ValueError(_ERROR)


def validate_approval(pin, version, revision):
    """Reject missing or invalid release inputs before inspecting a local image."""
    _require(all(isinstance(value, str) for value in (pin, version, revision)))
    _require(ci_setup._image(pin))
    registry = pin.split("/", 1)[0]
    _require(registry == "localhost" or "." in registry or ":" in registry)
    digest = pin.split("@", 1)[1]
    _require(len(set(digest.removeprefix("sha256:"))) > 1)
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
    _require(isinstance(local, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", local)
             and len(set(local.removeprefix("sha256:"))) > 1 and local != digest)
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


def main(argv=None):
    parser = _Parser(prog="python -m scripts.verify_release_image", description=__doc__, allow_abbrev=False)
    parser.add_argument("--pin", action="append", required=True, help="Approved registry/repository@sha256 digest")
    parser.add_argument("--version", action="append", required=True, help="Approved X.Y.Z release version")
    parser.add_argument("--revision", action="append", required=True, help="Approved full lowercase Git SHA")
    try:
        args = parser.parse_args(argv)
        _require(len(args.pin) == len(args.version) == len(args.revision) == 1)
        pin = args.pin[0]
        verified_image(sys.stdin.buffer.read(_MAX_BYTES + 1), pin, args.version[0], args.revision[0])
    except (AttributeError, OSError, ValueError, RecursionError):
        print(_ERROR, file=sys.stderr)
        return 4
    print(pin)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
