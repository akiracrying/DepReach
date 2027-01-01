"""Resolve the single linux/amd64 image in an index-bound Docker save export offline."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import zlib


_INDEX = "application/vnd.oci.image.index.v1+json"
_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_CONFIG = "application/vnd.oci.image.config.v1+json"
_GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"
_ATTEST = "application/vnd.in-toto+json"
_METADATA = 1 << 20
_ARCHIVE = 1 << 30
_EXPANDED = 4 << 30
_CHUNK = 64 << 10
_ERROR = "Invalid or unsupported Docker save export."


@dataclass(frozen=True)
class ResolvedImage:
    index_digest: str
    manifest_digest: str
    config_digest: str
    manifest: bytes
    config: bytes
    layer_digests: tuple[str, ...]


def _check(condition):
    if not condition:
        raise ValueError(_ERROR)


def _unique(items):
    result = {}
    for key, value in items:
        _check(key not in result)
        result[key] = value
    return result


def _invalid(token):
    raise ValueError(_ERROR)


def _json(raw):
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_float=_invalid, parse_constant=_invalid)
    json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return obj


def _name(digest):
    _check(isinstance(digest, str) and re.fullmatch("sha256:[0-9a-f]{64}", digest))
    return "blobs/sha256/" + digest[7:]


def _members(stream, size):
    # Parse fixed USTAR headers only. Never let a PAX or GNU extension allocate
    # a buffer, override a name or hide a second archive after the end marker.
    _check(0 < size <= _ARCHIVE and size % 512 == 0)
    files, seen = {}, set()
    while True:
        block = stream.read(512)
        _check(len(block) == 512)
        if not any(block):
            left = size - stream.tell()
            _check(512 <= left <= _METADATA and stream.read(left) == bytes(left))
            return files
        _check(block[257:265] == tarfile.POSIX_MAGIC and block[156:157] in (b"0", b"5"))
        info = tarfile.TarInfo.frombuf(block, "ascii", "strict")
        name = info.name
        _check(not info.linkname and name not in seen and len(seen) < 128)
        _check(block[:100] == name.encode().ljust(100, b"\0")
               or (info.isdir() and block[:100] == (name + "/").encode().ljust(100, b"\0")))
        seen.add(name)
        if info.isdir():
            _check(name in ("blobs", "blobs/sha256") and info.size == 0)
            continue
        _check(name in ("index.json", "manifest.json", "oci-layout")
               or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", name))
        _check(0 < info.size <= size - stream.tell())
        files[name] = stream.tell(), info.size
        stream.seek(info.size, os.SEEK_CUR)
        padding = -info.size % 512
        _check(stream.read(padding) == bytes(padding))


def _descriptor(desc, media, *, platform=False):
    keys = {"mediaType", "digest", "size"}
    if platform:
        keys.add("platform")
    if "annotations" in desc:
        keys.add("annotations")
        _check(isinstance(desc["annotations"], dict) and all(isinstance(v, str) for v in desc["annotations"].values()))
    _check(desc.keys() == keys and desc["mediaType"] == media
           and type(desc["size"]) is int and desc["size"] > 0)
    return _name(desc["digest"])


def _document(raw, media):
    obj = _json(raw)
    fields = {"manifests"} if media == _INDEX else {"layers", "config"}
    _check(obj.keys() == fields | {"schemaVersion", "mediaType"}
           and obj["schemaVersion"] == 2 and obj["mediaType"] == media)
    return obj


def _resolve(stream, size, smoke_id):
    remaining = _members(stream, size)
    budget = _EXPANDED

    def metadata(name):
        offset, length = remaining.pop(name)
        _check(length <= _METADATA)
        stream.seek(offset)
        raw = stream.read(length)
        _check(len(raw) == length)
        return raw

    def blob(desc, media, *, platform=False):
        raw = metadata(_descriptor(desc, media, platform=platform))
        _check(len(raw) == desc["size"] and "sha256:" + sha256(raw).hexdigest() == desc["digest"])
        return raw

    def layer(desc, diff_id):
        nonlocal budget
        offset, length = remaining.pop(_descriptor(desc, _GZIP))
        _check(length == desc["size"])
        stream.seek(offset)
        compressed, plain = sha256(), sha256()
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        while length:
            data = stream.read(min(length, _CHUNK))
            _check(data and not decoder.eof)
            length -= len(data)
            compressed.update(data)
            while data:
                decoded = decoder.decompress(data, _CHUNK)
                budget -= len(decoded)
                _check(budget >= 0 and not decoder.unused_data)
                plain.update(decoded)
                data = decoder.unconsumed_tail
        _check(decoder.eof and "sha256:" + compressed.hexdigest() == desc["digest"]
               and "sha256:" + plain.hexdigest() == diff_id)

    _check(_json(metadata("oci-layout")) == {"imageLayoutVersion": "1.0.0"})
    top, = _document(metadata("index.json"), _INDEX)["manifests"]
    _check(top["digest"] == smoke_id)
    children = _document(blob(top, _INDEX), _INDEX)["manifests"]
    _check(type(children) is list and len(children) in (1, 2))
    image, = [d for d in children if d["platform"] == {"os": "linux", "architecture": "amd64"}]
    _check("annotations" not in image)
    manifest = blob(image, _MANIFEST, platform=True)
    parsed = _document(manifest, _MANIFEST)
    config = blob(parsed["config"], _CONFIG)
    settings = _json(config)
    _check(settings["os"] == "linux" and settings["architecture"] == "amd64" and "variant" not in settings)
    root = settings["rootfs"]
    layers = parsed["layers"]
    _check(type(layers) is list and 0 < len(layers) <= 64 and root["type"] == "layers"
           and type(root["diff_ids"]) is list and len(root["diff_ids"]) == len(layers))
    docker, = _json(metadata("manifest.json"))
    _check(docker.keys() == {"Config", "RepoTags", "Layers"} and docker["RepoTags"] in (None, [])
           and docker["Config"] == _name(parsed["config"]["digest"])
           and docker["Layers"] == [_name(d["digest"]) for d in layers])
    for desc, diff_id in zip(layers, root["diff_ids"]):
        layer(desc, diff_id)

    if len(children) == 2:
        other, = [d for d in children if d is not image]
        _check(other["platform"] == {"os": "unknown", "architecture": "unknown"}
               and other["annotations"] == {"vnd.docker.reference.type": "attestation-manifest",
                                             "vnd.docker.reference.digest": image["digest"]})
        att = _document(blob(other, _MANIFEST, platform=True), _MANIFEST)
        meta = _json(blob(att["config"], _CONFIG))
        _check(meta["os"] == meta["architecture"] == "unknown" and 0 < len(att["layers"]) <= 16)
        _check(meta["rootfs"] == {"type": "layers", "diff_ids": [d["digest"] for d in att["layers"]]})
        for item in att["layers"]:
            _check(type(_json(blob(item, _ATTEST))) is dict)
    _check(not remaining)
    return ResolvedImage(smoke_id, image["digest"], parsed["config"]["digest"],
                         manifest, config, tuple(d["digest"] for d in layers))


def resolve_export(path, smoke_image_id):
    """Require an independently verified index ID. Return exact child and config bytes."""
    try:
        _name(smoke_image_id)
        path = Path(path)
        _check(not str(path).startswith(("//", "\\\\")) and ".." not in path.parts)
        path = path.absolute()
        for part in (*reversed(path.parents), path):
            info = part.lstat()
            _check(not stat.S_ISLNK(info.st_mode)
                   and not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))
        _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
            opened = os.fstat(stream.fileno())
            _check(os.path.samestat(info, opened) and opened.st_nlink == 1)
            result = _resolve(stream, info.st_size, smoke_image_id)
            end = os.fstat(stream.fileno())
            _check((end.st_size, end.st_mtime_ns) == (info.st_size, info.st_mtime_ns))
            return result
    except (OSError, ValueError, TypeError, LookupError, AttributeError, RecursionError,
            OverflowError, tarfile.TarError, zlib.error):
        raise ValueError(_ERROR) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("archive")
    parser.add_argument("--smoke-image-id", required=True, action="append")
    args = parser.parse_args(argv)
    try:
        smoke_id, = args.smoke_image_id
        result = resolve_export(args.archive, smoke_id)
    except ValueError:
        print(_ERROR, file=sys.stderr)
        return 1
    print(json.dumps({key: getattr(result, key) for key in
                      ("index_digest", "manifest_digest", "config_digest", "layer_digests")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
