"""Synthetic Docker save transfers, never loaded into a daemon."""
from dataclasses import FrozenInstanceError
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import zipfile

import pytest

from scripts import oci_export as oci
from scripts.release_image_transfer import verify_transfer
from tests.test_container import _local_smoke_record
from tests.test_oci_export import _archive, _digest, _json


VERSION, REVISION, WHEEL = "1.2.3", "ab" * 20, "cd" * 32


def transfer(folder, fault=None):
    files = {"oci-layout": _json({"imageLayoutVersion": "1.0.0"})}

    def blob(media, data, **extra):
        digest = _digest(data)
        files[oci._name(digest)] = data
        return dict(mediaType=media, size=len(data), digest=digest, **extra)

    platform = dict(os="linux", architecture="amd64")
    smoke = _local_smoke_record(VERSION, REVISION, WHEEL, None)
    labels = {
        "org.opencontainers.image.source": "https://github.com/akiracrying/DepReach",
        "org.opencontainers.image.version": VERSION,
        "org.opencontainers.image.revision": REVISION,
        "io.github.akiracrying.depreach.kit-manifest-sha256": smoke["kit_manifest_sha256"],
    }
    for key in labels:
        if key.endswith("." + str(fault)):
            labels[key] = "incorrect"
    payloads = [random.Random(42).randbytes(150000), b"second"]
    layers = [blob(oci._GZIP, gzip.compress(data, mtime=0)) for data in payloads]
    config = _json(dict(**platform, config=dict(User="0" if fault == "root" else "10001:10001", Labels=labels),
                        rootfs=dict(type="layers", diff_ids=list(map(_digest, payloads)))))
    cfg = blob(oci._CONFIG, config)
    manifest = _json(dict(schemaVersion=2, mediaType=oci._MANIFEST, config=cfg, layers=layers))
    child = blob(oci._MANIFEST, manifest, platform=platform)
    index = blob(oci._INDEX, _json(dict(schemaVersion=2, mediaType=oci._INDEX, manifests=[child])))
    files["index.json"] = _json(dict(schemaVersion=2, mediaType=oci._INDEX, manifests=[index]))
    names = [oci._name(layer["digest"]) for layer in layers]
    files["manifest.json"] = _json([dict(Config=oci._name(cfg["digest"]), RepoTags=None, Layers=names)])
    smoke["image_config_id"] = cfg["digest"] if fault == "index" else index["digest"]
    if fault == "layer":
        files[names[-1]] = b"broken"
    archive = folder / "image.tar"
    _archive(archive, files.items())
    receipt = _json(dict(schema="depreach.local-image-export.v1", smoke=smoke,
                         archive=dict(size=archive.stat().st_size, sha256=sha256(archive.read_bytes()).hexdigest())))
    (folder / "receipt.json").write_bytes(receipt)
    return (folder, sha256(receipt).hexdigest(), VERSION, REVISION, WHEEL), files


def test_reader_without_checkout_or_site_packages(tmp_path):
    folder = tmp_path / "transfer"
    folder.mkdir()
    pins, _ = transfer(folder)
    package = tmp_path / "package.zip"
    scripts = Path(oci.__file__).parent
    with zipfile.ZipFile(package, "w") as archive:
        for name in ("__init__", "image_export_receiver", "release_image_transfer",
                     "oci_export", "docker_hub_publish", "docker_hub_transport"):
            archive.write(scripts / f"{name}.py", f"scripts/{name}.py")
    # Only the package is trusted. The working directory must not supply code.
    (tmp_path / "image_export_receiver.py").write_text("raise AssertionError", encoding="ascii")
    probe = """
import sys
sys.path.insert(0, sys.argv[1])
from scripts import docker_hub_publish, docker_hub_transport
from scripts.release_image_transfer import verify_transfer
image = verify_transfer(*sys.argv[2:])
assert len(image.layer_digests) == 2
try:
    verify_transfer(*sys.argv[2:-1], "1" * 64)
except ValueError:
    pass
else:
    raise AssertionError("Wrong wheel pin accepted")
"""
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", probe, package, *pins],
                   cwd=tmp_path, check=True, timeout=15)


def test_exact_original_bytes_and_bounded_reads(tmp_path):
    pins, files = transfer(tmp_path)
    image = verify_transfer(*pins)
    assert len({image.index_digest, image.config_digest, image.manifest_digest}) == 3
    assert image.manifest == files[oci._name(image.manifest_digest)]
    assert image.config == files[oci._name(image.config_digest)]
    assert image.layer_digests == tuple(d["digest"] for d in json.loads(image.manifest)["layers"])
    for digest in reversed(image.layer_digests):
        chunks = list(image.iter_layer(digest))
        assert all(0 < len(chunk) <= 65536 for chunk in chunks)
        assert b"".join(chunks) == files[oci._name(digest)]
    for invalid in (image.index_digest, image.config_digest, image.manifest_digest, "../image.tar"):
        with pytest.raises(ValueError):
            list(image.iter_layer(invalid))
    with pytest.raises(FrozenInstanceError):
        image.manifest = b"other"
    assert {p.name for p in tmp_path.iterdir()} == {"image.tar", "receipt.json"}


@pytest.mark.parametrize("fault", ["version", "revision", "source", "kit-manifest-sha256", "root", "index", "layer"])
def test_authenticated_receipt_cannot_override_child_checks(tmp_path, fault):
    pins, _ = transfer(tmp_path, fault)
    with pytest.raises(ValueError):
        verify_transfer(*pins)


@pytest.mark.parametrize("slot,value", [(1, "1" * 64), (2, "1.2.4"), (3, "2" * 40), (4, "3" * 64)])
def test_external_pins(tmp_path, slot, value):
    pins, _ = transfer(tmp_path)
    with pytest.raises(ValueError):
        verify_transfer(*pins[:slot], value, *pins[slot + 1:])


@pytest.mark.parametrize("name", ["receipt.json", "image.tar"])
def test_replacement_after_verification(tmp_path, name):
    pins, _ = transfer(tmp_path)
    image = verify_transfer(*pins)
    path = tmp_path / name
    other = tmp_path / "replacement"
    other.write_bytes(path.read_bytes())
    other.replace(path)
    with pytest.raises(ValueError):
        next(image.iter_layer(image.layer_digests[0]))


def test_changed_block_never_reaches_consumer(tmp_path):
    pins, files = transfer(tmp_path)
    image = verify_transfer(*pins)
    digest = image.layer_digests[0]
    raw = files[oci._name(digest)]
    archive = tmp_path / "image.tar"
    offset = archive.read_bytes().index(raw)
    before = archive.stat()
    chunks = image.iter_layer(digest)
    assert next(chunks) == raw[:65536]
    with archive.open("r+b") as output:
        output.seek(offset + 90000)
        output.write(bytes([raw[90000] ^ 1]))
    os.utime(archive, ns=(before.st_atime_ns, before.st_mtime_ns))
    with pytest.raises(ValueError):
        next(chunks)
