import gzip
from hashlib import sha256
import io
import json
import tarfile

import pytest

from scripts import oci_export as api


def _digest(data):
    return "sha256:" + sha256(data).hexdigest()


def _json(obj):
    return json.dumps(obj, indent=2).encode() + b"\n"


def _archive(path, members):
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.SYMTYPE
                info.linkname = "index.json"
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))


def _image(fault=None, *, attestation=True):
    files = {"oci-layout": _json({"imageLayoutVersion": "1.0.0"})}

    def blob(media, data, **extra):
        digest = _digest(data)
        files["blobs/sha256/" + digest[7:]] = data
        return dict(mediaType=media, size=len(data), digest=digest, **extra)

    def descriptor(kind, data, media, **extra):
        result = blob(media, data, **extra)
        if fault == kind + "_size":
            result["size"] += 1
        if fault == kind + "_bytes":
            files[api._name(result["digest"])] = b"x" + data[1:]
        return result

    # Synthetic payloads exercise the two digest representations without extracting a filesystem.
    payloads = [b"a" * 200000, b"second layer"]
    layers = [descriptor("layer", gzip.compress(p, mtime=0), api._GZIP) for p in payloads]
    if fault == "bad_gzip":
        layers[0] = blob(api._GZIP, b"not compressed")
    platform = dict(os="linux", architecture="amd64")
    diffs = [_digest(p) for p in payloads]
    if fault == "diff_id":
        diffs.reverse()
    config = _json(dict(os="windows" if fault == "os" else "linux",
                        architecture="arm64" if fault == "arch" else "amd64",
                        rootfs=dict(type="layers", diff_ids=diffs)))
    cfg = descriptor("config", config, api._CONFIG)
    raw = _json(dict(schemaVersion=2, mediaType=api._MANIFEST, config=cfg, layers=layers))
    image = descriptor("manifest", raw, api._MANIFEST, platform=platform)
    children = [image]
    if fault == "duplicate_platform":
        children.append(image)
    if fault == "platform":
        platform["architecture"] = "arm64"
    if attestation:
        proof = descriptor("proof", b'{"subject":[]}', api._ATTEST)
        meta = blob(api._CONFIG, _json(dict(os="unknown", architecture="unknown",
                                            rootfs=dict(type="layers", diff_ids=[proof["digest"]]))))
        att = _json(dict(schemaVersion=2, mediaType=api._MANIFEST, config=meta, layers=[proof]))
        annotations = {"vnd.docker.reference.type": "attestation-manifest",
                       "vnd.docker.reference.digest": cfg["digest"] if fault == "link" else image["digest"]}
        children.insert(0, blob(api._MANIFEST, att, annotations=annotations,
                                platform=dict(os="unknown", architecture="unknown")))
    index = descriptor("index", _json(dict(schemaVersion=2, mediaType=api._INDEX, manifests=children)), api._INDEX)
    files["index.json"] = _json(dict(schemaVersion=2, mediaType=api._INDEX,
                                     manifests=[index] * (2 if fault == "double_index" else 1)))
    docker = dict(Config=api._name(cfg["digest"]), RepoTags=None, Layers=[api._name(d["digest"]) for d in layers])
    if fault == "docker_config":
        docker["Config"] = docker["Layers"][0]
    if fault == "docker_order":
        docker["Layers"].reverse()
    files["manifest.json"] = _json([docker] * (2 if fault == "docker_duplicate" else 1))
    return files, index["digest"], raw, config


@pytest.mark.parametrize("attestation", [True, False])
def test_original_manifest_and_distinct_config(tmp_path, capsys, attestation):
    files, smoke, manifest, config = _image(attestation=attestation)
    path = tmp_path / "image.tar"
    _archive(path, files.items())
    before = path.read_bytes()
    result = api.resolve_export(path, smoke)
    assert result.index_digest == smoke
    assert result.manifest == manifest and result.manifest_digest == _digest(manifest)
    assert result.config == config and result.config_digest == _digest(config)
    assert len({smoke, result.manifest_digest, result.config_digest}) == 3
    assert api.main([str(path), "--smoke-image-id", smoke]) == 0
    assert json.loads(capsys.readouterr().out)["manifest_digest"] == _digest(manifest)
    assert list(tmp_path.iterdir()) == [path] and path.read_bytes() == before
    for wrong in (result.config_digest, result.manifest_digest, smoke.upper(), "sha256:" + "0" * 64):
        with pytest.raises(ValueError):
            api.resolve_export(path, wrong)


@pytest.mark.parametrize("fault", [
    "double_index", "duplicate_platform", "platform", "os", "arch", "link", "diff_id", "bad_gzip",
    "docker_config", "docker_order", "docker_duplicate",
    *[kind + change for kind in ("index", "manifest", "config", "layer", "proof")
      for change in ("_bytes", "_size")],
])
def test_reject_inconsistent_chain(tmp_path, fault):
    files, smoke, _, _ = _image(fault)
    path = tmp_path / "image.tar"
    _archive(path, files.items())
    with pytest.raises(ValueError):
        api.resolve_export(path, smoke)


@pytest.mark.parametrize("fault", [
    "duplicate", "link", "missing", "extra", "escape", "duplicate_key", "trailing", "truncated",
    "metadata_limit", "archive_limit", "expanded_limit",
])
def test_reject_unsafe_archive(tmp_path, fault, monkeypatch):
    files, smoke, _, _ = _image()
    path = tmp_path / "image.tar"
    if fault == "missing":
        del files[api._name(smoke)]
    if fault == "extra":
        files[api._name(_digest(b"extra"))] = b"extra"
    if fault == "link":
        files["manifest.json"] = None
    if fault == "escape":
        files["../private"] = b"private"
    if fault == "duplicate_key":
        files["index.json"] = b'{"schemaVersion":2,' + files["index.json"][1:]
    members = list(files.items())
    if fault == "duplicate":
        members.append(members[1])
    _archive(path, members)
    if fault == "trailing":
        path.write_bytes(path.read_bytes() + b"x" * 512)
    if fault == "truncated":
        path.write_bytes(path.read_bytes()[:1024])
    if fault.endswith("_limit"):
        monkeypatch.setattr(api, "_" + fault.split("_")[0].upper(), 128)
    with pytest.raises(ValueError, match="Invalid or unsupported"):
        api.resolve_export(path, smoke)
