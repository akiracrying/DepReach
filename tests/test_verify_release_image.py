"""Synthetic inspection records and manifests. No daemon or registry is required."""
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import pytest

from scripts import verify_release_image as verifier
from tests.test_ci_setup import preview
from tests.test_container import fixture


_PIN = "registry.example:5000/group/team/scanner@sha256:" + "ab" * 32
_ID = "sha256:" + "cd" * 32
_VERSION = "1.2.3"
_REVISION = "de" * 20
_ARGS = ["--pin", _PIN, "--version", _VERSION, "--revision", _REVISION]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Verification must not call Docker or the network")

    for name in ("subprocess.Popen", "os.system", "socket.getaddrinfo", "socket.socket.connect"):
        monkeypatch.setattr(name, forbidden)


@pytest.fixture
def record():
    return {
        "Id": _ID, "RepoDigests": [_PIN], "Os": "linux", "Architecture": "amd64",
        "Config": {"Env": ["PRIVATE=private-sentinel"], "Labels": {
            "org.opencontainers.image.source": "https://github.com/akiracrying/DepReach",
            "org.opencontainers.image.version": _VERSION,
            "org.opencontainers.image.revision": _REVISION,
        }},
    }


def _run(monkeypatch, capsys, data, args=_ARGS, *, accepted=False):
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    stream = io.BytesIO(raw)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(stream))
    code = verifier.main(args)
    assert stream.tell() <= verifier._MAX_BYTES + 1
    output = capsys.readouterr()
    if accepted:
        assert code == 0 and output == (args[args.index("--pin") + 1] + "\n", "")
    else:
        assert code == 4 and output == ("", "DepReach release image verification failed.\n")
    return output.out


@pytest.mark.parametrize("descriptor", [False, True])
def test_verified_pin_round_trips_into_gitlab_init(record, monkeypatch, capsys, tmp_path, descriptor):
    if descriptor:
        record["Descriptor"] = {"digest": _PIN.split("@")[1], "size": 1234,
                                "platform": {"os": "linux", "architecture": "amd64"}}
    raw = json.dumps([record]).encode()
    pin = _run(monkeypatch, capsys, raw.ljust(verifier._MAX_BYTES), accepted=True).rstrip("\n")
    workflow, _ = preview(tmp_path, capsys, "--platform", "gitlab", "--sca", "--image", pin)
    assert workflow["depreach-sca"]["image"]["name"] == _PIN
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("missing", ["Id", "RepoDigests", "Os", "Architecture", "Config", "Labels",
                                     "source", "version", "revision"])
def test_missing_evidence(record, monkeypatch, capsys, missing):
    if missing == "Labels":
        del record["Config"]["Labels"]
    elif missing in ("source", "version", "revision"):
        del record["Config"]["Labels"]["org.opencontainers.image." + missing]
    else:
        del record[missing]
    _run(monkeypatch, capsys, [record])


@pytest.mark.parametrize("change", [
    {"Architecture": "arm64"}, {"Os": "windows"}, {"Config": None}, {"Config": {"Labels": []}},
    {"RepoDigests": []}, {"RepoDigests": _PIN}, {"RepoDigests": [_PIN, _PIN]},
    {"RepoDigests": [_PIN, _PIN.replace("team", "other")]},
    {"RepoDigests": [_PIN.replace("team", "other")]}, {"RepoDigests": [_PIN[:-1] + "1"]},
    {"RepoDigests": [_ID]}, {"Id": _PIN.split("@")[1]}, {"Id": "sha256:" + "0" * 64},
    {"Id": _PIN}, {"Descriptor": {"digest": _ID}}, {"Descriptor": None},
    {"Descriptor": {"digest": _PIN.split("@")[1], "platform": {"os": "linux", "architecture": "arm64"}}},
])
def test_conflicting_image_evidence(record, monkeypatch, capsys, change):
    record.update(change)
    _run(monkeypatch, capsys, [record])


@pytest.mark.parametrize("field,value", [
    ("pin", _ID), ("pin", _PIN.replace("team", "other")), ("pin", _PIN[:-1] + "1"),
    ("version", "1.2.4"), ("revision", "12" * 20),
])
def test_approval_is_independent_of_inspection(record, monkeypatch, capsys, field, value):
    args = _ARGS.copy()
    args[args.index("--" + field) + 1] = value
    _run(monkeypatch, capsys, [record], args)


@pytest.mark.parametrize("field,value", [
    ("pin", _PIN.replace("ab" * 32, "0" * 64)), ("pin", _PIN.replace("ab" * 32, "f" * 64)),
    ("pin", _PIN.replace("registry.example:5000/", "")), ("pin", "private-sentinel@" + _PIN),
    ("pin", _PIN.replace("@", ":latest@")), ("pin", _PIN.replace("team", "$GROUP")),
    ("version", "0.0.0"), ("version", "v1.2.3"), ("version", "01.2.3"), ("version", "0.0.0.dev0"),
    ("revision", "0" * 40), ("revision", _REVISION.upper()), ("revision", _REVISION[:-1]),
])
def test_matching_but_invalid_claims(record, monkeypatch, capsys, field, value):
    args = _ARGS.copy()
    args[args.index("--" + field) + 1] = value
    if field == "pin":
        record["RepoDigests"] = [value]
    else:
        record["Config"]["Labels"]["org.opencontainers.image." + field] = value
    _run(monkeypatch, capsys, [record], args)


def test_reject_ambiguous_or_untrusted_json(record, monkeypatch, capsys):
    raw = json.dumps([record]).encode()
    for data in (b"", b"\xff", b"private-sentinel", b"[" * 2048, [], [None], record, [record, record],
                 raw + raw, raw.ljust(verifier._MAX_BYTES + 2),
                 raw.replace(b'"Id":', b'"Id": "private-sentinel", "Id":'),
                 raw.replace(b'"Env":', b'"unknown": NaN, "Env":'),
                 raw.replace(b'"Labels": {', b'"Labels": {"org.opencontainers.image.version": "1.2.3", ')):
        _run(monkeypatch, capsys, data)
    record["Config"]["Labels"]["org.opencontainers.image.source"] = "https://private-sentinel.invalid"
    _run(monkeypatch, capsys, [record])


def test_reject_ambiguous_arguments_without_echoing_input(record, monkeypatch, capsys):
    for args in ([], _ARGS[2:], _ARGS + ["--private-sentinel"], ["--pi", *_ARGS[1:]],
                 *(_ARGS + _ARGS[i:i + 2] for i in (0, 2, 4))):
        _run(monkeypatch, capsys, [record], args)


def _manifest(*, docker=False):
    if docker:
        media = "application/vnd.docker.distribution.manifest.v2+json"
        config = "application/vnd.docker.container.image.v1+json"
        layers = ["application/vnd.docker.image.rootfs.diff.tar.gzip"]
    else:
        media = "application/vnd.oci.image.manifest.v1+json"
        config = "application/vnd.oci.image.config.v1+json"
        layers = ["application/vnd.oci.image.layer.v1.tar" + suffix for suffix in ("", "+gzip", "+zstd")]
    return {"schemaVersion": 2, "mediaType": media,
            "config": {"mediaType": config, "size": 829, "digest": _ID},
            "layers": [{"mediaType": kind, "size": 223, "digest": "sha256:" + sha256(kind.encode()).hexdigest()}
                       for kind in layers]}


def _pin(raw):
    return _PIN.split("@")[0] + "@sha256:" + sha256(raw).hexdigest()


def _reject_manifest(raw, *, pin=None, image_id=_ID):
    # Re-pin malformed samples to exercise parsing independently of the digest check.
    with pytest.raises(ValueError) as error:
        verifier.verified_manifest(raw, _pin(raw) if pin is None else pin, image_id)
    assert str(error.value) == "DepReach release image verification failed."


@pytest.mark.parametrize("docker", [False, True])
def test_manifest_binds_exact_bytes_to_approved_pin_and_smoked_id(record, docker, capsys, monkeypatch):
    manifest = _manifest(docker=docker)
    if not docker:
        manifest["annotations"] = {"org.opencontainers.image.title": "private-sentinel"}
        manifest["layers"][0]["annotations"] = {"example.org/key": "value"}
    raw = json.dumps(manifest, indent=2).encode() + b"\n"
    pin = _pin(raw)
    record["RepoDigests"] = [pin]
    inspected = verifier.verified_image(json.dumps([record]).encode(), pin, _VERSION, _REVISION)
    assert verifier.verified_manifest(raw, pin, inspected["Id"]) == pin
    assert capsys.readouterr() == ("", "")
    _reject_manifest(raw.rstrip(), pin=pin)
    _reject_manifest(raw, pin=_PIN)
    _reject_manifest(raw, image_id="sha256:" + "ef" * 32)
    _reject_manifest(raw, image_id=pin.split("@")[1])
    _reject_manifest(raw, pin=pin.replace("registry.example:5000/", ""))
    _reject_manifest(raw, pin=pin.replace("@", ":latest@"))
    # The inspection CLI still accepts inspection arrays only.
    _run(monkeypatch, capsys, raw, ["--pin", pin, *_ARGS[2:]])


@pytest.mark.parametrize("value", [None, 42, "sha256:" + "f" * 64, "sha256:" + "0" * 64, _ID.upper(),
                                   _ID[7:], _ID[:-1], _ID + "\n", "sha512:" + "cd" * 64])
def test_manifest_rejects_even_matching_invalid_local_ids(value):
    manifest = _manifest()
    manifest["config"]["digest"] = value
    _reject_manifest(json.dumps(manifest).encode(), image_id=value)


@pytest.mark.parametrize("change", [
    {"schemaVersion": True}, {"schemaVersion": 2.0}, {"schemaVersion": 1}, {"mediaType": []},
    {"mediaType": "application/vnd.oci.image.index.v1+json"},
    {"mediaType": "application/vnd.docker.distribution.manifest.list.v2+json"},
    {"manifests": []}, {"artifactType": "application/example"}, {"subject": {}},
    {"annotations": {"key": 1}}, {"annotations": {"key": "\ud800"}}, {"layers": []},
    {"layers": {}}, {"layers": [None]}, {"config": []},
])
def test_manifest_rejects_indexes_artifacts_and_malformed_fields(change):
    _reject_manifest(json.dumps(_manifest() | change).encode())


@pytest.mark.parametrize("docker", [False, True])
@pytest.mark.parametrize("part", ["config", "layer"])
def test_manifest_requires_consistent_descriptors(docker, part):
    manifest = _manifest(docker=docker)
    other = _manifest(docker=not docker)
    config = part == "config"
    value = manifest["config"] if config else manifest["layers"][-1]
    wrong_family = other["config"] if config else other["layers"][0]
    wrong_role = manifest["layers"][0] if config else manifest["config"]
    for field in ("mediaType", "digest", "size"):
        saved = value.pop(field)
        _reject_manifest(json.dumps(manifest).encode())
        value[field] = saved
    for field, variants in (
        ("mediaType", [None, wrong_family["mediaType"], wrong_role["mediaType"]]),
        ("digest", [None, _ID[:-1], "sha256:" + "a" * 64, wrong_role["digest"]]),
        ("size", [0, -1, True, 1.5, 2**63, "1"]),
    ):
        original = value[field]
        for invalid in variants:
            value[field] = invalid
            _reject_manifest(json.dumps(manifest).encode())
        value[field] = original
    value["urls"] = ["https://private-sentinel.invalid"]
    _reject_manifest(json.dumps(manifest).encode())


def test_manifest_rejects_ambiguous_or_oversized_input():
    manifest = _manifest()
    for key in manifest:
        _reject_manifest(json.dumps({k: v for k, v in manifest.items() if k != key}).encode())
    raw = json.dumps(manifest).encode()
    for invalid in (b"", b"\xff", b"[" * 2048, b"[]", raw + raw, b"\xef\xbb\xbf" + raw,
                    raw.replace(b'"schemaVersion":', b'"schemaVersion": 2, "schemaVersion":'),
                    raw.replace(b'"digest":', b'"digest": "private-sentinel", "di\\u0067est":'),
                    raw.replace(b"829", b"NaN"), raw.ljust(verifier._MAX_BYTES + 1)):
        _reject_manifest(invalid)
    for invalid in (None, raw.decode(), bytearray(raw)):
        _reject_manifest(invalid, pin=_pin(raw))
    padded = raw.ljust(verifier._MAX_BYTES)
    assert verifier.verified_manifest(padded, _pin(padded), _ID) == _pin(padded)


def _config_bytes(**changes):
    plain = _manifest()["layers"][0]["digest"]
    diffs = [plain, "sha256:" + "ab" * 32, "sha256:" + "bc" * 32]
    image = {"os": "linux", "architecture": "amd64", "rootfs": {"type": "layers", "diff_ids": diffs},
             "config": {"Labels": {"fixture": "caf\u00e9"}}}
    return json.dumps({**image, **changes}, ensure_ascii=False).encode() + b"\n"


def _config_pair(config, *, docker=False):
    manifest = _manifest(docker=docker)
    manifest["config"].update(size=len(config), digest="sha256:" + sha256(config).hexdigest())
    return json.dumps(manifest).encode(), manifest["config"]["digest"]


def _reject_config(raw, config, pin, image_id):
    with pytest.raises(ValueError) as error:
        verifier.verified_oci_config(raw, config, pin, image_id)
    assert str(error.value) == "DepReach release image verification failed."


def test_oci_config_binds_raw_bytes_and_independent_smoke_id(capsys):
    config = _config_bytes()
    raw, image_id = _config_pair(config)
    pin = _pin(raw)
    assert verifier.verified_oci_config(raw, config, pin, image_id) == pin
    assert verifier.verified_manifest(raw, pin, image_id) == pin
    _reject_config(raw + b" ", config, pin, image_id)
    _reject_config(raw, config[:-1] + b" ", pin, image_id)
    _reject_config(raw, bytearray(config), pin, image_id)
    _reject_config(raw, config, pin, pin.split("@")[1])
    archive = "sha256:" + sha256(b"synthetic archive").hexdigest()
    _reject_config(raw, config, pin, archive)
    _reject_config(raw, config, pin.split("@")[0] + "@" + archive, image_id)
    changed = _config_bytes(author="private-sentinel")
    replacement, other_id = _config_pair(changed)
    assert other_id != image_id
    assert verifier.verified_oci_config(replacement, changed, _pin(replacement), other_id) == _pin(replacement)
    _reject_config(replacement, changed, _pin(replacement), image_id)
    assert capsys.readouterr() == ("", "")


def test_oci_config_checks_descriptor_size_and_media():
    config = _config_bytes()
    raw, image_id = _config_pair(config)
    for size in (True, len(config.decode()), len(config) + 1):
        manifest = json.loads(raw)
        manifest["config"]["size"] = size
        invalid = json.dumps(manifest).encode()
        _reject_config(invalid, config, _pin(invalid), image_id)
    manifest = json.loads(raw)
    manifest["config"]["mediaType"] = "application/vnd.docker.container.image.v1+json"
    wrong_type = json.dumps(manifest).encode()
    index = b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}'
    docker, _ = _config_pair(config, docker=True)
    docker_doc = json.loads(docker)
    docker_doc["layers"] *= 3
    docker = json.dumps(docker_doc).encode()
    assert verifier.verified_manifest(docker, _pin(docker), image_id) == _pin(docker)
    for invalid in (wrong_type, index, docker, raw.replace(b'"config":', b'"config": {}, "config":')):
        _reject_config(invalid, config, _pin(invalid), image_id)


@pytest.mark.parametrize("change", [
    {"os": "windows"}, {"architecture": "arm64"}, {"architecture": None}, {"variant": "v3"},
    {"rootfs": None}, {"rootfs": {"type": "layers", "diff_ids": []}},
    {"rootfs": {"type": "layers", "diff_ids": [_ID] * 3}},  # Uncompressed layer digest differs.
    {"history": [False]}, {"config": []}, {"extra": "private-sentinel"},
    {"config": {"custom": 10**20}},
])
def test_oci_config_rejects_incompatible_images_even_with_matching_digests(change):
    config = _config_bytes(**change)
    raw, image_id = _config_pair(config)
    assert verifier.verified_manifest(raw, _pin(raw), image_id) == _pin(raw)
    _reject_config(raw, config, _pin(raw), image_id)


def test_oci_config_rejects_ambiguous_or_oversized_bytes():
    config = _config_bytes()
    nested = config.replace(b'"fixture":', b'"fixture": "private-sentinel", "fixture":')
    escaped = config.replace(b'"architecture":', b'"architectur\\u0065": "amd64", "architecture":')
    for invalid in (b"\xff", b"[]", b"[" * 2048, config + config, nested, escaped,
                    config.replace(b'"fixture"', b'"\\ud800"'), _config_bytes(created=float("nan")),
                    _config_bytes(created=1.5), config.ljust(verifier._MAX_BYTES + 1)):
        raw, image_id = _config_pair(invalid)
        _reject_config(raw, invalid, _pin(raw), image_id)
    padded = config.ljust(verifier._MAX_BYTES)
    raw, image_id = _config_pair(padded)
    assert verifier.verified_oci_config(raw, padded, _pin(raw), image_id) == _pin(raw)


def _combined(record, path, raw, smoke_id=_ID):
    pin = _pin(raw)
    record["RepoDigests"] = [pin]
    return ["--pin", pin, *_ARGS[2:], "--manifest", str(path), "--smoke-id", smoke_id]


def _oci_args(tmp_path, record, config=None):
    config = _config_bytes() if config is None else config
    raw, image_id = _config_pair(config)
    record["Id"] = image_id
    manifest = tmp_path / "private manifest"
    blob = tmp_path / "private-sentinel config"
    manifest.write_bytes(raw)
    blob.write_bytes(config)
    args = _combined(record, manifest, raw, image_id) + ["--oci-config", str(blob)]
    return args, manifest, blob


def test_oci_config_cli_checks_both_files_and_one_inspection(tmp_path, record, monkeypatch, capsys):
    args, manifest, blob = _oci_args(tmp_path, record, _config_bytes().ljust(verifier._MAX_BYTES))
    original = manifest.read_bytes(), blob.read_bytes()
    checks = []
    verify = verifier.verified_image

    def inspect(*values):
        checks.append(values[1])
        return verify(*values)

    monkeypatch.setattr(verifier, "verified_image", inspect)
    _run(monkeypatch, capsys, [record], args, accepted=True)
    assert checks == [args[1]]
    assert original == (manifest.read_bytes(), blob.read_bytes())
    # A valid config cannot authorize a different inspected image.
    record["Id"] = _ID
    _run(monkeypatch, capsys, [record], args)
    assert checks == [args[1], args[1]]


def test_oci_config_cli_requires_one_complete_set_before_stdin(tmp_path, record, monkeypatch, capsys):
    args, manifest, blob = _oci_args(tmp_path, record)
    base, file, smoke, config = args[:-6], args[-6:-4], args[-4:-2], args[-2:]
    for options in (config, file + config, smoke + config, file + smoke + config * 2,
                    file * 2 + smoke + config, file + smoke * 2 + config,
                    file + smoke + ["--oci-config="], file + smoke + ["--oci", str(blob)],
                    file + smoke + ["--oci-config", str(manifest)],
                    file + smoke + ["--oci-config", blob.name]):
        _run(monkeypatch, capsys, [record], base + options)
        assert sys.stdin.buffer.tell() == 0


@pytest.mark.parametrize("damage", ["missing", "directory", "hardlink", "oversize", "edit", "arm64", "size"])
def test_oci_config_cli_invalid_evidence_never_reads_stdin(tmp_path, record, monkeypatch, capsys, damage):
    config = _config_bytes(architecture="arm64") if damage == "arm64" else _config_bytes()
    args, manifest, blob = _oci_args(tmp_path, record, config)
    if damage == "missing":
        blob.unlink()
    elif damage == "directory":
        args[-1] = str(tmp_path)
    elif damage == "hardlink":
        try:
            os.link(blob, tmp_path / "alias")
        except PermissionError:
            if os.name == "nt":
                pytest.skip("This Windows environment forbids hard links")
            raise
    elif damage == "oversize":
        blob.write_bytes(config.ljust(verifier._MAX_BYTES + 1))
    elif damage == "edit":
        blob.write_bytes(config[:-1] + b" ")
    elif damage == "size":
        doc = json.loads(manifest.read_bytes())
        doc["config"]["size"] += 1
        raw = json.dumps(doc).encode()
        manifest.write_bytes(raw)
        args = _combined(record, manifest, raw, record["Id"]) + args[-2:]
    _run(monkeypatch, capsys, [record], args)
    assert sys.stdin.buffer.tell() == 0


@pytest.mark.parametrize("target", ["manifest", "config"])
@pytest.mark.parametrize("when", ["before", "during"])
@pytest.mark.parametrize("change", ["edit", "replace"])
def test_oci_config_cli_rechecks_both_files_around_inspection(
        tmp_path, record, monkeypatch, capsys, target, when, change):
    args, manifest, blob = _oci_args(tmp_path, record)
    path = manifest if target == "manifest" else blob
    hook = "verified_oci_config" if when == "before" else "verified_image"
    verify = getattr(verifier, hook)
    mutations = []

    def changed(*values):
        result = verify(*values)
        raw = path.read_bytes()
        if change == "replace":
            replacement = tmp_path / "replacement"
            replacement.write_bytes(raw)
            replacement.replace(path)
        else:
            info = path.stat()
            path.write_bytes(raw[:-1] + b" ")
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        mutations.append(path)
        return result

    monkeypatch.setattr(verifier, hook, changed)
    _run(monkeypatch, capsys, [record], args)
    assert mutations == [path]
    assert (sys.stdin.buffer.tell() > 0) == (when == "during")


@pytest.mark.parametrize("docker", [False, True])
def test_combined_cli_checks_exact_manifest_bytes(tmp_path, record, monkeypatch, capsys, docker):
    path = tmp_path / "private manifest.json"
    raw = json.dumps(_manifest(docker=docker)).encode() + b"\r\n"
    if docker:
        raw = raw.ljust(verifier._MAX_BYTES)
    path.write_bytes(raw)
    args = _combined(record, path, raw)
    assert _run(monkeypatch, capsys, [record], args, accepted=True) == _pin(raw) + "\n"
    assert path.read_bytes() == raw
    # The inspection alone still passes without the optional pair.
    path.unlink()
    _run(monkeypatch, capsys, [record], args[:-4], accepted=True)
    _run(monkeypatch, capsys, [record], args)


@pytest.mark.parametrize("swap", [
    "smoke", "inspection", "manifest", "repository", "bytes", "version", "revision", "invalid_stdin",
])
def test_combined_cli_rejects_cross_substitution(tmp_path, record, monkeypatch, capsys, swap):
    other = "sha256:" + "ef" * 32
    path = tmp_path / "private-sentinel"
    manifest = _manifest()
    if swap == "manifest":
        # Even with fresh approval for these exact bytes, the tested image must match.
        manifest["config"]["digest"] = other
    raw = json.dumps(manifest).encode()
    args = _combined(record, path, raw, other if swap == "smoke" else _ID)
    path.write_bytes(raw + b"\n" if swap == "bytes" else raw)
    if swap == "inspection":
        record["Id"] = other
    elif swap == "repository":
        record["RepoDigests"] = [_pin(raw).replace("team", "other")]
    elif swap in ("version", "revision"):
        args[args.index("--" + swap) + 1] = "1.2.4" if swap == "version" else "ef" * 20
    _run(monkeypatch, capsys, b"private-sentinel" if swap == "invalid_stdin" else [record], args)


def test_combined_cli_requires_one_complete_pair(tmp_path, record, capsys, monkeypatch):
    path = tmp_path / "manifest"
    raw = json.dumps(_manifest()).encode()
    path.write_bytes(raw)
    args = _combined(record, path, raw)
    base, file, smoke = args[:-4], args[-4:-2], args[-2:]
    for options in (file, smoke, file + file + smoke, file + smoke + smoke, file + smoke + file + smoke,
                    file + ["--smoke-id="], ["--manifest="] + smoke, file + ["--smoke", _ID]):
        _run(monkeypatch, capsys, [record], base + options)


def test_combined_cli_rejects_bad_files_before_reading_stdin(tmp_path, record, capsys, monkeypatch):
    path = tmp_path / "private-sentinel"
    raw = json.dumps(_manifest()).encode()
    for data in (b"", b"\xff", b"private-sentinel", raw + raw, raw.ljust(verifier._MAX_BYTES + 1),
                 raw.replace(b'"config":', b'"config": {}, "config":')):
        path.write_bytes(data)
        _run(monkeypatch, capsys, [record], _combined(record, path, data))
        assert sys.stdin.buffer.tell() == 0


@pytest.mark.parametrize("kind", ["relative", "parent", "directory", "hardlink", "symlink", "linked_parent", "fifo"])
def test_combined_cli_refuses_unsafe_paths_before_open(tmp_path, record, capsys, monkeypatch, kind):
    raw = json.dumps(_manifest()).encode()
    source = tmp_path / "original"
    source.write_bytes(raw)
    path = tmp_path / "private-sentinel"
    if kind == "relative":
        monkeypatch.chdir(tmp_path)
        path = source.name
    elif kind == "parent":
        path.mkdir()
        path = path / ".." / source.name
    elif kind == "directory":
        path.mkdir()
    elif kind == "hardlink":
        try:
            os.link(source, path)
        except PermissionError:
            if os.name == "nt":
                pytest.skip("This Windows environment forbids hard links")
            raise
    elif kind == "fifo":
        if not hasattr(os, "mkfifo"):
            pytest.skip("FIFO creation requires POSIX")
        os.mkfifo(path)
    else:
        folder = kind == "linked_parent"
        try:
            if folder:
                target = tmp_path / "directory"
                target.mkdir()
                source.rename(target / source.name)
            path.symlink_to(target if folder else source, target_is_directory=folder)
        except OSError:
            if os.name == "nt":
                pytest.skip("Creating symlinks requires Windows privileges")
            raise
        if folder:
            path = path / source.name

    with monkeypatch.context() as guard:
        guard.setattr(os, "open", lambda *_a, **_kw: pytest.fail("Unsafe manifest opened"))
        _run(monkeypatch, capsys, [record], _combined(record, path, raw))
        assert sys.stdin.buffer.tell() == 0


@pytest.mark.parametrize("kind", ["fifo", "symlink", "reparse_parent", "hardlink"])
def test_combined_cli_rejects_special_file_metadata_on_every_platform(tmp_path, record, monkeypatch, capsys, kind):
    raw = json.dumps(_manifest()).encode()
    path = tmp_path / "manifest"
    path.write_bytes(raw)
    original = Path.lstat

    def metadata(self):
        info = original(self)
        if self != (path.parent if kind == "reparse_parent" else path):
            return info
        fields = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
        if kind == "reparse_parent":
            fields["st_file_attributes"] = stat.FILE_ATTRIBUTE_REPARSE_POINT
        elif kind == "hardlink":
            fields["st_nlink"] = 2
        else:
            fields["st_mode"] = stat.S_IFIFO if kind == "fifo" else stat.S_IFLNK
        return SimpleNamespace(**fields)

    with monkeypatch.context() as guard:
        guard.setattr(Path, "lstat", metadata)
        guard.setattr(os, "open", lambda *_a, **_kw: pytest.fail("Unsafe manifest opened"))
        _run(monkeypatch, capsys, [record], _combined(record, path, raw))
        assert sys.stdin.buffer.tell() == 0


@pytest.mark.parametrize("change", ["replace", "edit", "remove"])
def test_combined_cli_rechecks_file_after_inspection(tmp_path, record, capsys, monkeypatch, change):
    path = tmp_path / "manifest"
    raw = json.dumps(_manifest()).encode() + b"\n"
    path.write_bytes(raw)
    inspect = verifier.verified_image

    def changed(*args):
        image = inspect(*args)
        if change == "replace":
            replacement = tmp_path / "replacement"
            replacement.write_bytes(raw)
            replacement.replace(path)
        elif change == "edit":
            info = path.stat()
            path.write_bytes(raw[:-1] + b" ")
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        else:
            path.unlink()
        return image

    monkeypatch.setattr(verifier, "verified_image", changed)
    _run(monkeypatch, capsys, [record], _combined(record, path, raw))
    assert sys.stdin.buffer.tell() > 0


@pytest.fixture
def smoke(record, monkeypatch):
    from tests import test_container as container

    env = {"DEPREACH_CLI_RELEASE": "1", "DEPREACH_CLI_PIN": _PIN,
           "DEPREACH_CLI_VERSION": _VERSION, "DEPREACH_CLI_REVISION": _REVISION}
    record["Config"].update(User="10001:10001", Entrypoint=container.ENTRYPOINT, Cmd=["ci", "/workspace"])
    calls = []

    def inspect(command, **kwargs):
        calls.append(command)
        assert command[:3] == ["docker", "image", "inspect"] and kwargs["check"]
        return SimpleNamespace(stdout=json.dumps([record]).encode())

    monkeypatch.setattr(container, "os", SimpleNamespace(getenv=env.get, getuid=lambda: 1001, getgid=lambda: 1001))
    monkeypatch.setattr(container, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(container, "subprocess", SimpleNamespace(run=inspect))
    return container, env, calls


def _post_pull(tmp_path, record, env):
    raw = json.dumps(_manifest()).encode()
    path = tmp_path / "manifest.json"
    path.write_bytes(raw)
    record["RepoDigests"] = [_pin(raw)]
    env.update(DEPREACH_CLI_PIN=_pin(raw), DEPREACH_CLI_MANIFEST=str(path), DEPREACH_CLI_SMOKE_ID=_ID)
    return path


@pytest.mark.parametrize("mode", ["local", "release", "matching_id", "post_pull"])
def test_linux_smoke_binds_every_run_to_inspected_id(tmp_path, record, smoke, fixture, mode, capsys, monkeypatch):
    from tests.test_ci_setup import IMAGE

    container, env, calls = smoke
    if mode == "local":
        env.clear()
    if mode in ("local", "matching_id"):
        env["DEPREACH_CLI_IMAGE"] = _ID
    if mode == "post_pull":
        _post_pull(tmp_path, record, env)
    expected = IMAGE if mode == "local" else env["DEPREACH_CLI_PIN"]
    _, generated = preview(fixture[0], capsys, "--platform", "gitlab", "--sca", "--image", expected,
                           "--application-calls")
    inspect = container.subprocess.run
    steps = []

    def docker(command, **kwargs):
        if command[1] == "image":
            assert not steps
            return inspect(command, **kwargs)
        assert command[:2] == ["docker", "run"] and len(calls) == 1
        assert "--pull=never" in command and "--network=none" in command
        assert command.count(_ID) == 1
        args = command[command.index(_ID) + 1:]
        steps.append(args[0])
        if args[0] == "-I":
            return SimpleNamespace(stdout=(_VERSION + "\n").encode())
        if args[0] == "init":
            assert args[args.index("--image") + 1] == expected
            return SimpleNamespace(stdout=generated.out.encode())
        return SimpleNamespace(returncode=4, stdout=b"", stderr=b"DepReach scan failed (exit 4)")

    # Exercise command selection without simulating the actual scan or its reports.
    monkeypatch.setattr(container.subprocess, "run", docker)
    monkeypatch.setattr(container, "_assert_scan", lambda result, output: None)
    monkeypatch.setattr(container, "_assert_gitlab_gate", lambda result, checkout, code: None)
    container.test_linux_cli_smoke(fixture)
    assert calls == [["docker", "image", "inspect", _ID if mode == "local" else expected]]
    assert steps == ["-I", "ci", "init", "-c", "-c", "-c"]


@pytest.mark.parametrize("key", ["MANIFEST", "SMOKE_ID"])
@pytest.mark.parametrize("missing", [None, ""])
def test_post_pull_requires_both_inputs(tmp_path, record, smoke, fixture, key, missing):
    container, env, calls = smoke
    _post_pull(tmp_path, record, env)
    env["DEPREACH_CLI_IMAGE"] = _ID
    if missing is None:
        del env["DEPREACH_CLI_" + key]
    else:
        env["DEPREACH_CLI_" + key] = missing
    with pytest.raises(pytest.fail.Exception):
        container.test_linux_cli_smoke(fixture)
    assert not calls


@pytest.mark.parametrize("mode", ["no_release", "local", "wrong_platform", "missing_pin"])
def test_post_pull_cannot_fall_back_or_skip(tmp_path, record, smoke, fixture, mode):
    container, env, calls = smoke
    if mode in ("no_release", "local"):
        env.clear()
    _post_pull(tmp_path, record, env)
    if mode in ("no_release", "local", "missing_pin"):
        del env["DEPREACH_CLI_PIN"]
    if mode == "local":
        env["DEPREACH_CLI_IMAGE"] = _ID
    if mode == "wrong_platform":
        container.sys.platform = "win32"
    with pytest.raises((ValueError, pytest.fail.Exception)):
        container.test_linux_cli_smoke(fixture)
    assert not calls


@pytest.mark.parametrize("change", ["different_image", "wrong_bytes", "wrong_config", "changed_during_inspection"])
def test_post_pull_refuses_substitution_before_any_run(tmp_path, record, smoke, fixture, monkeypatch, change):
    container, env, calls = smoke
    path = _post_pull(tmp_path, record, env)
    other = "sha256:" + "ef" * 32
    if change == "different_image":
        record["Id"] = other
    elif change == "wrong_bytes":
        path.write_bytes(path.read_bytes() + b"\n")
    elif change == "wrong_config":
        # The approved manifest and pulled image agree, but this ID never passed the earlier smoke.
        data = _manifest()
        data["config"]["digest"] = record["Id"] = other
        raw = json.dumps(data).encode()
        path.write_bytes(raw)
        record["RepoDigests"] = [_pin(raw)]
        env["DEPREACH_CLI_PIN"] = _pin(raw)
    else:
        inspect = container.subprocess.run

        def changed(command, **kwargs):
            result = inspect(command, **kwargs)
            path.write_bytes(b"{}")
            return result

        monkeypatch.setattr(container.subprocess, "run", changed)
    with pytest.raises(ValueError):
        container.test_linux_cli_smoke(fixture)
    expected = [["docker", "image", "inspect", env["DEPREACH_CLI_PIN"]]]
    assert calls == ([] if change in ("wrong_bytes", "wrong_config") else expected)


def test_post_pull_fails_if_smoke_is_skipped_after_inspection(tmp_path, record, smoke, fixture, monkeypatch):
    container, env, calls = smoke
    _post_pull(tmp_path, record, env)
    inspect = container.subprocess.run

    def skipped(command, **kwargs):
        if command[1] == "image":
            return inspect(command, **kwargs)
        calls.append(command)
        pytest.skip("Simulated unavailable smoke step")

    monkeypatch.setattr(container.subprocess, "run", skipped)
    with pytest.raises(pytest.fail.Exception, match="did not complete"):
        container.test_linux_cli_smoke(fixture)
    assert len(calls) == 2 and calls[1][:2] == ["docker", "run"] and _ID in calls[1]


@pytest.mark.parametrize("key", ["RELEASE", "PIN", "VERSION", "REVISION"])
@pytest.mark.parametrize("missing", [None, ""])
def test_requested_release_cannot_skip_or_fall_back(smoke, fixture, key, missing):
    container, env, calls = smoke
    env["DEPREACH_CLI_IMAGE"] = _ID
    if missing is None:
        del env["DEPREACH_CLI_" + key]
    else:
        env["DEPREACH_CLI_" + key] = missing
    with pytest.raises((ValueError, pytest.fail.Exception)):
        container.test_linux_cli_smoke(fixture)
    assert not calls


def test_only_optional_local_smoke_can_skip(smoke, fixture):
    container, env, calls = smoke
    container.sys.platform = "win32"
    with pytest.raises(pytest.fail.Exception):
        container.test_linux_cli_smoke(fixture)
    env.clear()
    for platform in ("linux", "win32"):
        container.sys.platform = platform
        with pytest.raises(pytest.skip.Exception):
            container.test_linux_cli_smoke(fixture)
    assert not calls


@pytest.mark.parametrize("change", ["id", "pin", "version", "revision", "invalid_pin"])
def test_release_smoke_stops_before_running_mismatched_image(record, smoke, fixture, change):
    container, env, calls = smoke
    if change == "id":
        env["DEPREACH_CLI_IMAGE"] = _ID
        record["Id"] = "sha256:" + "ef" * 32
    elif change == "pin":
        record["RepoDigests"] = [_PIN.replace("team", "other")]
    elif change == "invalid_pin":
        env["DEPREACH_CLI_PIN"] = "registry.example/team/scanner:latest"
    else:
        record["Config"]["Labels"]["org.opencontainers.image." + change] = "wrong"
    with pytest.raises((ValueError, pytest.fail.Exception)):
        container.test_linux_cli_smoke(fixture)
    assert calls == ([] if change == "invalid_pin" else [["docker", "image", "inspect", _PIN]])


def test_release_smoke_stops_on_installed_version_mismatch(smoke, fixture, monkeypatch):
    container, _, calls = smoke
    inspect = container.subprocess.run

    def wrong_version(command, **kwargs):
        if command[1] == "image":
            return inspect(command, **kwargs)
        calls.append(command)
        return SimpleNamespace(stdout=b"1.2.4\n")

    monkeypatch.setattr(container.subprocess, "run", wrong_version)
    with pytest.raises(AssertionError):
        container.test_linux_cli_smoke(fixture)
    assert len(calls) == 2 and calls[1][1] == "run"
    assert calls[1][calls[1].index(_ID) + 1] == "-I"


def test_missing_docker_is_a_release_failure(smoke, fixture, monkeypatch):
    container, _, calls = smoke

    def missing(command, **kwargs):
        calls.append(command)
        raise FileNotFoundError("docker")

    monkeypatch.setattr(container.subprocess, "run", missing)
    with pytest.raises(FileNotFoundError):
        container.test_linux_cli_smoke(fixture)
    assert calls == [["docker", "image", "inspect", _PIN]]
