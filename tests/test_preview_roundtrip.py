"""Assemble and verify a local preview without installing or importing either artifact."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile

import pytest

from scripts import npm_bundle, preview_bundle
from tests import test_release_check as artifacts


_CHECKER = Path(__file__).resolve().parents[1] / "scripts/check_preview.py"
_NPM = os.environ.get("DEPREACH_PREVIEW_NPM")
_DEV = "1.2.3.post1.dev42"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _stage(tmp_path, monkeypatch, version, *, problem=None):
    dist = tmp_path / "private input"
    dist.mkdir()
    prefix = "depreach-" + version
    monkeypatch.setattr(artifacts, "WHEEL", prefix + "-py3-none-any.whl")
    monkeypatch.setattr(artifacts, "INFO", prefix + ".dist-info/")
    metadata = artifacts.METADATA.replace(b"1.2.3", version.encode())
    extra = {artifacts.PIN: artifacts.STAMP}
    if problem == "missing_pin":
        extra.clear()
    elif problem == "other_commit":
        extra[artifacts.PIN] = artifacts.STAMP.replace(artifacts.SHA.encode(), b"b" * 40)
    artifacts.wheel(dist, metadata=metadata, extra=extra)
    wheel = dist / artifacts.WHEEL
    if problem == "zip_comment":
        # A ZIP comment leaves every RECORD hash intact, but the standalone
        # consumer expects a fixed-size footer at the exact end of the file.
        with zipfile.ZipFile(wheel, "a") as archive:
            archive.comment = b"private-archive-comment"
    packed = wheel
    if problem == "other_wheel":
        # The second wheel has its own correct RECORD, stamp and npm metadata.
        other = tmp_path / "other"
        other.mkdir()
        artifacts.wheel(other, metadata=metadata, extra={**extra, "scripts/cache.py": b"# private-other"})
        packed = other / wheel.name
        assert packed.read_bytes() != wheel.read_bytes()
    package = tmp_path / "npm"
    doc = npm_bundle.build(packed, package)
    if problem == "script":
        doc["scripts"] = {"prepare": "private-unexpected-script"}
        (package / "package.json").write_text(json.dumps(doc), encoding="utf-8")
    elif problem == "launcher":
        (package / "cli.cjs").write_bytes(b"// private-changed-launcher\n")
    elif problem == "extra_file":
        (package / "private-extra.js").write_bytes(b"// not allowed")
    return wheel, package, dist / f"{doc['name']}-{doc['version']}.tgz"


def _pack(package, npm):
    with tarfile.open(npm, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for path in sorted(package.iterdir()):
            data = path.read_bytes()
            info = tarfile.TarInfo("package/" + path.name)
            info.size = len(data)
            info.mode = 0o755 if path.name == "cli.cjs" else 0o644
            archive.addfile(info, io.BytesIO(data))


def _sums(wheel, npm):
    return "".join(f"{_sha(path.read_bytes())}  {path.name}\n" for path in (wheel, npm)).encode("ascii")


def _assemble(wheel, npm, output, capsys, monkeypatch, *, reject=False):
    inputs = {path.name: path.read_bytes() for path in (wheel, npm)}
    args = ["--wheel", str(wheel), "--npm", str(npm), "--sha", artifacts.SHA, "--output", str(output)]

    def forbidden(*args, **kwargs):
        pytest.fail("The preview assembler must not start subprocesses or use the network")

    with monkeypatch.context() as local:
        for operation in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect"):
            local.setattr(operation, forbidden)
        status = preview_bundle.main(args)
    logs = capsys.readouterr()
    assert {path.name: path.read_bytes() for path in (wheel, npm)} == inputs
    assert str(output.parent) not in logs.err and "private" not in logs.err
    if reject:
        assert status == 4 and not logs.out
        return None
    assert status == 0 and not logs.err
    checksums = _sums(wheel, npm)
    assert {p.name: p.read_bytes() for p in output.iterdir()} == {**inputs, "SHA256SUMS": checksums}
    return json.loads(logs.out)


def _verify(output, digest, *, commit=artifacts.SHA, reject=False):
    # The detached consumer has only the documented script and the three files.
    local = output.parent / "consumer"
    local.mkdir(exist_ok=True)
    checker = local / "check_preview.py"
    checker.write_bytes(_CHECKER.read_bytes())
    before = {path.name: path.read_bytes() for path in output.iterdir()}
    command = [sys.executable, "-I", "-S", str(checker), str(output), "--sha256", digest, "--commit", commit]
    result = subprocess.run(command, cwd=local, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    assert before == {path.name: path.read_bytes() for path in output.iterdir()}
    assert str(output.parent).encode() not in result.stderr
    assert b"private" not in result.stderr and b"Traceback" not in result.stderr
    if reject:
        assert result.returncode == 4 and not result.stdout
        return None
    assert result.returncode == 0 and not result.stderr
    return json.loads(result.stdout)


def _roundtrip(tmp_path, wheel, npm, version, capsys, monkeypatch):
    output = tmp_path / "private preview"
    digest = _sha(_sums(wheel, npm))
    expected = {"sha": artifacts.SHA, "version": version, "wheel": wheel.name, "npm": npm.name,
                "checksums_sha256": digest}
    assert _assemble(wheel, npm, output, capsys, monkeypatch) == expected
    assert _verify(output, digest) == expected


@pytest.mark.parametrize("version", ["1.2.3", _DEV])
def test_local_pair_roundtrips_with_a_detached_standard_library_checker(tmp_path, monkeypatch, capsys, version):
    wheel, package, npm = _stage(tmp_path, monkeypatch, version)
    _pack(package, npm)
    _roundtrip(tmp_path, wheel, npm, version, capsys, monkeypatch)


@pytest.mark.parametrize("problem", [
    "other_wheel", "other_commit", "missing_pin", "zip_comment", "script", "extra_file", "launcher",
])
def test_mixed_or_expanded_artifacts_never_create_a_preview(tmp_path, monkeypatch, capsys, problem):
    wheel, package, npm = _stage(tmp_path, monkeypatch, "1.2.3", problem=problem)
    _pack(package, npm)
    output = tmp_path / "private preview"
    _assemble(wheel, npm, output, capsys, monkeypatch, reject=True)
    assert not output.exists()


@pytest.mark.parametrize("problem", ["wheel", "npm", "recomputed", "crlf", "reordered", "commit", "extra"])
def test_checker_rejects_modified_downloads_and_unrelated_commit(tmp_path, monkeypatch, capsys, problem):
    wheel, package, npm = _stage(tmp_path, monkeypatch, _DEV)
    _pack(package, npm)
    output = tmp_path / "private preview"
    approved = _assemble(wheel, npm, output, capsys, monkeypatch)
    digest = approved["checksums_sha256"]
    commit = approved["sha"]
    sums = output / "SHA256SUMS"
    if problem in ("wheel", "npm", "recomputed"):
        target = output / (wheel.name if problem == "wheel" else npm.name)
        target.write_bytes(target.read_bytes() + b"private-transfer-change")
        if problem == "recomputed":
            sums.write_bytes(_sums(output / wheel.name, output / npm.name))
            assert _sha(sums.read_bytes()) != digest
    elif problem in ("crlf", "reordered"):
        raw = sums.read_bytes()
        sums.write_bytes(raw.replace(b"\n", b"\r\n") if problem == "crlf" else b"".join(reversed(raw.splitlines(True))))
        # Even with a matching digest, the consumer requires the canonical two-line manifest.
        digest = _sha(sums.read_bytes())
    elif problem == "extra":
        (output / "private-install.sh").write_bytes(b"# not allowed\n")
    else:
        commit = "b" * 40
    _verify(output, digest, commit=commit, reject=True)


@pytest.mark.skipif(sys.platform != "linux" or not _NPM, reason="Set DEPREACH_PREVIEW_NPM to a trusted npm on Linux")
def test_real_npm_offline_pack_has_the_same_preview_contract(tmp_path, monkeypatch, capsys):
    binary = Path(_NPM)
    assert binary.is_absolute() and binary.is_file() and os.access(binary, os.X_OK)
    wheel, package, npm = _stage(tmp_path, monkeypatch, _DEV)
    home = tmp_path / "isolated-home"
    home.mkdir()
    env = {"HOME": str(home), "PATH": os.pathsep.join([str(binary.parent), "/usr/bin", "/bin"]),
           "NPM_CONFIG_USERCONFIG": os.devnull, "NPM_CONFIG_GLOBALCONFIG": str(home / "npmrc"),
           "NPM_CONFIG_CACHE": str(home / "cache"), "NPM_CONFIG_UPDATE_NOTIFIER": "false",
           "NPM_CONFIG_OFFLINE": "true", "NPM_CONFIG_AUDIT": "false"}
    result = subprocess.run([str(binary), "pack", "--offline", "--ignore-scripts", "--json",
                             "--pack-destination", str(npm.parent)], cwd=package, env=env,
                            stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=60)
    packed, = json.loads(result.stdout)
    assert packed["filename"] == npm.name
    _roundtrip(tmp_path, wheel, npm, _DEV, capsys, monkeypatch)
