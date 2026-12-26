"""Use authored wheels and in-memory npm tar records. Never install, import or unpack a kit."""
import gzip
import hashlib
import json
from pathlib import Path
import stat
import tarfile
from types import SimpleNamespace

import pytest

from scripts import npm_bundle, preview_bundle
from tests import test_release_check as artifacts


def _tar(entries):
    raw = bytearray()
    for name, body in entries:
        member = tarfile.TarInfo(name)
        member.size = len(body)
        raw.extend(member.tobuf(tarfile.USTAR_FORMAT))
        raw.extend(body)
        raw.extend(bytes(-len(body) % 512))
    # npm and pnpm use just two terminating zero blocks, in contrast to
    # tarfile's default record padding tested by the standalone consumer.
    return bytes(raw) + bytes(1024)


@pytest.fixture
def kit(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, subprocess or archive extraction is allowed")

    for operation in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system",
                      "tarfile.TarFile.extract", "tarfile.TarFile.extractall", "tarfile.TarFile.extractfile",
                      "zipfile.ZipFile.extract", "zipfile.ZipFile.extractall"):
        monkeypatch.setattr(operation, forbidden)
    dist = tmp_path / "private input"
    dist.mkdir()
    artifacts.wheel(dist, extra={artifacts.PIN: artifacts.STAMP})
    wheel = dist / artifacts.WHEEL
    reference = dist / "reference"
    package = npm_bundle.build(wheel, reference)
    entries = [
        ("package/package.json", json.dumps(package, sort_keys=True).encode()),
        ("package/cli.cjs", (reference / "cli.cjs").read_bytes()),
        ("package/" + wheel.name, wheel.read_bytes()),
    ]
    npm = dist / "depreach-local-preview-1.2.3.tgz"
    npm.write_bytes(gzip.compress(_tar(entries)))
    return SimpleNamespace(wheel=wheel, npm=npm, output=tmp_path / "preview", sha=artifacts.SHA, entries=entries)


def _args(kit):
    return ["--wheel", str(kit.wheel), "--npm", str(kit.npm), "--sha", kit.sha, "--output", str(kit.output)]


def _reject(kit, capsys):
    assert preview_bundle.main(_args(kit)) == 4
    assert capsys.readouterr() == ("", "Could not verify or create the preview bundle.\n")
    assert not kit.output.exists()


def test_preview_preserves_both_files_and_writes_only_one_canonical_manifest(kit, capsys):
    files = {path.name: path.read_bytes() for path in (kit.wheel, kit.npm)}
    sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items()).encode("ascii")
    assert preview_bundle.main(_args(kit)) == 0
    expected = {"sha": kit.sha, "version": "1.2.3", "wheel": kit.wheel.name, "npm": kit.npm.name,
                "checksums_sha256": hashlib.sha256(sums).hexdigest()}
    assert capsys.readouterr() == (json.dumps(expected, separators=(",", ":")) + "\n", "")
    assert set(kit.output.parent.iterdir()) == {kit.wheel.parent, kit.output}
    assert {p.name: p.read_bytes() for p in kit.output.iterdir()} == {**files, "SHA256SUMS": sums}
    assert preview_bundle.main(_args(kit)) == 4
    assert not capsys.readouterr().out
    assert {p.name: p.read_bytes() for p in kit.output.iterdir()} == {**files, "SHA256SUMS": sums}


@pytest.mark.parametrize("case", ["missing", "extra", "duplicate", "relative", "parent", "upper", "zero", "short"])
def test_arguments_are_exact_absolute_and_private(kit, capsys, case):
    args = _args(kit)
    if case == "missing":
        args.pop()
    elif case == "extra":
        args.append("--private-parameter")
    elif case == "duplicate":
        args.extend(["--sha", kit.sha])
    elif case == "relative":
        args[1] = "private.whl"
    elif case == "parent":
        args[-1] = str(kit.wheel.parent / ".." / "preview")
    else:
        args[5] = {"upper": "A" * 40, "zero": "0" * 40, "short": "a" * 39}[case]
    assert preview_bundle.main(args) == 2
    assert capsys.readouterr() == ("", "Invalid preview bundle arguments.\n")
    assert not kit.output.exists()


@pytest.mark.parametrize("case", ["wrong_sha", "bad_record", "wheel_name", "tgz_name", "stamp_whitespace"])
def test_reject_inconsistent_pins_and_names(kit, capsys, case):
    if case == "wrong_sha":
        kit.sha = "b" * 40
    elif case == "wheel_name":
        kit.wheel = kit.wheel.rename(kit.wheel.with_name("private-1.2.3-py3-none-any.whl"))
    elif case == "tgz_name":
        kit.npm = kit.npm.rename(kit.npm.with_name("private.tgz"))
    else:
        stamp = artifacts.STAMP + (b" " if case == "stamp_whitespace" else b"")
        artifacts.wheel(kit.wheel.parent, extra={artifacts.PIN: stamp}, tamper=case == "bad_record")
    _reject(kit, capsys)


@pytest.mark.parametrize("key", ["wheel", "npm", "parent"])
def test_reject_linked_inputs_and_redirected_output_parent(kit, capsys, monkeypatch, key):
    if key == "parent":
        kit.output = kit.wheel.parent / "preview"
    path = kit.output.parent if key == "parent" else getattr(kit, key)
    original = Path.lstat

    def linked(current):
        if current == path:
            if key == "parent":
                return SimpleNamespace(st_mode=stat.S_IFLNK)
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        return original(current)

    monkeypatch.setattr(Path, "lstat", linked)
    _reject(kit, capsys)


@pytest.mark.parametrize("case", [
    "script", "extra_field", "int_not_bool", "duplicate", "nested_duplicate", "oversize", "bad_json",
])
def test_manifest_requires_exact_json_types_and_unique_keys(kit, capsys, case):
    name, data = kit.entries[0]
    if case == "duplicate":
        data = b'{"private":true,' + data[1:]
    elif case == "nested_duplicate":
        data = data.replace(b'"depreach": "cli.cjs"', b'"depreach":"private", "depreach":"cli.cjs"')
    elif case == "oversize":
        data = data.ljust(32769)
    elif case == "bad_json":
        data = b'{"private":'
    else:
        doc = json.loads(data)
        doc.update({"script": {"scripts": {"prepare": "private"}},
                    "extra_field": {"author": "private"}, "int_not_bool": {"private": 1}}[case])
        data = json.dumps(doc).encode()
    kit.entries[0] = name, data
    kit.npm.write_bytes(gzip.compress(_tar(kit.entries)))
    _reject(kit, capsys)


@pytest.mark.parametrize("case", [
    "missing", "duplicate", "extra", "dot", "backslash", "case", "changed_wheel", "changed_cli",
    "symlink", "hardlink", "fifo", "directory", "pax", "hidden_name", "hidden_size", "setuid",
    "padding", "checksum", "short_tail", "tail_data", "second_tar", "gzip_suffix", "second_gzip",
    "truncated_gzip", "oversize",
])
def test_reject_ambiguous_or_unexpected_npm_contents(kit, capsys, case):
    entries = kit.entries
    if case == "missing":
        entries.pop()
    elif case == "duplicate":
        entries.insert(1, entries[0])
    elif case == "extra":
        entries.append(("package/private.js", b"private"))
    elif case in ("dot", "backslash", "case"):
        names = {"dot": "package/./cli.cjs", "backslash": "package\\cli.cjs", "case": "package/CLI.cjs"}
        entries[1] = names[case], entries[1][1]
    elif case in ("changed_wheel", "changed_cli"):
        index = 2 if case == "changed_wheel" else 1
        name, body = entries[index]
        entries[index] = name, body[:-1] + bytes([body[-1] ^ 1])
    raw = bytearray(_tar(entries))
    types = {"symlink": b"2", "hardlink": b"1", "fifo": b"6", "directory": b"5", "pax": b"x"}
    if case in types or case in ("hidden_name", "hidden_size", "setuid"):
        if case in types:
            raw[156:157] = types[case]
        elif case == "hidden_name":
            raw[90] = 65
        elif case == "hidden_size":
            raw[124:136] = f"{len(entries[0][1]):09o}".encode() + b"\x00XX"
        else:
            raw[100:108] = b"0004755\x00"
        raw[148:156] = b" " * 8
        raw[148:156] = f"{sum(raw[:512]):06o}".encode() + b"\x00 "
    elif case == "padding":
        raw[512 + len(entries[0][1])] = 1
    elif case == "checksum":
        raw[120] ^= 1
    elif case == "short_tail":
        del raw[-512:]
    elif case == "tail_data":
        raw[-1] = 1
    elif case == "second_tar":
        raw.extend(_tar([("package/private", b"hidden")]))
    elif case == "oversize":
        raw.extend(bytes(100000))
    compressed = gzip.compress(raw)
    if case == "second_gzip":
        compressed += gzip.compress(b"")
    elif case == "gzip_suffix":
        compressed += bytes(512)
    elif case == "truncated_gzip":
        compressed = compressed[:-1]
    kit.npm.write_bytes(compressed)
    _reject(kit, capsys)
