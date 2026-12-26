"""Verify an authored digest pair without installing packages or extracting archives."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import zipfile

import pytest

from scripts import check_preview as checker


_COMMIT = "ab" * 20
_PIN = "scripts/action_commit.json"
_STAMP = b'{"repository":"akiracrying/DepReach","sha":"' + _COMMIT.encode("ascii") + b'"}\n'


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No archive extraction, subprocesses or network in the preview consumer")

    for api in ("zipfile.ZipFile.extract", "zipfile.ZipFile.extractall", "socket.socket.connect",
                "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(api, forbidden)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _wheel(*entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("depreach.py", b"raise AssertionError('must never import this')")
        for name, data in entries:
            archive.writestr(name, data)
    return stream.getvalue()


def _bundle(tmp_path, *, version="1.2.3", data=None, wheel_name=None, npm_name=None):
    folder = tmp_path / "private preview"
    folder.mkdir()
    wheel = folder / (wheel_name or f"depreach-{version}-py3-none-any.whl")
    wheel.write_bytes(data if data is not None else _wheel((_PIN, _STAMP)))
    npm_version = version if version.count(".") == 2 else "0.0.0-dev.sha-" + _sha(wheel.read_bytes())[:12]
    npm = folder / (npm_name or f"depreach-local-preview-{npm_version}.tgz")
    # Only the builder parses npm contents. The consumer authenticates the opaque bytes.
    npm.write_bytes(b"synthetic npm bytes")
    sums = folder / "SHA256SUMS"
    sums.write_bytes("".join(f"{_sha(p.read_bytes())}  {p.name}\n" for p in (wheel, npm)).encode("ascii"))
    digest = _sha(sums.read_bytes())
    return SimpleNamespace(folder=folder, wheel=wheel, npm=npm, sums=sums, digest=digest,
                           args=[str(folder), "--sha256", digest, "--commit", _COMMIT])


def _reject(case, capsys, *, args=None, code=4):
    assert checker.main(case.args if args is None else args) == code
    result = capsys.readouterr()
    assert not result.out and result.err
    assert all(value not in result.err for value in ("private", str(case.folder), case.wheel.name,
                                                      case.digest, _COMMIT, "Traceback"))


@pytest.mark.parametrize("version", ["1.2.3", "0.0.0", "1.2.3.post0", "2.0.0.dev1", "1.2.3.post1.dev42"])
def test_hashes_only_payloads_and_reads_only_the_stamp(tmp_path, capsys, monkeypatch, version):
    case = _bundle(tmp_path, version=version)
    before = {p.name: p.read_bytes() for p in case.folder.iterdir()}
    opened = []
    real_open = zipfile.ZipFile.open

    def check_member(archive, member, *args, **kwargs):
        opened.append(member.filename)
        return real_open(archive, member, *args, **kwargs)

    monkeypatch.setattr(zipfile.ZipFile, "open", check_member)
    assert checker.main(case.args) == 0
    result = capsys.readouterr()
    assert not result.err
    assert json.loads(result.out) == {"version": version, "wheel": case.wheel.name, "npm": case.npm.name,
                                      "checksums_sha256": case.digest, "sha": _COMMIT}
    assert opened == [_PIN]
    assert {p.name: p.read_bytes() for p in case.folder.iterdir()} == before


@pytest.mark.parametrize("flags", [
    [], ["--private"], ["--commit", _COMMIT], ["--sha256", "0" * 64, "--sha256", "1" * 64],
    ["--sha256", "private", "--commit", _COMMIT], ["--sha256", "F" * 64, "--commit", _COMMIT],
    ["--sha256", "f" * 64, "--commit", _COMMIT.upper()], ["--sha256", "f" * 64, "--commit", "0" * 40],
    ["--sha256", "f" * 64, "--commit", _COMMIT + "\n"], ["--sha256", "f" * 64, "--commit", _COMMIT, "private"],
])
def test_invalid_arguments_never_echo_inputs(tmp_path, capsys, flags):
    case = _bundle(tmp_path)
    _reject(case, capsys, args=[str(case.folder), *flags], code=2)
    _reject(case, capsys, args=["private", *case.args[1:]], code=2)


@pytest.mark.parametrize("replacement", [
    {"version": "01.2.3"}, {"version": "1.2.3+custom"}, {"version": "1.2.3.dev01"},
    {"version": "1.2.3.dev0.post1"}, {"version": "1.2.3", "wheel_name": "private-1.2.3-py3-none-any.whl"},
    {"wheel_name": "depreach-1.2.3-cp311-none-any.whl"}, {"npm_name": "depreach-local-preview-1.2.4.tgz"},
    {"version": "1.2.3.dev1", "npm_name": "depreach-local-preview-0.0.0-dev.sha-000000000000.tgz"},
    {"version": "1.2.3.post1", "npm_name": "depreach-local-preview-1.2.3.tgz"},
])
def test_canonical_pair_names_even_with_matching_hashes(tmp_path, capsys, replacement):
    _reject(_bundle(tmp_path, **replacement), capsys)


@pytest.mark.parametrize("change", [
    lambda data: data[:-1], lambda data: data.replace(b"\n", b"\r\n"), lambda data: data + b"\n",
    lambda data: data + b"x" * 1024, lambda data: b"\xef\xbb\xbf" + data,
    lambda data: data.replace(b"  ", b" "), lambda data: data.replace(b"  ", b"\t"),
    lambda data: data[:64].upper() + data[64:], lambda data: b"".join(reversed(data.splitlines(True))),
    lambda data: data.splitlines(True)[0] * 2, lambda data: data.replace(b"  ", b"  ../"),
    lambda data: data.replace(b"  ", b"  private\\"), lambda data: data.replace(b"  ", b"  /"),
])
def test_checksums_are_exact_ordered_ascii_lf_lines(tmp_path, capsys, change):
    case = _bundle(tmp_path)
    changed = change(case.sums.read_bytes())
    case.sums.write_bytes(changed)
    case.args[2] = _sha(changed)
    _reject(case, capsys)


@pytest.mark.parametrize("field", ["sums", "wheel", "npm", "anchor", "extra_file", "extra_folder", "missing"])
def test_rejects_changes_before_opening_the_zip(tmp_path, monkeypatch, capsys, field):
    case = _bundle(tmp_path)
    if field == "anchor":
        case.args[2] = "1" * 64
    elif field == "extra_file":
        (case.folder / ".private").write_bytes(b"x")
    elif field == "extra_folder":
        (case.folder / "empty").mkdir()
    elif field == "missing":
        case.npm.rename(tmp_path / "removed")
    else:
        path = getattr(case, field)
        path.write_bytes(path.read_bytes() + b"x")
    monkeypatch.setattr(zipfile, "ZipFile", lambda *a, **k: pytest.fail("Unauthenticated wheel opened"))
    _reject(case, capsys)


@pytest.mark.parametrize("data", [
    b"private malformed zip", _wheel(), _wheel((_PIN, _STAMP + b" ")), _wheel((_PIN, _STAMP.rstrip())),
    _wheel((_PIN, _STAMP.replace(b"DepReach", b"depreach"))), _wheel((_PIN, _STAMP.replace(b"ab", b"cd"))),
    _wheel((_PIN.upper(), _STAMP)), _wheel((_PIN, _STAMP), (_PIN.upper(), _STAMP)),
    _wheel((_PIN, _STAMP), ("depreach-1.2.3.data/purelib/" + _PIN, _STAMP)),
    _wheel((_PIN, _STAMP), ("scripts/../" + _PIN, _STAMP)), _wheel((_PIN, b"x" * 200000)),
    _wheel((_PIN, _STAMP))[:-1],
])
def test_digest_alone_cannot_bypass_exact_commit_binding(tmp_path, capsys, data):
    _reject(_bundle(tmp_path, data=data), capsys)


def test_duplicate_stamp_and_link_both_rejected(tmp_path, capsys):
    with pytest.warns(UserWarning, match="Duplicate name"):
        data = _wheel((_PIN, _STAMP), (_PIN, _STAMP))
    _reject(_bundle(tmp_path, data=data), capsys)
    link = zipfile.ZipInfo(_PIN)
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    nested = tmp_path / "linked"
    nested.mkdir()
    _reject(_bundle(nested, data=_wheel((link, _STAMP))), capsys)


@pytest.mark.parametrize("field", ["sums", "wheel", "npm"])
def test_rejects_oversize_regular_files_without_opening_them(tmp_path, capsys, monkeypatch, field):
    case = _bundle(tmp_path)
    path = getattr(case, field)
    with path.open("r+b") as output:
        output.truncate((1024 if field == "sums" else 64 * 1024 * 1024) + 1)
    original = os.open

    def checked(candidate, *args, **kwargs):
        if candidate == path:
            pytest.fail("Must check a file's size before opening it")
        return original(candidate, *args, **kwargs)

    monkeypatch.setattr(os, "open", checked)
    _reject(case, capsys)


def test_absolute_path_must_not_include_parent_references(tmp_path, capsys):
    case = _bundle(tmp_path)
    case.args[0] = str(case.folder / ".." / case.folder.name)
    _reject(case, capsys)


@pytest.mark.parametrize("field,kind", [
    (field, kind) for kind in ("symlink", "reparse", "hardlink") for field in ("sums", "wheel", "npm", "folder")
    if (field, kind) != ("folder", "hardlink")
])
def test_every_input_must_be_an_ordinary_unlinked_path(tmp_path, capsys, monkeypatch, field, kind):
    case = _bundle(tmp_path)
    target = getattr(case, field)
    original = Path.lstat

    def metadata(path):
        info = original(path)
        if target != path:
            return info
        return SimpleNamespace(st_mode=stat.S_IFLNK if kind == "symlink" else info.st_mode, st_size=info.st_size,
                               st_nlink=2 if kind == "hardlink" else info.st_nlink, st_ino=info.st_ino,
                               st_dev=info.st_dev, st_mtime_ns=info.st_mtime_ns,
                               st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT if kind == "reparse" else 0)

    monkeypatch.setattr(Path, "lstat", metadata)
    with pytest.raises(ValueError):
        checker._ordinary(case.wheel if field == "folder" else target)
    _reject(case, capsys)


def test_refuse_file_replacement_after_hashing(tmp_path, capsys, monkeypatch):
    case = _bundle(tmp_path)
    check = checker._check_stamp

    def replace(data, commit):
        check(data, commit)
        case.npm.rename(tmp_path / "original.tgz")
        case.npm.write_bytes(b"changed")

    monkeypatch.setattr(checker, "_check_stamp", replace)
    _reject(case, capsys)
