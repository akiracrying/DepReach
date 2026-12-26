"""Use only synthetic installation paths and a mocked Git command."""
import base64
import hashlib
import os
import stat
import subprocess
from types import SimpleNamespace

import pytest

from scripts import action_pin


_SHA = "abcdef0123" * 4
_REPO = "akiracrying/DepReach"
_ARGS = ["--sha", _SHA, "--repository", _REPO]
_STAMP = b'{"repository":"akiracrying/DepReach","sha":"' + _SHA.encode() + b'"}\n'
_HASH = base64.urlsafe_b64encode(hashlib.sha256(_STAMP).digest()).rstrip(b"=")
_ROW = b"scripts/action_commit.json,sha256=" + _HASH + b"," + str(len(_STAMP)).encode() + b"\n"


@pytest.fixture
def pin(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or real subprocess allowed")

    for operation in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "subprocess.run"):
        monkeypatch.setattr(operation, forbidden)
    scripts = tmp_path / "package/scripts"
    scripts.mkdir(parents=True)
    monkeypatch.setattr(action_pin, "__file__", str(scripts / "action_pin.py"))
    monkeypatch.chdir(tmp_path)
    return scripts / "action_commit.json"


def test_missing_pin_ignores_environment_and_current_project(pin, tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_SHA", _SHA)
    monkeypatch.setenv("DEPREACH_ACTION_SHA", _SHA)
    for directory in (tmp_path, tmp_path / "scripts"):
        directory.mkdir(exist_ok=True)
        (directory / pin.name).write_bytes(_STAMP)
    assert action_pin.read_pin() is None
    assert not pin.exists()


@pytest.mark.parametrize("data", [
    b"", _STAMP.rstrip(), _STAMP[:-1] + b"\r\n", _STAMP.replace(b":", b": "), _STAMP * 2,
    _STAMP.replace(b"DepReach", b"depreach"), _STAMP.replace(b"sha", b"SHA"),
    _STAMP.replace(_SHA.encode(), _SHA.upper().encode()), _STAMP.replace(_SHA.encode(), b"0" * 40),
    _STAMP.replace(b"abcdef", b"\xffbcdef"), _STAMP.replace(b"abcdef", b"main  "),
])
def test_only_canonical_official_bytes_are_accepted(pin, data):
    pin.write_bytes(data)
    with pytest.raises(ValueError, match="^invalid_action_pin$"):
        action_pin.read_pin()


@pytest.mark.parametrize("kind", ["large", "directory", "hardlink", "symlink", "junction"])
def test_reject_unsafe_paths_before_open(pin, monkeypatch, kind):
    if kind == "large":
        pin.write_bytes(b"x" * 4096)
    elif kind == "directory":
        pin.mkdir()
    else:
        target = pin.parent if kind == "junction" else pin
        original = type(pin).lstat

        def redirected(path):
            if path != target:
                return original(path)
            if kind == "junction":
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            if kind == "hardlink":
                return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2, st_size=len(_STAMP))
            return SimpleNamespace(st_mode=stat.S_IFLNK)

        monkeypatch.setattr(type(pin), "lstat", redirected)
    monkeypatch.setattr(os, "open", lambda *args: pytest.fail("Unexpected file read"))
    with pytest.raises(ValueError, match="^invalid_action_pin$"):
        action_pin.read_pin()


def test_relative_module_path_cannot_select_a_project_pin(pin, monkeypatch):
    monkeypatch.setattr(action_pin, "__file__", "scripts/action_pin.py")
    with pytest.raises(ValueError, match="^invalid_action_pin$"):
        action_pin.read_pin()


@pytest.fixture
def record(pin):
    pin.write_bytes(_STAMP)
    record = pin.parent.parent / "depreach-1.2.3.dist-info/RECORD"
    record.parent.mkdir()
    record.write_bytes(b"../../Scripts/depreach.exe,,\n" + _ROW + b"depreach-1.2.3.dist-info/RECORD,,\n")
    return record


@pytest.mark.parametrize("windows", [False, True])
def test_installed_record_is_required_even_without_hardlinks(pin, record, windows):
    if windows:
        record.write_bytes(record.read_bytes().replace(b"/", b"\\").replace(b"\n", b"\r\n"))
    assert action_pin.read_pin() == _SHA
    pin.write_bytes(_STAMP.replace(_SHA.encode(), b"b" * 40))
    with pytest.raises(ValueError, match="^invalid_action_pin$"):
        action_pin.read_pin()


def test_uv_hardlink_requires_a_matching_installed_record(pin, record, monkeypatch):
    if os.name == "nt":
        # Hardlink creation is unavailable in some Windows sandboxes.
        original = type(pin).lstat

        def linked(path):
            info = original(path)
            if path != pin:
                return info
            return SimpleNamespace(st_mode=info.st_mode, st_nlink=2, st_size=info.st_size,
                                   st_dev=info.st_dev, st_ino=info.st_ino)

        monkeypatch.setattr(type(pin), "lstat", linked)
    else:
        pin.with_suffix(".cache").hardlink_to(pin)
    assert pin.lstat().st_nlink == 2 and action_pin.read_pin() == _SHA
    record.write_bytes(_ROW.replace(_HASH, b"0" * 43))
    with pytest.raises(ValueError, match="^invalid_action_pin$"):
        action_pin.read_pin()


@pytest.mark.parametrize("data", [
    b"private-stamp,,\n", b"private-stamp\n", b"\xff", _ROW * 2, _ROW + _ROW.replace(b"/", b"\\"),
    _ROW.replace(b"sha256=", b"sha512="), _ROW.replace(_HASH, _HASH + b"="),
    _ROW.rsplit(b",", 1)[0] + b",5\n", _ROW.replace(b"scripts/", b"../scripts/"),
    _ROW.replace(b"scripts/", b"Scripts/"), _ROW.replace(_HASH, b""),
])
def test_missing_ambiguous_or_malformed_record_entry_fails_closed(record, data):
    record.write_bytes(data)
    with pytest.raises(ValueError, match="^invalid_action_pin$"):
        action_pin.read_pin()


@pytest.mark.parametrize("case", ["missing", "ambiguous", "oversize", "linked"])
def test_untrusted_or_unavailable_metadata_never_falls_back_to_unchecked_bytes(record, monkeypatch, case):
    if case == "missing":
        record.rename(record.with_suffix(".old"))
    elif case == "ambiguous":
        (record.parent.parent / "DepReach-1.2.4.dist-info").mkdir()
    elif case == "oversize":
        monkeypatch.setattr(action_pin, "_MAX_RECORD", 10)
    else:
        original = type(record).lstat

        def redirect(path):
            return SimpleNamespace(st_mode=stat.S_IFLNK, st_size=1) if path == record else original(path)

        monkeypatch.setattr(type(record), "lstat", redirect)
    monkeypatch.setattr(os, "open", lambda *args: pytest.fail("Unexpected file read"))
    with pytest.raises(ValueError, match="^invalid_action_pin$"):
        action_pin.read_pin()


@pytest.mark.parametrize("sha,repo", [
    (_SHA.upper(), _REPO), (_SHA[:-1], _REPO), ("0" * 40, _REPO), (_SHA + "\n", _REPO),
    (_SHA, "someone/DepReach"), (_SHA, _REPO.lower()),
])
def test_invalid_identity_stops_before_git(pin, sha, repo):
    with pytest.raises(SystemExit) as exc:
        action_pin.main(["--sha", sha, "--repository", repo])
    assert exc.value.code == 2 and not pin.exists()


@pytest.fixture
def git(pin, monkeypatch):
    monkeypatch.setenv("GIT_DIR", "/untrusted")
    result = subprocess.CompletedProcess([], 0, stdout=_SHA.encode() + b"\n")

    def run(command, **kwargs):
        assert command == ["git", "--no-replace-objects", "rev-parse", "--verify", "HEAD^{commit}"]
        assert kwargs["cwd"] == pin.parent.parent
        assert kwargs["env"]["GIT_DIR"] == str(pin.parent.parent / ".git")
        assert kwargs["env"]["GIT_NO_LAZY_FETCH"] == "1" and kwargs["env"]["GIT_ALLOW_PROTOCOL"] == ""
        assert kwargs["check"] and kwargs["stdin"] == subprocess.DEVNULL and kwargs["timeout"] <= 15
        if result.returncode:
            raise subprocess.CalledProcessError(result.returncode, command)
        return result

    monkeypatch.setattr(subprocess, "run", run)
    return result


def test_exact_head_stamp_is_exclusive_and_readable(pin, git):
    assert action_pin.main(_ARGS) == 0
    assert pin.read_bytes() == _STAMP and action_pin.read_pin() == _SHA
    assert action_pin.main(_ARGS) == 4
    pin.write_bytes(b"already here")
    assert action_pin.main(_ARGS) == 4 and pin.read_bytes() == b"already here"


@pytest.mark.parametrize("head", [None, b"f" * 40 + b"\n", (_SHA + "\n" + _SHA + "\n").encode()])
def test_unconfirmed_head_never_creates_a_stamp(pin, git, head):
    if head is None:
        git.returncode = 128
    else:
        git.stdout = head
    assert action_pin.main(_ARGS) == 4 and not pin.exists()
