"""Verify the synthetic GOPROXY fixture without Go, network access or extraction."""
import io
import os
import stat
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import go_artifacts
from scripts.go_artifacts import Artifacts, Blocked
from scripts.go_releases import GoReleases
from tests.test_ci import write
from tests.test_go_native import _fixture


# Fixed Hash1 vectors for the exact contents in test_go_native. ZIP timestamps,
# member order, compression and data descriptors do not change these sums.
_BRIDGE = {"Path": "example.org/bridge", "Version": "v1.0.0",
           "Sum": "h1:PMN52srml+cggYCao0MpOnDC75NLI4Pg0I85rZN+ImE=",
           "GoModSum": "h1:qlUoNMrgL1Wy0OdcVsSbvsWO+LrmgmEp0uO9cwLkuQ4="}
_LEAF = {"Path": "example.org/leaf", "Version": "v1.2.3",
         "Sum": "h1:0GIiVG5NjjTKDG4mgTv8gXGSZ/5BIX9zPMV+gi/lD44=",
         "GoModSum": "h1:Vu2EHSVjTBkcRNyKJueqbIjMTu8WY/UXKJx/RhvSjNk="}
_KEY = _LEAF["Path"], _LEAF["Version"]
_PREFIX = "@".join(_KEY) + "/"


@pytest.fixture
def proxy(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, command execution or ZIP extraction permitted")

    for operation in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen", "os.system",
                      "zipfile.ZipFile.extractall", "zipfile.ZipFile.extract"):
        monkeypatch.setattr(operation, forbidden)
    app, _ = _fixture(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    root = tmp_path / "proxy"
    bogus = {"GoMod": str(app / "go.mod"), "Zip": "https://private.invalid/archive.zip", "Dir": str(out)}
    receipts = GoReleases(write(tmp_path / "downloads.json", [_BRIDGE, {**_LEAF, **bogus}]))
    path = root / "example.org/leaf/@v/v1.2.3.zip"
    return SimpleNamespace(root=root, outside=(app, out), releases=receipts, archive=path,
                           mod=path.with_suffix(".mod"), store=Artifacts(root, receipts, outside=(app, out)))


def _reject(store, reason, key=_KEY):
    with pytest.raises(Blocked) as exc:
        store.lookup(*key)
    assert str(exc.value) == exc.value.reason == "go_artifact_" + reason


def test_native_fixture_receipts_and_cache_are_exact(proxy, monkeypatch):
    expected = proxy.mod.read_bytes()
    before = set(proxy.root.rglob("*"))
    calls = []
    original = os.open

    def local_only(path, flags, *args, **kwargs):
        assert path in (proxy.archive, proxy.mod)
        assert not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
        calls.append(path)
        return original(path, flags, *args, **kwargs)

    with monkeypatch.context() as checks:
        checks.setattr(os, "open", local_only)
        raw, row = proxy.store.lookup(*_KEY)
        assert raw == expected and row == _LEAF
        row["Sum"] = "modified by caller"
        assert proxy.store.lookup(*_KEY) == (expected, _LEAF)
    assert calls == [proxy.mod, proxy.archive] and proxy.store.checked == 1
    raw, row = proxy.store.lookup(_BRIDGE["Path"], _BRIDGE["Version"])
    assert row == _BRIDGE and b"require example.org/leaf v1.2.3" in raw
    assert proxy.store.checked == 2 and set(proxy.root.rglob("*")) == before


class _Streaming(io.BytesIO):
    def seek(self, *args):
        raise io.UnsupportedOperation


@pytest.mark.parametrize("buffer", [io.BytesIO, _Streaming])
def test_repacked_deflate_and_streaming_data_descriptors(proxy, monkeypatch, buffer):
    output = buffer()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_PREFIX + "codec/codec.go", b"package codec\n")
        archive.writestr(_PREFIX + "go.mod", proxy.mod.read_bytes())
    proxy.archive.write_bytes(output.getvalue())
    monkeypatch.setattr(go_artifacts, "_CHUNK", 5)
    assert proxy.store.lookup(*_KEY) == (proxy.mod.read_bytes(), _LEAF)


@pytest.mark.parametrize("name", ["example.org/Leaf", "example.org/!leaf", "example.org/leaf%2fother",
                                  "example.org/leaf/../other", "example.org/aux.go", "example.org/leaf~1",
                                  "example.org/leaf+lib", "local/leaf", "example.org", "example.org/leaf/v2",
                                  "../leaf", "file:///private", "example.org\\leaf", None, {}, 3])
def test_invalid_module_is_never_used_as_a_path(proxy, name):
    _reject(proxy.store, "invalid_identity", (name, _KEY[1]))


@pytest.mark.parametrize("version", ["1.2.3", "V1.2.3", "v2.1.0", "v1.2", "v1.2.3+incompatible", "v01.2.3",
                                     "v1.2.3-rc1", "v1.2.3/../v1.2.3", "v1.2.3\n", None, [], 1])
def test_only_canonical_stable_versions(proxy, version):
    _reject(proxy.store, "invalid_identity", (_KEY[0], version))


def test_missing_receipt_and_missing_file_are_distinct(proxy):
    _reject(proxy.store, "missing_receipt", ("example.org/leaf", "v1.2.4"))
    proxy.archive.rename(proxy.archive.with_suffix(".backup"))
    _reject(proxy.store, "missing")
    assert not proxy.store.checked


@pytest.mark.parametrize("index", [0, 1])
def test_operator_directories_must_be_disjoint(proxy, index):
    directory = proxy.outside[index] / "proxy"
    directory.mkdir()
    with pytest.raises(Blocked, match="^go_artifact_unsafe_path$"):
        Artifacts(directory, proxy.releases, outside=proxy.outside)
    # Also enforce the boundary beneath a valid root.
    unsafe = Artifacts(proxy.root, proxy.releases, outside=(proxy.mod.parent,))
    _reject(unsafe, "unsafe_path")


@pytest.mark.parametrize("node", ["parent", "mod", "zip", "linked", "special", "alias"])
def test_links_and_aliases_stop_before_open(proxy, monkeypatch, node):
    original = Path.lstat

    def substitute(path):
        if node == "alias" and path == proxy.archive.parent:
            return original(proxy.outside[0])
        if node == "linked" and path == proxy.archive:
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        if node == "special" and path == proxy.mod:
            return SimpleNamespace(st_mode=stat.S_IFIFO)
        if path == {"parent": proxy.archive.parent, "mod": proxy.mod, "zip": proxy.archive}.get(node):
            return SimpleNamespace(st_mode=original(path).st_mode, st_nlink=1,
                                   st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return original(path)

    monkeypatch.setattr(Path, "lstat", substitute)
    monkeypatch.setattr(os, "open", lambda *args: pytest.fail("Unexpected file access"))
    _reject(proxy.store, "unsafe_path")


@pytest.mark.parametrize("target", ["directory", "mod", "archive"])
def test_replacement_during_read_is_blocked(proxy, monkeypatch, target):
    path = {"directory": proxy.mod.parent, "mod": proxy.mod, "archive": proxy.archive}[target]
    original, opened = Path.lstat, os.open
    change = False

    def after_open(*args, **kwargs):
        nonlocal change
        change = True
        return opened(*args, **kwargs)

    def replaced(item):
        info = original(item)
        if item == path and change:
            fields = {k: getattr(info, k) for k in dir(info) if k.startswith("st_")}
            fields["st_ino"] += 1
            return SimpleNamespace(**fields)
        return info

    monkeypatch.setattr(os, "open", after_open)
    monkeypatch.setattr(Path, "lstat", replaced)
    _reject(proxy.store, "changed")
    assert not proxy.store.checked


def test_separate_mod_and_archive_checks(proxy):
    mod = proxy.mod.read_bytes()
    proxy.mod.write_bytes(mod + b"\n")
    _reject(proxy.store, "mod_sum_mismatch")
    proxy.mod.write_bytes(mod)
    with zipfile.ZipFile(proxy.archive, "w") as archive:
        archive.writestr(_PREFIX + "go.mod", mod)
        archive.writestr(_PREFIX + "codec/codec.go", b"package altered\n")
    _reject(proxy.store, "zip_sum_mismatch")
    assert proxy.store.checked == 0


@pytest.mark.parametrize("body", [None, b"", b"module other.example/private\n"])
def test_root_go_mod_is_required_and_byte_identical(proxy, body):
    with zipfile.ZipFile(proxy.archive, "w") as archive:
        archive.writestr(_PREFIX + "codec/codec.go", b"package codec\n")
        if body is not None:
            archive.writestr(_PREFIX + "go.mod", body)
    _reject(proxy.store, "mod_mismatch")


@pytest.mark.parametrize("paths", [
    ["../owner"], ["a/../owner"], ["/root"], ["hidden//file"], ["a\\b"], ["C:other"],
    ["dir/"], ["nul.go"], ["foo."], ["file\nother"], ["nested/go.mod"], ["Go.Mod"],
    ["a", "a/file"], ["b/file", "b"], ["Dir/a", "dir/b"], ["name.go", "Name.go"],
])
def test_member_names_are_unambiguous(proxy, paths):
    with zipfile.ZipFile(proxy.archive, "w") as archive:
        for path in paths:
            # ZipInfo's constructor rewrites backslashes on Windows.
            item = zipfile.ZipInfo()
            item.filename = _PREFIX + path
            archive.writestr(item, b"x")
    _reject(proxy.store, "invalid_zip")


@pytest.mark.parametrize("case", ["prefix", "duplicate", "comment", "extra", "symlink", "volume", "method"])
def test_unsupported_archive_metadata(proxy, case):
    name = "other.org/module@v1.2.3/" if case == "prefix" else _PREFIX
    item = zipfile.ZipInfo(name + "go.mod")
    if case == "extra":
        item.extra = b"\xff\x01\x00\x00"
    elif case == "symlink":
        item.external_attr = stat.S_IFLNK << 16
    elif case == "volume":
        item.external_attr = 8
    elif case == "method":
        item.compress_type = zipfile.ZIP_BZIP2
    with zipfile.ZipFile(proxy.archive, "w") as archive:
        archive.writestr(item, proxy.mod.read_bytes())
        if case == "duplicate":
            with pytest.warns(UserWarning):
                archive.writestr(item.filename, b"duplicate")
        if case == "comment":
            archive.comment = b"private"
    _reject(proxy.store, "invalid_zip")


@pytest.mark.parametrize("case", ["truncated", "version", "header", "name", "crc", "trailing"])
def test_malformed_layout_or_crc(proxy, case):
    raw = bytearray(proxy.archive.read_bytes())
    if case == "truncated":
        del raw[-1]
    elif case == "trailing":
        raw.extend(b"extra")
    else:
        position = {"version": 4, "header": 18, "name": 30, "crc": raw.index(b"package codec")}[case]
        raw[position] ^= 1
    proxy.archive.write_bytes(raw)
    _reject(proxy.store, "invalid_zip")


@pytest.mark.parametrize("field", ["_MAX_MOD", "_MAX_ZIP", "_MAX_EXPANDED", "_MAX_DIRECTORY", "_MAX_MEMBERS"])
def test_limits_are_applied_before_streaming_members(proxy, monkeypatch, field):
    monkeypatch.setattr(go_artifacts, field, 1)
    monkeypatch.setattr(go_artifacts, "_member_hash", lambda *a: pytest.fail("Exceeded a cap before streaming"))
    _reject(proxy.store, "limit")


def test_compression_ratio_is_bounded(proxy):
    with zipfile.ZipFile(proxy.archive, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_PREFIX + "large.txt", b"0" * 100_000)
    _reject(proxy.store, "limit")


@pytest.mark.parametrize("field", ["_MAX_MODULES", "_MAX_TOTAL"])
def test_aggregate_budgets_exclude_cache_hits(proxy, monkeypatch, field):
    size = proxy.archive.stat().st_size + proxy.mod.stat().st_size
    monkeypatch.setattr(go_artifacts, field, size if field == "_MAX_TOTAL" else 1)
    proxy.store.lookup(*_KEY)
    assert proxy.store.lookup(*_KEY)[1] == _LEAF
    _reject(proxy.store, "limit", (_BRIDGE["Path"], _BRIDGE["Version"]))
    assert proxy.store.checked == 1


@pytest.mark.parametrize("field,limit", [("_MAX_TOTAL", 12_000), ("_MAX_MODULES", 1)])
def test_failed_archives_still_consume_work_budget(proxy, monkeypatch, field, limit):
    with zipfile.ZipFile(proxy.archive, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(_PREFIX + "codec/foo.go", bytes(range(256)) * 32)
    assert 2 * (proxy.mod.stat().st_size + proxy.archive.stat().st_size) < 12_000
    monkeypatch.setattr(go_artifacts, field, limit)
    _reject(proxy.store, "mod_mismatch")
    _reject(proxy.store, "limit")
    assert not proxy.store.checked
