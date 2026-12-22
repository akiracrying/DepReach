"""Synthetic, offline module download receipts. No Go command or caches needed."""
import base64
import hashlib
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import go_releases
from scripts.go_releases import GoReleases


_NAME = "example.org/Example"
_VERSION = "v1.2.3"
_SECRET = "PRIVATE-NOT-FOR-EXPORT"


def _sum(data):
    return "h1:" + base64.b64encode(data).decode("ascii")


def _row(**overrides):
    return {"Path": _NAME, "Version": _VERSION, "Sum": _sum(b"x" * 32),
            "GoModSum": _sum(b"y" * 32), **overrides}


def _save(path, data):
    path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
    return path


def _reject(path, outside=()):
    with pytest.raises(ValueError, match="^invalid_go_releases$"):
        GoReleases(path, outside=outside)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network calls or project execution permitted")

    for operation in ("socket.socket.connect", "socket.getaddrinfo", "os.system", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)


@pytest.mark.parametrize("layout", ["stream", "concatenated", "array"])
def test_only_exact_coordinates_and_sums_survive_capture(tmp_path, layout, monkeypatch):
    first = _row(Info="/home/" + _SECRET + "/file.info", Dir="C:\\" + _SECRET,
                 Zip="../" + _SECRET + ".zip", GoMod="file:///private/" + _SECRET,
                 Origin={"URL": "https://example.invalid/" + _SECRET, "Hash": _SECRET},
                 Query="latest", Reuse=True)
    second = _row(Version="v1.2.4", Sum=_sum(bytes(range(32))))
    third = _row(Path="example.org/other")
    rows = [first, second, third]
    text = json.dumps(rows, indent=2)
    if layout != "array":
        sep = "\r\n\t" if layout == "stream" else ""
        text = sep.join(json.dumps(row, indent=2) for row in rows)
    raw = (" \r\n" + text + "\n").encode()
    path = _save(tmp_path / "trusted.json", raw)
    original = os.open
    reads = []

    def read_only_snapshot(filename, flags, *args, **kwargs):
        assert filename == path and not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
        reads.append(filename)
        return original(filename, flags, *args, **kwargs)

    with monkeypatch.context() as checks:
        checks.setattr(os, "open", read_only_snapshot)
        store = GoReleases(path)
    assert reads == [path]
    assert store.info == {"source": "go", "mode": "snapshot", "sha256": hashlib.sha256(raw).hexdigest()}
    assert _SECRET not in repr(vars(store))
    assert store.lookup(_NAME, _VERSION) == _row()
    assert store.lookup(_NAME, "v1.2.4") == second
    assert store.lookup("example.org/other", _VERSION) == third
    for name, version in ((_NAME.lower(), _VERSION), (_NAME, "1.2.3"), (_NAME, "latest"), (_NAME, "v1.2.5"),
                          (_NAME + "/sub", _VERSION), ([], _VERSION), (_NAME, {})):
        assert store.lookup(name, version) is None
    store.lookup(_NAME, _VERSION)["Sum"] = "changed"
    _save(path, b"[]")
    assert store.lookup(_NAME, _VERSION) == _row()
    assert GoReleases(path).lookup(_NAME, _VERSION) is None


@pytest.mark.parametrize("name,version", [
    (_NAME + "/v2", "v2.1.1"),
    (_NAME, "v3.0.0+incompatible"),
    (_NAME, "v0.0.0-20260101120000-abcd1234ef00"),
    (_NAME, "v1.2.4-0.20260101120000-abcd1234ef00"),
    ("gopkg.in/receipt.v3", "v3.0.0-rc.2"),
])
def test_single_record_major_suffixes_and_pseudo_versions(tmp_path, name, version):
    row = _row(Path=name, Version=version)
    assert GoReleases(_save(tmp_path / "snapshot", row)).lookup(name, version) == row


def test_explicit_empty_snapshot_is_distinct_from_a_missing_or_truncated_document(tmp_path):
    path = tmp_path / "downloads.json"
    a = GoReleases(_save(path, b"[]"))
    b = GoReleases(_save(path, b"\t[ \r\n ]\n"))
    assert a.info != b.info and a.lookup(_NAME, _VERSION) is b.lookup(_NAME, _VERSION) is None
    _reject(_save(path, b""))


@pytest.mark.parametrize("field", ["Path", "Version", "Sum", "GoModSum"])
def test_all_four_fields_are_required(tmp_path, field):
    receipt = _row()
    receipt.pop(field)
    _reject(_save(tmp_path / "downloads", receipt))


@pytest.mark.parametrize("field", ["Sum", "GoModSum"])
@pytest.mark.parametrize("value", [
    "", False, 1, None, [], {}, "h2:" + "A" * 43 + "=", "H1:" + "A" * 43 + "=",
    _sum(b"x" * 31), _sum(b"x" * 33), _sum(b"x" * 32).rstrip("="), _sum(b"x" * 32) + "\n",
    "h1:" + "A" * 42 + "B=",  # Decodes to 32 bytes but has nonzero unused padding bits.
    "h1:" + "A" * 42 + "_=", "h1:" + "A" * 42 + "я=", "h1:" + "A" * 41 + " \t=",
])
def test_noncanonical_or_wrong_length_checksums_reject_whole_snapshot(tmp_path, field, value):
    bad = _row(Version="v1.2.4", **{field: value})
    _reject(_save(tmp_path / "downloads", [_row(), bad]))


@pytest.mark.parametrize("changes", [
    {"Path": None}, {"Path": ["lib"]}, {"Path": "local/project"}, {"Path": "example.org"},
    {"Path": "Example.org/leaf"}, {"Path": "example.org/a+b"}, {"Path": "example.org/x/../y"},
    {"Path": "https://example.org/lib"}, {"Path": "example.org/leaf@v1.0.0"}, {"Path": "example.org/leaf/"},
    {"Path": "example.org/lib/v2"}, {"Path": "gopkg.in/demo.v2"}, {"Version": None}, {"Version": {}},
    {"Version": 1}, {"Version": "1.2.3"}, {"Version": "main"}, {"Version": "v1.2.3+custom"},
    {"Version": "v1.2.3-00"}, {"Version": "v1.2.03"}, {"Version": "v2.0.0"},
    {"Error": _SECRET}, {"Error": ""}, {"Error": None}, {"Replace": {}}, {"Replace": None},
    {"Replace": {"Path": "../local"}}, {"Unknown": _SECRET}, {"Info": {}}, {"Zip": []}, {"GoMod": True},
    {"Dir": False}, {"Origin": "unknown"}, {"Reuse": 1}, {"Query": []},
])
def test_bad_identity_or_unknown_schema_is_a_fixed_error(tmp_path, changes):
    _reject(_save(tmp_path / _SECRET, _row(**changes)))


def test_duplicate_coordinates_are_ambiguous_even_with_agreeing_sums(tmp_path):
    path = tmp_path / "downloads"
    _reject(_save(path, [_row(), _row()]))
    _reject(_save(path, (json.dumps(_row()) + "\n" + json.dumps(_row(Sum=_sum(bytes(32))))).encode()))


@pytest.mark.parametrize("malformed", [
    b"\xff", b"\xef\xbb\xbf[]", b" ", b"null", b"true", b"{}", b"[[]]", b"[]{}", b"[ ] [ ]", b"[",
    b'{"Origin":{"private":NaN}}', b'{"Origin":{"private":1e9999}}', b'{"Error":false}',
    b'{"Origin":' + b"[" * 1500 + b"]" * 1500 + b"}",
])
def test_malformed_documents(tmp_path, malformed):
    _reject(_save(tmp_path / "downloads", malformed))


@pytest.mark.parametrize("prefix", [
    b'{"Path":"example.org/bad",', b'{"\\u0050ath":"example.org/duplicate",',
    b'{"Origin":{"private":1,"private":2},', b'{"Origin":{"private":NaN},',
])
def test_duplicate_keys_and_invalid_values_in_ignored_fields(tmp_path, prefix):
    _reject(_save(tmp_path / "downloads", prefix + json.dumps(_row()).encode()[1:]))


def test_byte_and_record_caps_are_inclusive(tmp_path, monkeypatch):
    path = tmp_path / "downloads"
    data = json.dumps([_row(), _row(Version="v1.2.4")]).encode()
    monkeypatch.setattr(go_releases, "_MAX_BYTES", len(data))
    monkeypatch.setattr(go_releases, "_MAX_RECORDS", 2)
    assert GoReleases(_save(path, data)).lookup(_NAME, _VERSION) == _row()
    _reject(_save(path, data + b" "))
    monkeypatch.setattr(go_releases, "_MAX_RECORDS", 1)
    _reject(_save(path, data))


def test_both_report_roots_are_checked_with_relative_paths(tmp_path, monkeypatch):
    old, new, trusted = (tmp_path / name for name in ("before", "after", "before-more"))
    for root in (old, new, trusted):
        (root / "nested").mkdir(parents=True)
        _save(root / "nested" / "data", _row())
    monkeypatch.chdir(old)
    outside = (Path("."), new)
    for path in (old / "nested/data", Path("../after/nested/data"), trusted / "../before/nested/data"):
        _reject(path, outside)
    allowed = GoReleases(Path("../before-more/nested/data"), outside=outside)
    assert allowed.lookup(_NAME, _VERSION) == _row()
    _reject(trusted / "nested/data", (tmp_path / "absent",))
    _reject(trusted / "nested/data", (old / "nested/data",))


def test_directory_aliases_are_checked_by_identity(tmp_path, monkeypatch):
    outside = tmp_path / "other-name"
    outside.mkdir()
    path = _save(tmp_path / "data", _row())
    original = Path.lstat

    def alias(item):
        return original(tmp_path) if item == outside else original(item)

    monkeypatch.setattr(Path, "lstat", alias)
    _reject(path, (outside,))


def test_requires_an_existing_single_link_regular_file(tmp_path, monkeypatch):
    path = tmp_path / "not-present"
    _reject(path)
    _reject(tmp_path)
    _save(path, _row())
    # Windows sandboxes may prohibit creating hard links. Supply exactly
    # the stat fields a second link would change, before opening the file.
    original = Path.lstat

    def linked(item):
        if item == path:
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        return original(item)

    monkeypatch.setattr(Path, "lstat", linked)
    monkeypatch.setattr(os, "open", lambda *args: pytest.fail("A file with two links must not be opened"))
    _reject(path)


@pytest.mark.parametrize("where", ["file", "ancestor", "outside"])
def test_reparse_points_are_refused_before_open(tmp_path, where, monkeypatch):
    root = tmp_path / "excluded"
    root.mkdir()
    path = _save(tmp_path / "data", _row())
    redirected = {"file": path, "ancestor": tmp_path, "outside": root}[where]
    original = Path.lstat

    def link(item):
        if item == redirected:
            return SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        return original(item)

    monkeypatch.setattr(Path, "lstat", link)
    monkeypatch.setattr(os, "open", lambda *args: pytest.fail("Redirected snapshot must not be opened"))
    _reject(path, (root,))


@pytest.mark.parametrize("stage", ["open", "after_read"])
@pytest.mark.parametrize("field", ["st_ino", "st_size", "st_nlink", "st_mtime_ns", "st_ctime_ns"])
def test_open_descriptor_is_checked_against_original_file(tmp_path, monkeypatch, stage, field):
    path = _save(tmp_path / "data", _row())
    original = os.fstat
    calls = 0

    def changed(fd):
        nonlocal calls
        calls += 1
        info = original(fd)
        if calls != (1 if stage == "open" else 2):
            return info
        fields = {k: getattr(info, k) for k in dir(info) if k.startswith("st_")}
        fields[field] += 1
        return SimpleNamespace(**fields)

    monkeypatch.setattr(os, "fstat", changed)
    _reject(path)


def test_changed_path_after_read_is_refused_even_when_size_and_content_match(tmp_path, monkeypatch):
    path = _save(tmp_path / "data", _row())
    other = _save(tmp_path / "other", _row())
    original = os.fstat
    visited = 0

    def finish(fd):
        nonlocal visited
        visited += 1
        if visited == 2:
            lstat = Path.lstat
            monkeypatch.setattr(Path, "lstat", lambda item: lstat(other) if item == path else lstat(item))
        return original(fd)

    monkeypatch.setattr(os, "fstat", finish)
    _reject(path)
