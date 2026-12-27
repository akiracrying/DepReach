"""Recheck the bytes of protected build inputs, including files with unchanged metadata."""
from hashlib import sha256
import os
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from scripts.build_calls import Inputs


_CHUNK = 256 << 10
_LIMIT = 16 << 20


@pytest.fixture
def inputs(tmp_path):
    return Inputs(tmp_path / "source", tmp_path / "out")


def _observe_reads(monkeypatch, observe):
    """Keep the original file descriptor and report each bounded binary read."""
    original = os.fdopen

    def open_file(fd, *args, **kwargs):
        stream = original(fd, *args, **kwargs)
        read = stream.read

        def checked(size=-1):
            assert 0 < size <= _CHUNK
            data = read(size)
            observe(size, len(data))
            return data

        stream.read = checked
        return stream

    monkeypatch.setattr(os, "fdopen", open_file)


@pytest.mark.parametrize("size", [0, 1, _CHUNK - 1, _CHUNK, _CHUNK + 1, 2 * _CHUNK, _LIMIT + 1])
def test_each_confirmation_streams_the_whole_original_input(tmp_path, inputs, monkeypatch, size):
    path = tmp_path / "payload"
    data = b"x" * size
    path.write_bytes(data)
    if size > _LIMIT:
        with pytest.raises(ValueError):
            inputs.capture(path)
    assert inputs.capture(path, limit=size) == (data, sha256(data).hexdigest())
    with pytest.raises(ValueError):
        inputs.capture(path, limit=size)
    reads = []
    _observe_reads(monkeypatch, lambda requested, actual: reads.append((requested, actual)))
    for _ in range(2):
        inputs.confirm()
        assert sum(actual for _, actual in reads) == size
        assert reads[-1] == (1, 0)
        reads.clear()


def _preserve_identity(path, monkeypatch):
    # Model filesystems where ctime is creation time and mtime can be restored.
    original = Inputs._identity
    identity = original(path)
    monkeypatch.setattr(Inputs, "_identity", staticmethod(lambda p: identity if p == path else original(p)))


@pytest.mark.parametrize("name", ["source/build", "out/report", "source/../receipt"])
def test_untrusted_or_ambiguous_location_is_rejected_before_capture(tmp_path, inputs, name):
    path = tmp_path / name
    (tmp_path / "source").mkdir()
    (tmp_path / "out").mkdir()
    path.write_bytes(b"input")
    with pytest.raises(ValueError):
        inputs.capture(path)
    assert not inputs.states
    sibling = tmp_path / "source-other" / "receipt"
    sibling.parent.mkdir()
    sibling.write_bytes(b"trusted")
    inputs.capture(sibling)
    inputs.confirm()


def test_identity_change_while_capturing_does_not_create_a_snapshot(tmp_path, inputs, monkeypatch):
    path = tmp_path / "payload"
    path.write_bytes(b"input")
    _observe_reads(monkeypatch, lambda *_: path.write_bytes(b"changed"))
    with pytest.raises(ValueError):
        inputs.capture(path)
    assert not inputs.states


@pytest.mark.parametrize("index", [0, _CHUNK - 1, _CHUNK, 2 * _CHUNK])
def test_edit_with_restored_timestamps_fails_even_after_success(tmp_path, inputs, monkeypatch, index):
    path = tmp_path / "source" / "artifact"
    path.parent.mkdir()
    path.write_bytes(b"a" * (2 * _CHUNK + 1))
    inputs.capture(path, inventory=True)
    _preserve_identity(path, monkeypatch)
    inputs.confirm()
    stamp = path.stat()
    with path.open("r+b") as stream:
        stream.seek(index)
        stream.write(b"b")
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    with pytest.raises(ValueError):
        inputs.confirm()


def test_document_verifies_exact_bytes_even_if_json_is_equivalent(tmp_path, inputs, monkeypatch):
    path = tmp_path / "approval.json"
    original = b'{"a": 1,"b":2}'
    revised = b'{"b":2,"a": 1}'
    path.write_bytes(original)
    expected = {"a": 1, "b": 2}
    assert inputs.document(path) == (expected, sha256(original).hexdigest())
    _preserve_identity(path, monkeypatch)
    path.write_bytes(revised)
    assert Inputs(tmp_path / "source", tmp_path / "out").document(path)[0] == expected
    with pytest.raises(ValueError):
        inputs.confirm()


@pytest.mark.parametrize("delta", [-1, 1])
def test_changed_size_is_rejected_before_streaming(tmp_path, inputs, monkeypatch, delta):
    path = tmp_path / "bounded"
    path.write_bytes(b"a" * 20)
    inputs.capture(path, limit=20)
    _preserve_identity(path, monkeypatch)
    path.write_bytes(b"a" * (20 + delta))
    _observe_reads(monkeypatch, lambda *_: pytest.fail("read outside the captured file size"))
    with pytest.raises(ValueError):
        inputs.confirm()


@pytest.mark.parametrize("delta", [-1, 1])
def test_short_read_or_appended_byte_during_streaming_fails(tmp_path, inputs, monkeypatch, delta):
    path = tmp_path / "changing"
    size = 2 * _CHUNK
    path.write_bytes(b"a" * size)
    inputs.capture(path)
    _preserve_identity(path, monkeypatch)
    reads = []

    def resize_after_first_chunk(requested, actual):
        reads.append((requested, actual))
        if len(reads) == 1:
            with path.open("r+b") as writer:
                writer.truncate(size + delta)

    _observe_reads(monkeypatch, resize_after_first_chunk)
    with pytest.raises(ValueError):
        inputs.confirm()
    assert sum(actual for _, actual in reads) == size + delta


def test_earlier_file_is_checked_again_after_reading_the_last_one(tmp_path, inputs, monkeypatch):
    first = tmp_path / "a"
    for path in (first, tmp_path / "b"):
        path.write_bytes(path.name.encode())
        inputs.capture(path)
    reads = []

    def change_first(requested, actual):
        if actual:
            reads.append(actual)
            if len(reads) == 2:
                first.write_bytes(b"changed")

    _observe_reads(monkeypatch, change_first)
    with pytest.raises(ValueError):
        inputs.confirm()
    assert reads == [1, 1]


@pytest.mark.parametrize("late", [False, True])
@pytest.mark.parametrize("kind", ["file_link", "parent_link", "hardlink", "directory"])
def test_links_and_non_regular_inputs_are_rejected(tmp_path, inputs, monkeypatch, late, kind):
    path = tmp_path / "folder" / "payload"
    path.parent.mkdir()
    path.write_bytes(b"original")
    if late:
        inputs.capture(path)
    target = path.parent if kind == "parent_link" else path
    if kind == "directory":
        path.rename(tmp_path / "moved")
        path.mkdir()
    elif os.name == "nt":
        # Windows runners may lack permission to create links. Model their lstat values.
        original = Path.lstat

        def linked(item):
            info = original(item)
            if item != target:
                return info
            if kind == "hardlink":
                return SimpleNamespace(st_mode=info.st_mode, st_nlink=2)
            return SimpleNamespace(st_mode=stat.S_IFLNK, st_nlink=1)

        monkeypatch.setattr(Path, "lstat", linked)
    elif kind == "hardlink":
        os.link(path, tmp_path / "copy")
    else:
        moved = target.rename(tmp_path / "moved")
        target.symlink_to(moved, target_is_directory=kind == "parent_link")
    with pytest.raises(ValueError):
        inputs.confirm() if late else inputs.capture(path)


@pytest.mark.parametrize("late", [False, True])
def test_identical_contents_of_a_different_descriptor_do_not_count(tmp_path, inputs, monkeypatch, late):
    path, other = tmp_path / "artifact", tmp_path / "other"
    path.write_bytes(b"same")
    other.write_bytes(b"same")
    if late:
        inputs.capture(path)
    original = os.open

    def redirect(file, flags, *args, **kwargs):
        return original(other if file == path else file, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", redirect)
    with pytest.raises(ValueError):
        inputs.confirm() if late else inputs.capture(path)
