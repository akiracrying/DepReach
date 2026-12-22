"""Use authored ZIP bytes only. No package is installed, extracted or executed."""
import hashlib
import io
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import zipfile

import pytest

from scripts import python_wheel_sources as wheels
from scripts.python_graph import build_python_graph, capture_sources, select_entrypoints


_PURL = "pkg:pypi/demo@1.2.3"
_FILE = "demo-1.2.3-py3-none-any.whl"
_META = b"Metadata-Version: 2.1\nName: demo\nVersion: 1.2.3\n\n"
_WHEEL = b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n"
_PY = b"raise AssertionError('must never import the wheel')\n"


@pytest.fixture(autouse=True)
def forbid_external_io(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Only archive reads and in-memory graph construction are permitted")

    for operation in ("requests.Session.request", "socket.socket.connect", "subprocess.Popen",
                      "zipfile.ZipFile.extract", "zipfile.ZipFile.extractall"):
        monkeypatch.setattr(operation, forbidden)
    for key in ("demo", "outer", "inner"):
        monkeypatch.setitem(sys.modules, key, None)


def _build(*, metadata=_META, wheel=_WHEEL, info="demo-1.2.3.dist-info", sources=None,
           extra=(), compression=zipfile.ZIP_DEFLATED):
    entries = []
    if metadata is not None:
        entries.append((info + "/METADATA", metadata))
    if wheel is not None:
        entries.append((info + "/WHEEL", wheel))
    entries.extend([("demo/__init__.py", _PY)] if sources is None else sources)
    entries.extend(extra)
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for path, body in entries:
            item = zipfile.ZipInfo(path) if isinstance(path, str) else path
            item.compress_type = compression
            archive.writestr(item, body)
    return stream.getvalue()


def _write(cache, *, purl=_PURL, filename=_FILE, raw=None, **options):
    data = _build(**options) if raw is None else raw
    (cache / filename).write_bytes(data)
    return {purl: (filename, hashlib.sha256(data).hexdigest())}


def _reject(cache, catalog):
    with pytest.raises(ValueError) as error:
        wheels.capture_wheels(cache, catalog)
    assert str(error.value) == "Invalid or unsupported Python wheel sources"


@pytest.mark.parametrize("compression", [zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED])
def test_capture_has_deterministic_virtual_paths_and_graph_digest(tmp_path, compression):
    cache, reference = tmp_path / "cache", tmp_path / "reference"
    cache.mkdir()
    reference.mkdir()
    sources = [("demo/core/api.py", b"# coding: latin-1\nvalue = '\xe9'\r\n"),
               ("demo/z.py", b"def last(): pass\n"), ("demo/__init__.py", _PY),
               ("base.py", b""), ("a/first.py", b"# source\n")]
    for path, body in sources:
        target = reference / path
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(body)
    catalog = _write(cache, sources=sources, compression=compression,
                     extra=[("demo/py.typed", b""), ("demo/core/", b""), ("demo/stub.pyi", b""),
                            ("demo-1.2.3.dist-info/RECORD", b"opaque metadata")])
    initial = (cache / _FILE).read_bytes()
    result = wheels.capture_wheels(cache, catalog)
    assert list(result) == [_PURL]
    snapshot = result[_PURL]
    assert not snapshot.include_tests and not snapshot.root_is_package
    assert snapshot.root.parent == cache.resolve() and snapshot.root == snapshot.root.resolve()
    assert not snapshot.root.exists() and list(cache.iterdir()) == [cache / _FILE]
    assert (cache / _FILE).read_bytes() == initial
    expected = capture_sources(reference)
    assert snapshot.digest == expected.digest
    assert tuple((f.relative_to(snapshot.root), data) for f, data in snapshot.files) == tuple(
        (f.relative_to(expected.root), data) for f, data in expected.files)
    reordered = _write(cache, sources=list(reversed(sources)))
    fresh = wheels.capture_wheels(cache, reordered)[_PURL]
    assert fresh.root != snapshot.root and fresh.digest == snapshot.digest
    (cache / _FILE).write_bytes(b"changed")
    assert dict(snapshot.files)[snapshot.root / "demo/__init__.py"] == _PY
    _reject(cache, reordered)


def test_qualified_package_names_and_py2_py3_wheel(tmp_path):
    purl = "pkg:pypi/example-demo@1.2.3"
    filename = "example_demo-1.2.3-py2.py3-none-any.whl"
    catalog = _write(tmp_path, filename=filename, purl=purl, info="example_demo-1.2.3.dist-info",
                     metadata=_META.replace(b"Name: demo", b"Name: Example.Demo"),
                     wheel=_WHEEL.replace(b"Tag:", b"Tag: py2-none-any\nTag:"))
    assert len(wheels.capture_wheels(tmp_path, catalog)[purl].files) == 1


def test_use_two_in_memory_wheels_in_the_real_python_graph(tmp_path):
    project, cache = tmp_path / "project", tmp_path / "cache"
    project.mkdir()
    cache.mkdir()
    (project / "app.py").write_text("from outer.api import forward\ndef main(): return forward()\n")
    catalog = {}
    for name, file, body in (
            ("outer", "api", b"from inner.core import run\ndef forward(): return run()\n"),
            ("inner", "core", b"def run(): return 42\n")):
        catalog.update(_write(cache, purl=f"pkg:pypi/{name}@1.2.3", filename=_FILE.replace("demo", name),
                              info=f"{name}-1.2.3.dist-info", metadata=_META.replace(b"demo", name.encode()),
                              sources=[(name + "/__init__.py", b""), (f"{name}/{file}.py", body)]))
    snapshots = tuple(wheels.capture_wheels(cache, catalog).values())
    graph = build_python_graph(project, dependency_sources=[s.root for s in snapshots],
                               source_snapshots=(capture_sources(project), *snapshots))
    scoped, info = select_entrypoints(graph, ["app.main"])
    assert not info["reasons"]
    assert scoped.path(["inner.core.run"], include_speculative=False) == [
        "app.main", "outer.api.forward", "inner.core.run"]
    assert not any(s.root.exists() for s in snapshots)


@pytest.mark.parametrize("purl", [
    "pkg:pypi/other@1.2.3", "pkg:pypi/Demo@1.2.3", "pkg:npm/demo@1.2.3", "pkg:pypi/demo",
    "pkg:pypi/demo@1.2.3.0", "pkg:pypi/demo@1.2.4", "pkg:pypi/example/demo@1.2.3",
    "pkg:pypi/demo@1.2.3#sub", "pkg:pypi/demo@1.2.3?token=private", None, 1, "not a purl",
])
def test_rejects_mismatched_or_noncanonical_catalog_purls(tmp_path, purl):
    _reject(tmp_path, _write(tmp_path, purl=purl))


def test_invalid_catalogs_never_open_untrusted_paths(tmp_path, monkeypatch):
    filename, digest = _write(tmp_path)[_PURL]

    def forbidden(*args, **kwargs):
        pytest.fail("Reject catalog metadata before opening an archive")

    monkeypatch.setattr(wheels.checked_wheels, "_local", forbidden)
    for bad in (None, {}, [], {_PURL: [filename, digest]}, {_PURL: (filename,)},
                {_PURL: (filename, "f" * 63)}, {_PURL: (filename, digest.upper())},
                {_PURL: (filename, "0" * 64 + "\n")}, {_PURL: (filename, None)}):
        _reject(tmp_path, bad)
    for name in ("/" + filename, "../" + filename, "C:\\" + filename, filename + "\n", "secret.whl",
                 "demo-1.2.3-py2-none-any.whl", "demo-1.2.3-cp311-cp311-manylinux_x86_64.whl",
                 "demo-1.2.3-py3-none-win_amd64.whl", "other-1.2.3-py3-none-any.whl"):
        _reject(tmp_path, {_PURL: (name, digest)})


@pytest.mark.parametrize("options", [
    {"metadata": None}, {"metadata": b""}, {"metadata": b"Name: demo\n"},
    {"metadata": b"Name: demo\n" + _META}, {"metadata": b"Version: 1.2.3\n" + _META},
    {"metadata": _META.replace(b"demo", b"other")}, {"metadata": _META.replace(b"1.2.3", b"1.2.3.0")},
    {"info": "other-1.2.3.dist-info"}, {"info": "demo-1.2.4.dist-info"},
    {"wheel": None}, {"wheel": b""}, {"wheel": _WHEEL.replace(b"true", b"false")},
    {"wheel": _WHEEL.replace(b"py3", b"cp311")}, {"wheel": _WHEEL.replace(b"1.0", b"2.0")},
    {"wheel": b"Tag: py3-none-any\n" + _WHEEL}, {"extra": [("other-1.0.dist-info/RECORD", b"")]},
    {"extra": [("demo-1.2.3.dist-info/module.py", b"")]}, {"sources": []},
    {"compression": zipfile.ZIP_BZIP2},
])
def test_wheel_and_metadata_must_match_the_authorized_coordinate(tmp_path, options):
    _reject(tmp_path, _write(tmp_path, **options))


@pytest.mark.parametrize("name", [
    "demo/../bad.py", "demo//bad.py", "./secret", "/root/path.py", "C:/bad.py",
    "bad.py:stream", "demo/foo.", "demo/CON.py", "Demo/extra.py", "demo/__INIT__.py",
    "demo/hidden.PTH", "demo/file.pyc", "module.pyo", "other.pyd", "other.so.1.2", "demo/hidden.dll",
    "native.dylib", "plugin.wasm", "module.egg-link", "pkg.egg", "lib.whl", "lib.zip",
    "demo-1.2.3.data/purelib/extra.py", "nested/payload.data/extra.txt", "demo/__pycache__/x.py",
    "demo.py", "demo/bad.name.py", "not-a-module.py", "lib/run.py", "src/run.py", "__init__.py",
    "setup.py", "demo/extra.PY", "demo/extra.dist-info/WHEEL", "demo/__init__.py/extra.py",
])
def test_rejects_opaque_ambiguous_and_nonportable_paths(tmp_path, name):
    _reject(tmp_path, _write(tmp_path, extra=[(name, b"")]))


@pytest.mark.parametrize("mode", [(stat.S_IFLNK | 0o777) << 16, stat.S_IFIFO << 16, stat.S_IFCHR << 16,
                                  stat.FILE_ATTRIBUTE_REPARSE_POINT, stat.FILE_ATTRIBUTE_DIRECTORY])
def test_no_zip_links_devices_or_reparse_entries(tmp_path, mode):
    entry = zipfile.ZipInfo("demo/extra.py")
    entry.external_attr = mode
    _reject(tmp_path, _write(tmp_path, extra=[(entry, b"payload")]))


def test_damaged_and_ambiguous_members_do_not_yield_partial_sources(tmp_path):
    with pytest.warns(UserWarning, match="Duplicate name"):
        duplicate = _build(extra=[("demo/__init__.py", b"different")])
    raw = _build(extra=[("demo/data", b"checksum")], compression=zipfile.ZIP_STORED)
    # Patch the path bytes after writing. ZipInfo on Windows otherwise
    # silently rewrites a backslash to a safe forward slash.
    for data in (b"bad zip", duplicate, raw + b"hidden", raw[:-1], raw.replace(b"checksum", b"badbytes"),
                 raw.replace(b"demo/data", b"demo/da\0a"), raw.replace(b"demo/data", b"demo\\data"),
                 raw.replace(b"demo/data", b"\0emo/data"), raw.replace(b"demo/data", b"demo/file", 1)):
        _reject(tmp_path, _write(tmp_path, raw=data))
    for extra in ([("extra.py", b"\0")], [("payload", b"\x7fELF...")], [("payload", b"MZ...")]):
        _reject(tmp_path, _write(tmp_path, extra=extra))


def test_virtual_root_must_be_vacant_and_cache_is_never_modified(tmp_path):
    catalog = _write(tmp_path)
    snapshot = wheels.capture_wheels(tmp_path, catalog)[_PURL]
    snapshot.root.mkdir()
    (snapshot.root / "file").write_bytes(b"keep")
    _reject(tmp_path, catalog)
    assert (snapshot.root / "file").read_bytes() == b"keep"


def test_missing_changed_or_linked_wheels(tmp_path, monkeypatch):
    catalog = _write(tmp_path)
    path = tmp_path / _FILE
    if os.name == "posix":
        link = tmp_path / "second"
        os.link(path, link)
        _reject(tmp_path, catalog)
        link.unlink()
        path.rename(link)
        path.symlink_to(link)
        _reject(tmp_path, catalog)
        path.unlink()
        link.rename(path)
    original = Path.lstat
    for target, count, attrs in ((path, 2, 0), (path, 1, stat.FILE_ATTRIBUTE_REPARSE_POINT),
                                 (tmp_path, 1, stat.FILE_ATTRIBUTE_REPARSE_POINT)):
        def altered(item):
            info = original(item)
            if item == target:
                return SimpleNamespace(st_mode=info.st_mode, st_nlink=count, st_file_attributes=attrs)
            return info

        with monkeypatch.context() as modified:
            modified.setattr(Path, "lstat", altered)
            _reject(tmp_path, catalog)
    path.write_bytes(b"incorrect")
    _reject(tmp_path, catalog)
    path.unlink()
    _reject(tmp_path, catalog)


def _second(tmp_path, source="other.py"):
    return _write(tmp_path, purl="pkg:pypi/other@1.2.3", filename=_FILE.replace("demo", "other"),
                  info="other-1.2.3.dist-info", metadata=_META.replace(b"demo", b"other"),
                  sources=[(source, _PY)])


def test_shadowing_and_duplicate_modules_across_archives(tmp_path):
    catalog = _write(tmp_path, sources=[("demo.py", _PY)])
    for path in ("demo.py", "demo/__init__.py", "demo/hidden.py"):
        _reject(tmp_path, catalog | _second(tmp_path, path))
    conflicting = _write(tmp_path, purl="pkg:pypi/demo@1.2.4", filename=_FILE.replace("1.2.3", "1.2.4"),
                         info="demo-1.2.4.dist-info", metadata=_META.replace(b"1.2.3", b"1.2.4"),
                         sources=[("different.py", b"")])
    _reject(tmp_path, catalog | conflicting)


@pytest.mark.parametrize("limit,value", [
    ("_MAX_WHEELS", 1), ("_MAX_ENTRIES", 5), ("_MAX_EXPANDED", len(_META + _WHEEL + _PY)),
    ("_MAX_PY_FILES", 1), ("_MAX_PY_BYTES", len(_PY)), ("_MAX_COMPRESSED", None),
])
def test_aggregate_budgets_are_shared_across_the_catalog(tmp_path, monkeypatch, limit, value):
    catalog = _write(tmp_path)
    other = _second(tmp_path)
    monkeypatch.setattr(wheels, limit, value if value is not None else (tmp_path / _FILE).stat().st_size)
    assert _PURL in wheels.capture_wheels(tmp_path, catalog)
    _reject(tmp_path, catalog | other)


@pytest.mark.parametrize("limit", ["_MAX_ARCHIVE", "_MAX_FILE", "_MAX_PY_FILE"])
def test_per_member_and_archive_budgets(tmp_path, monkeypatch, limit):
    monkeypatch.setattr(wheels, limit, 1)
    _reject(tmp_path, _write(tmp_path))
