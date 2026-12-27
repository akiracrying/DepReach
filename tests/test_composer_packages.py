"""Use authored, opaque package files. Never unpack or execute a vendor archive."""
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import stat
import struct
import zipfile

import pytest

from scripts import composer_packages as packages


_NAME = "example/bridge"
_VERSION = "1.2.3"
_REF = "a" * 40
_ROOT = "example-bridge-aaaaaaa/"
_SPEC = _ROOT + "composer.json"
_ERROR = r"^composer_[a-z_]+$"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package execution or extraction")

    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "zipfile.ZipFile.extract", "zipfile.ZipFile.extractall"):
        monkeypatch.setattr(operation, forbidden)


def _library(version=_VERSION, ref=_REF):
    return {
        "name": _NAME, "type": "library", "version": version,
        "source": {"type": "git", "url": f"https://github.com/{_NAME}.git", "reference": ref},
        "dist": {"type": "zip", "url": f"https://api.github.com/repos/{_NAME}/zipball/{ref}",
                 "reference": ref, "shasum": ""},
        "require": {"example/codec": "^2.3"},
        "autoload": {"psr-4": {"Example\\Bridge\\": "src/"}},
    }


def _spec():
    return {key: value for key, value in _library().items() if key in {"name", "require", "autoload"}}


class _Stream(io.BytesIO):
    """Force the ZIP writer to use data descriptors."""

    def seek(self, *args):
        raise io.UnsupportedOperation


def _zip(*extra, spec=None, path=_SPEC, compression=zipfile.ZIP_DEFLATED, comment=b"", streamed=False):
    stream = _Stream() if streamed else io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression) as archive:
        archive.comment = comment
        if spec is None:
            spec = json.dumps(_spec())
        archive.writestr(path, spec)
        for name, body in extra:
            archive.writestr(name, body)
    return stream.getvalue()


def _files(tmp_path, *items):
    archives = tmp_path / "private-archives"
    archives.mkdir()
    packages = []
    for package, raw in items or [(_library(), _zip())]:
        digest = sha256(raw).hexdigest()
        (archives / (digest + ".zip")).write_bytes(raw)
        packages.append({"package": package, "sha256": digest})
    manifest = tmp_path / "private-index.json"
    manifest.write_bytes(json.dumps({"schema": 1, "packages": packages}).encode())
    return archives, manifest


def _reject(tmp_path, raw, *, package=None):
    with pytest.raises(ValueError, match=_ERROR):
        packages.Feed(*_files(tmp_path, (package or _library(), raw)), outside=())


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("streamed", [True, False])
def test_approved_releases_keep_exact_rows_and_digests(tmp_path, compression, streamed):
    original, updated = _library(), _library("v1.2.4", "b" * 40)
    stamp = zipfile.ZipInfo(_ROOT + "src/Bridge.php")
    stamp.extra = struct.pack("<HHBI", 0x5455, 5, 1, 1234)
    first = _zip((_ROOT, b""), (_ROOT + "src/", b""), (stamp, b"private-marker"),
                 comment=_REF.encode(), compression=compression, streamed=streamed)
    second = _zip(spec=json.dumps(dict(_spec(), type="library", version="1.2.4")),
                  path="example-bridge-bbbbbbb/composer.json")
    archives, manifest = _files(tmp_path, (original, first), (updated, second))
    feed = packages.Feed(archives, manifest, outside=(tmp_path / "project", tmp_path / "report"))
    assert feed.info == {"source": "packagist", "mode": "snapshot", "sha256": sha256(manifest.read_bytes()).hexdigest()}
    assert feed.digests == {(_NAME, _VERSION): sha256(first).hexdigest(), (_NAME, "1.2.4"): sha256(second).hexdigest()}
    assert feed.lookup(_NAME, _VERSION) == original
    assert feed.lookup(_NAME, "1.2.4") == updated
    feed.lookup(_NAME, _VERSION)["require"].clear()
    feed.digests.clear()
    feed.info.clear()
    feed.confirm()
    assert feed.lookup(_NAME, _VERSION) == original and feed.info["mode"] == "snapshot"
    assert len(feed.digests) == 2
    for name, version in ((_NAME, "v1.2.4"), (_NAME, "1.2.5"), (_NAME.upper(), _VERSION), ([], None)):
        with pytest.raises(ValueError, match="^composer_package_missing$"):
            feed.lookup(name, version)


@pytest.mark.parametrize("invalid", [
    b"not-json", b"\xff", b"[]", b'{"schema":1,"packages":[]}', b'{"schema":1,"schema":1,"packages":[]}',
    b'{"schema":1,"packages":[{"package":[],"sha256":"private-path"}]}', b"[" * 1500,
])
def test_malformed_snapshot(tmp_path, invalid):
    folder, path = _files(tmp_path)
    path.write_bytes(invalid)
    with pytest.raises(ValueError, match="^composer_invalid_manifest$"):
        packages.Feed(folder, path, outside=())


@pytest.mark.parametrize("change", ["schema", "limit", "empty", "alias", "duplicate_digest", "uppercase",
                                     "escaped", "duplicate_key", "entry_path", "root_path", "float", "bad_hash"])
def test_ambiguous_snapshot(tmp_path, change):
    folder, path = _files(tmp_path)
    data = json.loads(path.read_bytes())
    row, = data["packages"]
    if change == "schema":
        data["schema"] = True
    elif change == "limit":
        data["packages"] *= 257
    elif change == "empty":
        data["packages"] = []
    elif change == "alias":
        data["packages"].append({"package": _library("v1.2.3"), "sha256": "1" * 64})
    elif change == "duplicate_digest":
        data["packages"].append(dict(row, package=_library("1.2.4")))
    elif change == "uppercase":
        row["sha256"] = row["sha256"].upper()
    elif change == "escaped":
        row["package"]["description"] = "\ud800"
    elif change == "entry_path":
        row["path"] = "private-path"
    elif change == "root_path":
        data["location"] = "private-path"
    elif change == "float":
        row["package"]["description"] = float("nan")
    elif change == "bad_hash":
        row["sha256"] = "../private-path"
    raw = json.dumps(data).encode()
    if change == "duplicate_key":
        raw = raw.replace(b'"version":', b'"version":"0.9.9","version":')
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="^composer_invalid_manifest$"):
        packages.Feed(folder, path, outside=())


@pytest.mark.parametrize("change", ["both", "source", "dist", "link", "different", "empty", "alternate", "kind"])
def test_bound_origin_required(tmp_path, change):
    row = _library()
    if change in {"source", "dist"}:
        del row[change]
    elif change == "both":
        del row["source"], row["dist"]
    elif change == "link":
        row["source"]["url"] = "https://private.invalid/example/bridge"
    elif change == "different":
        row["dist"]["reference"] = "b" * 40
    elif change == "empty":
        row = _library(ref="0" * 40)
    elif change == "alternate":
        row["dist"]["url"] += "?mirror"
    else:
        row["source"]["type"] = "path"
    _reject(tmp_path, _zip(), package=row)


@pytest.mark.parametrize("field,value", [
    ("name", "Example/Bridge"), ("name", "example/other"), ("name", "example/../../app"),
    ("version", "1.2.4"), ("version", "1.02.3"), ("version", "1.2.3-rc"), ("version", True),
    ("type", "composer-plugin"), ("type", "project"), ("scripts", {"post-install-cmd": "private-cmd"}),
    ("abandoned", True), ("bin", ["vendor/tool"]), ("extra", {"branch-alias": {}}),
    ("require", {"php": "^8.2"}), ("require", {"ext-zip": "*"}), ("require", {"example/bridge": "*"}),
    ("require", {"Example/Codec": "*"}), ("require", {"example/codec": "dev-main"}),
    ("require-dev", {"example/ghost": "1.2.3"}), ("require", {"example/codec": "^2.4"}),
    ("replace", {"example/codec": "*"}), ("provide", {"example/codec": "*"}), ("conflict", {}),
    ("repositories", [{"type": "path", "url": "private-root"}]),
    ("notification-url", "https://private.invalid"), ("autoload", {"files": ["exec.php"]}),
    ("autoload", {"psr-4": {"Alias\\": "../outside"}}), ("autoload", {"psr-4": {"Example\\Bridge\\": "lib/"}}),
])
@pytest.mark.parametrize("side", ["archive", "release"])
def test_metadata_changes_never_transfer_to_approved_releases(tmp_path, field, value, side):
    package, spec = _library(), dict(_spec(), version=_VERSION)
    (package if side == "release" else spec)[field] = value
    _reject(tmp_path, _zip(spec=json.dumps(spec)), package=package)


@pytest.mark.parametrize("field,value", [
    ("autoload", {"psr-4": {"Example\\": ["../code"]}}), ("autoload", {"psr-4": {"": "src/"}}),
    ("autoload", {"classmap": ["src"]}), ("autoload-dev", {"files": ["file.php"]}),
    ("require", {"Example/api": "*"}), ("require", {"php": "*"}), ("scripts", {}),
])
def test_matching_unsupported_metadata_is_still_rejected(tmp_path, field, value):
    package, spec = _library(), _spec()
    package[field] = spec[field] = value
    _reject(tmp_path, _zip(spec=json.dumps(spec)), package=package)


@pytest.mark.parametrize("path", [
    "composer.json", "other/composer.json", "/codec/README", "../README", "C:/file.php",
    _ROOT + "src/../file.php", _ROOT + "CON.txt", _ROOT + "x:y", _ROOT + "file.", _ROOT + "d//file",
    _ROOT + ".git/config", _ROOT + "a\\b", _ROOT + "COMPOSER.json", _ROOT + "dir/composer.json",
    _ROOT + "composer.json/extra", _ROOT + "dir/" * 32 + "file", _ROOT + "a" * 129,
])
def test_single_safe_package_root(tmp_path, path):
    # ZipFile rewrites backslashes at creation time on Windows.
    raw = _zip((path.replace("\\", "/"), b"private"))
    _reject(tmp_path, raw.replace(path.replace("\\", "/").encode(), path.encode()))


@pytest.mark.parametrize("wrapper", ["example-bridge-bbbbbbb", "another-package-aaaaaaa",
                                     "example-bridge-aaaaaaab", "example-bridge-AAAAAAA"])
def test_wrapper_revision_cannot_contradict_approved_source(tmp_path, wrapper):
    _reject(tmp_path, _zip(path=wrapper + "/composer.json"))


@pytest.mark.parametrize("attr", [stat.S_IFLNK << 16, stat.S_IFBLK << 16, stat.S_IFDIR << 16,
                                   stat.FILE_ATTRIBUTE_REPARSE_POINT, stat.FILE_ATTRIBUTE_DIRECTORY])
def test_archive_special_files(tmp_path, attr):
    item = zipfile.ZipInfo(_ROOT + "alias")
    item.external_attr = attr
    _reject(tmp_path, _zip((item, b"private")))


@pytest.mark.parametrize("kind", ["truncated", "trailing", "header", "duplicate", "shadow", "alias",
                                  "sha", "crc", "prefix", "compression", "ratio", "json", "missing",
                                  "extra", "name", "unsupported", "descriptor", "count", "comment"])
def test_bounded_unambiguous_zip(tmp_path, kind):
    raw = _zip()
    if kind == "truncated":
        raw = raw[:-1]
    elif kind == "trailing":
        raw += b"extra"
    elif kind == "header":
        raw = raw.replace(_SPEC.encode(), _SPEC.upper().encode(), 1)
    elif kind == "duplicate":
        with pytest.warns(UserWarning):
            raw = _zip((_SPEC, b"duplicate"))
    elif kind == "shadow":
        raw = _zip((_ROOT + "src/file", b""), (_ROOT + "src", b"file"))
    elif kind == "alias":
        raw = _zip((_ROOT + "SRC/a", b""), (_ROOT + "src/b", b""))
    elif kind == "sha":
        raw = _zip(comment=b"1" * 40)
    elif kind == "crc":
        raw = _zip((_ROOT + "src/code.php", b"private-text"), compression=zipfile.ZIP_STORED)
        raw = raw.replace(b"private-text", b"altered-text")
    elif kind == "prefix":
        raw = b"extra" + raw
    elif kind == "compression":
        raw = _zip(compression=zipfile.ZIP_BZIP2)
    elif kind == "ratio":
        raw = _zip((_ROOT + "src/data", b"a" * 200_000))
    elif kind == "json":
        raw = _zip(spec=b'{"name":"private","name":"example/bridge"}')
    elif kind == "missing":
        raw = _zip(path=_ROOT + "composer.lock")
    elif kind == "extra":
        item = zipfile.ZipInfo(_ROOT + "src/data")
        item.extra = struct.pack("<HH", 0x7075, 0)
        raw = _zip((item, b"data"))
    elif kind == "name":
        raw = raw.replace(b"composer.json", b"composer\0json")
    elif kind == "unsupported":
        raw = raw[:6] + b"\x01" + raw[7:]
    elif kind == "descriptor":
        raw = _zip(streamed=True).replace(b"PK\x07\x08", b"bad!")
    elif kind == "count":
        raw = raw[:-14] + struct.pack("<HH", 4097, 4097) + raw[-10:]
    elif kind == "comment":
        raw = _zip(comment=b"private-marker")
    _reject(tmp_path, raw)


@pytest.mark.parametrize("scope", ["outside", "manifest", "extra", "wrong_hash", "missing", "relative", "dotdot"])
def test_external_inputs_are_exact_and_disjoint(tmp_path, scope):
    folder, manifest = _files(tmp_path)
    outside = ()
    if scope == "outside":
        outside = (tmp_path,)
    elif scope == "manifest":
        manifest = folder / "manifest.json"
        manifest.write_bytes(b"private-data")
    elif scope == "extra":
        (folder / "other-file").write_bytes(b"private-data")
    elif scope == "wrong_hash":
        next(folder.iterdir()).write_bytes(b"private-data")
    elif scope == "missing":
        folder = tmp_path / "empty"
        folder.mkdir()
    elif scope == "relative":
        manifest = Path("index.json")
    else:
        folder = folder / ".." / folder.name
    with pytest.raises(ValueError, match=_ERROR):
        packages.Feed(folder, manifest, outside=outside)


@pytest.mark.parametrize("kind,link", [("archive", True), ("manifest", True), ("folder", True),
                                       ("archive", False), ("manifest", False)])
def test_linked_inputs_are_not_read(tmp_path, monkeypatch, kind, link):
    folder, manifest = _files(tmp_path)
    target = {"archive": next(folder.iterdir()), "manifest": manifest, "folder": folder}[kind]
    original = Path.lstat

    def linked(candidate):
        info = original(candidate)
        if candidate != target:
            return info
        values = list(info)
        if link:
            values[stat.ST_MODE] = stat.S_IFLNK
        else:
            values[stat.ST_NLINK] = 2
        return os.stat_result(values)

    monkeypatch.setattr(Path, "lstat", linked)
    with pytest.raises(ValueError, match="^composer_unsafe_feed$"):
        packages.Feed(folder, manifest, outside=())


@pytest.mark.parametrize("item", ["manifest", "archive", "extra"])
def test_recheck_file_contents_even_after_restoring_mtime(tmp_path, item):
    folder, manifest = _files(tmp_path)
    feed = packages.Feed(folder, manifest, outside=())
    if item == "extra":
        (folder / "private-extra").mkdir()
    else:
        path = manifest if item == "manifest" else next(folder.iterdir())
        info = path.stat()
        path.write_bytes(b"x" + path.read_bytes()[1:])
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
    for check in (feed.confirm, lambda: feed.lookup(_NAME, _VERSION)):
        with pytest.raises(ValueError, match="^composer_feed_changed$"):
            check()


@pytest.mark.parametrize("limit", ["_MANIFEST", "_ARCHIVE", "_TOTAL", "_EXPANDED"])
def test_resource_limits(tmp_path, monkeypatch, limit):
    monkeypatch.setattr(packages, limit, 32)
    _reject(tmp_path, _zip())


@pytest.mark.parametrize("field,value", [
    ("authors", True), ("authors", [{"name": "Author", "email": "invalid"}]),
    ("authors", [{"name": "Author", "role": False}]), ("description", {}), ("time", False),
    ("homepage", "invalid"), ("keywords", ["test", None]), ("license", {}), ("support", "bad"),
    ("support", {"source": False}), ("suggest", False), ("suggest", {"example/app": {}}),
    ("funding", [True]), ("funding", [{"url": "https://example.org", "type": True}]), ("readme", []),
])
@pytest.mark.parametrize("source", ["approved", "zip"])
def test_optional_fields_have_a_checked_shape(tmp_path, field, value, source):
    package, spec = _library(), _spec()
    (package if source == "approved" else spec)[field] = value
    _reject(tmp_path, _zip(spec=json.dumps(spec)), package=package)


def test_common_library_metadata_does_not_change_the_selection(tmp_path):
    details = dict(description="Library", keywords=["codec"], license=["MIT"],
                   support={"issues": "https://github.com/example/bridge/issues"},
                   authors=[{"name": "Test", "email": "fixture@example.org"}],
                   homepage="https://example.org", funding=[{"type": "other", "url": "https://example.org/fund"}])
    package, raw = dict(_library(), **details), _zip(spec=json.dumps(dict(_spec(), **details)))
    feed = packages.Feed(*_files(tmp_path, (package, raw)), outside=())
    assert feed.lookup(_NAME, _VERSION) == package
