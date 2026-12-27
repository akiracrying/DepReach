"""Verify exact public approvals, inert pubspec metadata and immutable archive inputs."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile

import pytest

from scripts import pub_packages as packages
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_SPEC = b'name: codec\nversion: 1.2.3\nenvironment:\n  sdk: ^3.6.0\ndependencies:\n  core: ">=1.0.0 <2.0.0"\n'
_ERROR = "^pub_[a-z_]{1,60}$"


def _member(name, body=b"", *, mode=0o644, kind=tarfile.REGTYPE):
    item = tarfile.TarInfo(name)
    item.mode, item.type, item.size = mode, kind, len(body)
    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        item.linkname = "pubspec.yaml"
    return item, body


def _tar(*members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as stream:
        for item, body in members:
            stream.addfile(item, io.BytesIO(body))
    return buf.getvalue()


def _archive(spec=_SPEC, *members):
    return gzip.compress(_tar(_member("pubspec.yaml", spec), *members), mtime=0)


def _files(tmp_path, *releases):
    folder = tmp_path / "archives"
    folder.mkdir()
    rows = []
    for version, data in releases or [("1.2.3", _archive())]:
        digest = hashlib.sha256(data).hexdigest()
        (folder / (digest + ".tar.gz")).write_bytes(data)
        rows.append({"name": "codec", "version": version, "sha256": digest})
    manifest = tmp_path / "releases.json"
    manifest.write_text(json.dumps({"schema": 1, "registry": "https://pub.dev", "packages": rows}), encoding="ascii")
    return folder, manifest


def test_pin_all_release_bytes_and_return_fresh_metadata(tmp_path, monkeypatch):
    first = _archive(_SPEC, _member("lib/codec.dart", b"throw 'never run';"),
                     _member("lib/", mode=0o755, kind=tarfile.DIRTYPE), _member("lib/parts/helper.dart"))
    second = _archive(_SPEC.replace(b"1.2.3", b"1.2.4"))
    cache, manifest = _files(tmp_path, ("1.2.3", first), ("1.2.4", second))
    before = sorted(cache.iterdir())
    for name in ("extract", "extractall", "extractfile"):
        monkeypatch.setattr(tarfile.TarFile, name, lambda *_: pytest.fail("unexpected extraction"))
    feed = packages.Feed(cache, manifest, outside=(tmp_path / "output",))
    feed.info.clear()
    feed.digests.clear()
    feed.lookup("codec", "1.2.3")["dependencies"].clear()
    assert feed.info == {"source": "pub.dev", "mode": "snapshot",
                         "sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}
    for version, raw in (("1.2.3", first), ("1.2.4", second)):
        digest = hashlib.sha256(raw).hexdigest()
        assert feed.digests["codec", version] == digest
        assert feed.lookup("codec", version) == {"name": "codec", "version": version, "sdk": "^3.6.0",
                                                 "sha256": digest, "dependencies": {"core": ">=1.0.0 <2.0.0"}}
    for key in (("other", "1.2.3"), ("Codec", "1.2.4"), ("codec", "1.2.5"), ([], "1.2.3")):
        with pytest.raises(ValueError, match="^pub_package_missing$"):
            feed.lookup(*key)
    feed.confirm()
    assert set(tmp_path.iterdir()) == {cache, manifest} and sorted(cache.iterdir()) == before


@pytest.mark.parametrize("version, requirement, matches", [
    ("1.2.3", "1.2.3", True), ("1.2.4", "1.2.3", False),
    ("1.2.3", "^1.2.3", True), ("1.2.2", "^1.2.3", False),
    ("1.99.99", "^1.2.3", True), ("2.0.0", "^1.2.3", False),
    ("0.1.0", "^0.0.1", False), ("0.0.2", "^0.0.1", True),
    ("0.2.8", "^0.2.3", True), ("0.3.0", "^0.2.3", False),
    ("3.6.0", ">=3.6.0 <4.0.0", True), ("4.0.0", ">=3.6.0 <4.0.0", False),
    ("999999999.0.0", "^999999999.0.0", True),
])
def test_stable_pub_constraints(version, requirement, matches):
    assert packages.validate_requirement(requirement) is None
    assert packages.satisfies(version, requirement) is matches


@pytest.mark.parametrize("value", ["", "any", "1", "1.0", "01.2.3", "0.00.1", "1.0.0-beta", "1.0.0+build",
                                   "1.0.0 ", "v1.0.0", "^ 1.0.0", ">=1.0.0", ">=1.0.0 <1.0.0",
                                   ">=2.0.0 <1.0.0", "^1.2.3 || ^2.0.0", ">=1.0.0\t<2.0.0",
                                   "^1000000000.1.0", "1.2.\u0663", 1, None, False, [], {}])
def test_unsupported_requirements_are_not_treated_as_any(value):
    assert not packages.valid_version(value)
    with pytest.raises(ValueError, match="^pub_invalid_requirement$"):
        packages.satisfies("1.0.0", value)
    with pytest.raises(ValueError, match="^pub_invalid_requirement$"):
        packages.satisfies(value, "^1.0.0")


@pytest.mark.parametrize("name", ["", "CON", "con", "aux", "lpt9", "null", "true", "yes", "on", "no", "off",
                                  "9demo", "a.b", "Name", "codec-x", "../codec", "codec/extra", "package$",
                                  "a" * 257, "private\n", "a\u0301", None, True, 2, {}])
def test_reject_ambiguous_names(name):
    assert not packages.valid_name(name)


def test_root_has_optional_version_and_never_projects_inert_fields():
    raw = b"name: app\nenvironment: {sdk: '^3.6.0'}\npublish_to: none\ndescription: \"private \\u03c0\"\n"
    assert packages.parse_manifest(raw, root=True) == {"name": "app", "version": "0.0.0",
                                                        "sdk": "^3.6.0", "dependencies": {}}
    with pytest.raises(ValueError, match="^pub_invalid_package$"):
        packages.parse_manifest(raw, root=False)
    assert packages.parse_manifest(_SPEC.replace(b"\n", b"\r\n"), root=True) == packages.parse_manifest(
        _SPEC + b"repository: https://example.invalid\n", root=False)


@pytest.mark.parametrize("extra", [
    b"dev_dependencies: {}\n", b"dependency_overrides: {}\n", b"executables: {demo: main}\n", b"resolution: workspace\n",
    b"workspace: [a]\n", b"hooks: {}\n", b"flutter: {}\n", b"publish_to: none\n", b"name: same\n", b"  'core': ^1.0.2\n",
    b"  another: {path: /private}\n", b"  another: {git: private}\n", b"  another: {sdk: flutter}\n",
    b"  another: any\n", b"  another: \n", b"  another: null\n", b"  self: ^1.0.1\n  codec: ^1.2.3\n",
    b"  <<: {core: ^9.9.9}\n", b"  other: !!str 1.0.0\n", b"  other: &a 1.0.0\n  next: *a\n", b"  other: |\n    1.0.0\n",
    b"description: false\n", b"description: 0.1\n", b"description: [x]\n", b"description: !private data\n",
    b"---\nname: other\n", b"\xff\n", b"  more: [[[bad]]]\n", b"  date: 2020-01-01\n",
])
def test_unmodeled_ambiguous_or_executable_manifest_is_rejected(extra):
    with pytest.raises(ValueError, match="^pub_invalid_package$"):
        packages.parse_manifest(_SPEC + extra, root=False)


@pytest.mark.parametrize("raw", [
    _SPEC.replace(b"version: 1.2.3", b""), _SPEC.replace(b"1.2.3", b"01.2.3"),
    _SPEC.replace(b"environment:", b"environment:\n  flutter: ^3.0.0"),
    _SPEC.replace(b"sdk: ^3.6.0", b"sdk: 3"), _SPEC.replace(b"sdk: ^3.6.0", b"sdk: true"),
    _SPEC.replace(b"^3.6.0", b"any"), _SPEC.replace(b"codec", b"true"), b"", None, b"{" * 1000,
    b"%YAML 1.1\n---\n" + _SPEC, b"%TAG ! !private\n---\n" + _SPEC,
    _SPEC.replace(b"core", b'"\\u0063ore"'), _SPEC.replace(b"1.2.3", b'"1.2.\\u0033"'),
    _SPEC + b"#" * (128 * 1024), _SPEC + b"".join(f"  c{i}: ^1.0.0\n".encode() for i in range(128)),
])
def test_archive_pubspec_must_bind_the_exact_scope(raw):
    with pytest.raises(ValueError, match="^pub_invalid_package$"):
        packages.parse_manifest(raw, root=False)


@pytest.mark.parametrize("names", [
    ["../secret"], ["/root"], ["./lib/x"], ["lib/../secret"], ["lib//x"], ["sub/."], ["dir./a"],
    [r"lib\code.dart"], ["Z:relative"], ["lib/CON.txt"], [".git/index"], ["bin/main.dart"], [".dart_tool/file"],
    ["Hook/build.dart"], ["build.dart"], ["hooks/main.dart"], ["pubspec_overrides.yaml"],
    ["tool/codec.exe"], ["lib/libcodec.so"],
    ["pubspec.yaml"], ["Pubspec.yaml"], ["pubspec.yaml/child"], ["lib/a", "lib/a"], ["lib/a", "lib/A"],
    ["lib/a", "Lib/b"], ["lib", "lib/c"], ["lib/c", "lib"], ["a/" * 24 + "x"],
])
def test_paths_must_have_one_portable_interpretation(tmp_path, names):
    raw = _archive(_SPEC, *[_member(name) for name in names])
    with pytest.raises(ValueError, match="^pub_invalid_package$"):
        packages.Feed(*_files(tmp_path, ("1.2.3", raw)), outside=())
    assert not (tmp_path / "secret").exists()


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE,
                                  tarfile.BLKTYPE, tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME,
                                  tarfile.GNUTYPE_SPARSE, tarfile.CONTTYPE])
def test_only_regular_members_and_plain_directories_are_supported(tmp_path, kind):
    raw = _archive(_SPEC, _member("other", kind=kind))
    with pytest.raises(ValueError, match="^pub_invalid_package$"):
        packages.Feed(*_files(tmp_path, ("1.2.3", raw)), outside=())


@pytest.mark.parametrize("case", ["missing", "subfolder", "trailing", "second", "corrupt", "truncated",
                                  "unknown", "bad_tar", "one_marker", "tail", "padding", "executable",
                                  "setuid", "directory", "duplicate_directory", "prefix"])
def test_all_archive_boundaries_are_checked(tmp_path, case):
    raw = _tar(_member("pubspec.yaml", _SPEC))
    if case == "missing":
        raw = _tar(_member("readme"))
    elif case == "subfolder":
        raw = _tar(_member("pkg/pubspec.yaml", _SPEC))
    elif case == "bad_tar":
        raw = b"!" + raw[1:]
    elif case == "one_marker":
        raw = raw[:1536]
    elif case == "tail":
        raw = raw[:-1] + b"!"
    elif case == "padding":
        raw = raw[:1023] + b"!" + raw[1024:]
    elif case == "executable":
        raw = _tar(_member("pubspec.yaml", _SPEC), _member("lib/x", mode=0o755))
    elif case == "setuid":
        raw = _tar(_member("pubspec.yaml", _SPEC, mode=0o4644))
    elif case == "directory":
        raw = _tar(_member("pubspec.yaml", _SPEC), _member("dir/", b"data", kind=tarfile.DIRTYPE))
    elif case == "duplicate_directory":
        raw = _tar(_member("pubspec.yaml", _SPEC), *[_member("dir/", kind=tarfile.DIRTYPE)] * 2)
    elif case == "prefix":
        raw = _tar(_member("pubspec.yaml", _SPEC), _member("lib/", kind=tarfile.DIRTYPE), _member("lib"))
    data = gzip.compress(raw, mtime=0)
    if case == "trailing":
        data += b"private-data"
    elif case == "second":
        data += gzip.compress(b"")
    elif case == "truncated":
        data = data[:-1]
    elif case == "corrupt":
        data = data[:-8] + b"\x01" * 8
    elif case == "unknown":
        data = b"private-data"
    with pytest.raises(ValueError, match="^pub_invalid_package$"):
        packages.Feed(*_files(tmp_path, ("1.2.3", data)), outside=())


@pytest.mark.parametrize("case", ["schema", "schema_bool", "missing", "registry", "extra", "package_field",
                                  "name", "version", "digest", "duplicate", "reused", "oversize", "ambiguous"])
def test_approval_shape_and_canonical_release_keys(tmp_path, case):
    folder, path = _files(tmp_path)
    data = json.loads(path.read_bytes())
    entry, = data["packages"]
    if case == "schema":
        data["schema"] = 2
    elif case == "schema_bool":
        data["schema"] = True
    elif case == "missing":
        data["packages"] = []
    elif case == "registry":
        data["registry"] = "https://private.invalid"
    elif case == "extra":
        data["extra"] = True
    elif case == "package_field":
        entry["url"] = "https://pub.dev"
    elif case == "name":
        entry["name"] = "CoDeC"
    elif case == "version":
        entry["version"] = "1.2"
    elif case == "digest":
        entry["sha256"] = entry["sha256"].upper()
    elif case == "duplicate":
        data["packages"].append(dict(entry, sha256="0" * 64))
    elif case == "reused":
        data["packages"].append(dict(entry, version="1.2.4"))
    elif case == "oversize":
        data["packages"] = [dict(entry, version=f"1.0.{i}", sha256=f"{i:064x}") for i in range(257)]
    raw = json.dumps(data).encode()
    if case == "ambiguous":
        raw = b'{"schema":1,' + raw[1:]
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="^pub_invalid_manifest$"):
        packages.Feed(folder, path, outside=())


@pytest.mark.parametrize("case", ["manifest", "extra", "nested", "empty", "wrong_hash", "unused_mismatch",
                                  "relative", "dotdot", "overlap", "nested_output", "missing"])
def test_protected_feed_excludes_unknown_or_overlapping_inputs(tmp_path, case):
    entries = [("1.2.3", _archive())]
    if case == "unused_mismatch":
        entries.append(("1.2.4", _archive(_SPEC.replace(b"1.2.3", b"2.2.4"))))
    folder, path = _files(tmp_path, *entries)
    outside = ()
    if case == "manifest":
        new = folder / "releases.json"
        new.write_bytes(path.read_bytes())
        path = new
    elif case == "extra":
        (folder / "other.tar.gz").write_bytes(b"private-data")
    elif case == "nested":
        (folder / "private").mkdir()
    elif case == "empty":
        next(folder.iterdir()).write_bytes(b"")
    elif case == "wrong_hash":
        next(folder.iterdir()).write_bytes(b"private-data")
    elif case == "relative":
        path = Path(path.name)
    elif case == "dotdot":
        folder = folder / ".." / folder.name
    elif case == "overlap":
        outside = (tmp_path,)
    elif case == "nested_output":
        outside = (folder / "report",)
    elif case == "missing":
        folder = tmp_path / "empty"
        folder.mkdir()
    with pytest.raises(ValueError, match=_ERROR):
        packages.Feed(folder, path, outside=outside)


@pytest.mark.parametrize("case", ["manifest", "archive", "extra"])
def test_revalidate_inputs_before_accepting_a_change(tmp_path, case):
    folder, path = _files(tmp_path)
    feed = packages.Feed(folder, path, outside=())
    if case == "extra":
        (folder / "extra").mkdir()
    else:
        target = path if case == "manifest" else next(folder.iterdir())
        info = target.stat()
        target.write_bytes(b"x" + target.read_bytes()[1:])
        os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    for operation in (feed.confirm, lambda: feed.lookup("codec", "1.2.3")):
        with pytest.raises(ValueError, match="^pub_feed_changed$"):
            operation()


@pytest.mark.parametrize("kind,link", [("archive", True), ("manifest", True), ("folder", True),
                                       ("archive", False), ("manifest", False)])
def test_refuse_linked_files_and_directories(tmp_path, monkeypatch, kind, link):
    folder, path = _files(tmp_path)
    target = {"archive": next(folder.iterdir()), "manifest": path, "folder": folder}[kind]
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
    with pytest.raises(ValueError, match="^pub_unsafe_feed$"):
        packages.Feed(folder, path, outside=())


@pytest.mark.parametrize("metric", ["_ARCHIVE", "_EXPANDED", "_TOTAL", "_METADATA", "_FILES"])
def test_exact_limits_then_one_over(tmp_path, monkeypatch, metric):
    a = _archive()
    b = _archive(_SPEC.replace(b"1.2.3", b"1.2.4"))
    files = _files(tmp_path, ("1.2.3", a), ("1.2.4", b))
    size = len(gzip.decompress(a))
    limits = {"_ARCHIVE": max(len(a), len(b)), "_EXPANDED": size, "_TOTAL": 2 * size,
              "_METADATA": 2 * len(_SPEC), "_FILES": 1}
    monkeypatch.setattr(packages, metric, limits[metric])
    packages.Feed(*files, outside=()).confirm()
    monkeypatch.setattr(packages, metric, limits[metric] - 1)
    with pytest.raises(ValueError, match="^pub_package_limit$"):
        packages.Feed(*files, outside=())
