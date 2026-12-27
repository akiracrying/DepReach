"""Verify the Yarn release set, including unused archives and changed external evidence."""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile

import pytest

from scripts import yarn_packages as packages
from tests.test_fleet import offline


pytestmark = pytest.mark.usefixtures("offline")
_SPEC = {"name": "codec", "version": "1.2.3", "dependencies": {"core": "~1.0.1"}}
_REGISTRY = "https://registry.npmjs.org"
_ENTRY = "package/package.json"


def _dump(data):
    return json.dumps(data).encode()


def _member(name, body=b"", *, kind=tarfile.REGTYPE, mode=0o644):
    item = tarfile.TarInfo(name)
    item.type, item.mode, item.size = kind, mode, len(body)
    if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
        item.linkname = _ENTRY
    return item, body


def _tar(*members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as stream:
        for item, body in members:
            stream.addfile(item, io.BytesIO(body))
    return buf.getvalue()


def _archive(*members, spec=_SPEC):
    return gzip.compress(_tar(_member(_ENTRY, _dump(spec)), *members), mtime=0)


def _files(tmp_path, *releases):
    folder = tmp_path / "archives"
    folder.mkdir()
    rows = []
    for version, data in releases or [("1.2.3", _archive())]:
        digest = hashlib.sha256(data).hexdigest()
        (folder / (digest + ".tgz")).write_bytes(data)
        rows.append({"name": "codec", "version": version, "sha256": digest})
    manifest = tmp_path / "releases.json"
    manifest.write_bytes(_dump({"format": "depreach.yarn.releases", "schema_version": 1,
                                "registry": _REGISTRY, "releases": rows}))
    return folder, manifest


def test_bind_archive_bytes_and_release_identity_without_extracting(tmp_path, monkeypatch):
    metadata = dict(_SPEC, description="π", repository={"type": "git", "url": "private"},
                    scripts={"test": "never run", "build": "never run"}, main="lib/codec.js",
                    devDependencies={"@author/fixture": "latest"}, exports={".": "./lib/codec.js"})
    first = _archive(_member("package/lib/codec.js", b"throw new Error('inert');"),
                     _member("package/lib/", kind=tarfile.DIRTYPE), _member("package/README.md"), spec=metadata)
    second = _archive(spec=dict(_SPEC, version="1.2.4"))
    releases = [("1.2.3", first), ("1.2.4", second)]
    cache, manifest = _files(tmp_path, *releases)
    before = sorted(cache.iterdir())
    for name in ("extract", "extractall", "extractfile"):
        monkeypatch.setattr(tarfile.TarFile, name, lambda *_: pytest.fail("unexpected extraction"))
    feed = packages.Feed(cache, manifest, outside=(tmp_path / "output",))
    feed.info.clear()
    feed.digests.clear()
    feed.lookup("codec", "1.2.3")["dependencies"].clear()
    assert feed.info == {"source": "npm", "mode": "snapshot", "sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}
    for version, raw in releases:
        digest = hashlib.sha256(raw).hexdigest()
        assert feed.digests["codec", version] == digest
        assert feed.lookup("codec", version) == {
            **_SPEC, "version": version, "sha256": digest,
            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode(),
            "shasum": hashlib.sha1(raw, usedforsecurity=False).hexdigest(),
        }
    for key in (("other", "1.2.3"), ("Codec", "1.2.4"), ("codec", "1.2.5"), ([], "1.2.3")):
        with pytest.raises(ValueError, match="^yarn_package_missing$"):
            feed.lookup(*key)
    feed.confirm()
    assert set(tmp_path.iterdir()) == {cache, manifest} and sorted(cache.iterdir()) == before


@pytest.mark.parametrize("root", [False, True])
@pytest.mark.parametrize("field", [{"repository": "github:"}, {"repository": {"url": "github:"}},
                                   {"homepage": "http://["}, {"homepage": "https://%zz@a"},
                                   {"repository": {"url": None}}, {"homepage": False}])
def test_refuse_metadata_that_can_break_offline_normalization(root, field):
    good = dict(_SPEC, homepage="https://example.org/demo#readme", repository="git+https://example.org/a/b.git")
    assert packages.parse_manifest(_dump(good), root=root) == _SPEC
    with pytest.raises(ValueError):
        packages.parse_manifest(_dump({**good, **field}), root=root)


def test_keep_project_and_archive_scopes_separate():
    root = _dump(dict(_SPEC, private=True, packageManager="yarn@1.22.22", scripts={"test": "inert"}))
    assert packages.parse_manifest(root, root=True) == _SPEC
    leaf = {"name": "core", "version": "1.0.2"}
    assert packages.parse_manifest(_dump(leaf), root=False) == dict(leaf, dependencies={})
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.parse_manifest(root, root=False)
    for data in (leaf, dict(_SPEC, dependencies={}), dict(_SPEC, devDependencies={}),
                 dict(_SPEC, packageManager="yarn@4"), dict(_SPEC, private=1)):
        with pytest.raises(ValueError, match="^yarn_unsupported_manifest$"):
            packages.parse_manifest(_dump(data), root=True)


@pytest.mark.parametrize("base", ["0.0.0", "0.0.1", "1.2.3", "999999.999999.999999"])
def test_accept_only_complete_numeric_constraints(base):
    assert packages.valid_version(base)
    assert packages.valid_name("a" + "-1" * 31)
    for prefix in ("", "^", "~"):
        assert packages.valid_range(prefix + base)
        spec = dict(_SPEC, dependencies={"core": prefix + base})
        assert packages.parse_manifest(_dump(spec), root=True) == spec


@pytest.mark.parametrize("value", ["", "^", "1", "1.0", "01.2.3", "0.00.1", "1.0.0-beta", "1.0.0+build",
                                   "1.0.0 ", "v1.0.0", "^ 1.0.0", ">=1.0.0", "1.x", "npm:codec@1.2.3",
                                   "^1.2.3 || ^2.0.0", "~^1.0.0", "^1000000.1.0", "1.2.\u0663", 1, None, False, [], {}])
def test_unmodeled_specs_cannot_widen_constraints(value):
    assert not packages.valid_range(value) and not packages.valid_version(value)
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.parse_manifest(_dump(dict(_SPEC, dependencies={"core": value})), root=False)


@pytest.mark.parametrize("name", ["", "CON", "con", "aux", "lpt9", "constructor", "prototype", "__proto__",
                                  "true", "false", "9demo", "a.b", "Name", "codec_x", "../codec", "codec/extra",
                                  "@scope/package", "package$", "a" * 64, "private\n", "a\u0301", None, True, 2, {}])
def test_reject_ambiguous_names(name):
    assert not packages.valid_name(name)
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.parse_manifest(_dump(dict(_SPEC, name=name)), root=False)


@pytest.mark.parametrize("field", [
    "workspaces", "resolutions", "engines", "devEngines", "libc", "cpu", "os", "optionalDependencies",
    "peerDependencies", "peerDependenciesMeta", "bundleDependencies", "bundledDependencies", "overrides",
    "bin", "binary", "directories", "gypfile", "installConfig", "dependenciesMeta", "conditions", "pnpm",
    "acceptDependencies", "packageManager", "_resolved", "_integrity", "unmodeled",
])
def test_unknown_or_install_affecting_metadata_cannot_silently_disappear(field):
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.parse_manifest(_dump({**_SPEC, field: {}}), root=False)


@pytest.mark.parametrize("change", [
    {"scripts": {"install": "never"}}, {"scripts": {"postinstall": "never"}}, {"scripts": {"prepare": "never"}},
    {"scripts": {"test": False}}, {"devDependencies": []}, {"devDependencies": {"name": {"link": "url"}}},
    {"dependencies": {"codec": "1.2.3"}}, {"dependencies": {"alias": "file:relative"}}, {"dependencies": []},
    {"dependencies": {f"demo{i}": "1.0.0" for i in range(129)}}, {"private": True}, {"name": None},
    {"version": "v1.0.0"}, {"author": {"__proto__": {}}}, {"exports": [{"constructor": {}}]},
    {"description": "\0"}, {"description": "\ud800"}, {"description": True}, {"keywords": [float("inf")]},
])
def test_metadata_cannot_add_hooks_or_confuse_the_projection(change):
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.parse_manifest(_dump({**_SPEC, **change}), root=False)


@pytest.mark.parametrize("raw", [
    None, b"", b"null", b"\xff", b"{" * 1000, b"\xef\xbb\xbf" + _dump(_SPEC),
    b'{"name":"codec",' + _dump(_SPEC)[1:], b'{"version":"1.0.0"}',
    _dump(_SPEC) + b" " * (128 * 1024), _dump(_SPEC) + b"{}",
    _dump(dict(_SPEC, keywords=[0] * 4097)), _dump(dict(_SPEC, keywords="deep")).replace(
        b'"deep"', b"[" * 16 + b"null" + b"]" * 16),
    _dump(_SPEC).replace(b'"core":', b'"core":"1.0.1","co\\u0072e":'),
])
def test_malformed_or_ambiguous_metadata_is_redacted(raw):
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.parse_manifest(raw, root=False)


@pytest.mark.parametrize("names", [
    ["../secret"], ["/root"], ["./lib/x"], ["lib/../secret"], ["lib//x"], ["sub/."], ["dir./a"],
    [r"lib\code.js"], ["Z:relative"], ["lib/CON.txt"], [".git/index"], ["node_modules/demo/index.js"],
    ["sub/.NPMRC"], [".yarnrc.yml"], [".yarn-metadata.json"], [".yarn-tarball.tgz"], [".pnp.cjs"],
    ["pnpm-lock.yaml"], ["package-lock.json"], ["npm-shrinkwrap.json"], ["yarn.lock"], ["binding.gyp"],
    ["tool/codec.exe"], ["lib/libcodec.so"], ["binding.node"], ["package.json"], ["lib/package.json"],
    ["Package.json"], ["package.json/child"], ["lib/a", "lib/a"], ["lib/a", "lib/A"],
    ["lib/a", "Lib/b"], ["lib", "lib/c"], ["lib/c", "lib"], ["a/" * 32 + "x"],
])
def test_paths_must_have_one_portable_interpretation(tmp_path, names):
    raw = _archive(*[_member("package/" + name) for name in names])
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.Feed(*_files(tmp_path, ("1.2.3", raw)), outside=())
    assert not (tmp_path / "secret").exists()


@pytest.mark.parametrize("kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE,
                                  tarfile.BLKTYPE, tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME,
                                  tarfile.GNUTYPE_SPARSE, tarfile.CONTTYPE])
def test_only_regular_members_and_plain_directories_are_supported(tmp_path, kind):
    raw = _archive(_member("package/other", kind=kind))
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.Feed(*_files(tmp_path, ("1.2.3", raw)), outside=())


@pytest.mark.parametrize("mode,size", [(b"000644 \0", b" "), (b"000644\0 ", b"\0 ")])
def test_ustar_octal_terminators_used_by_node_writers(tmp_path, mode, size):
    raw = bytearray(_tar(_member(_ENTRY, _dump(_SPEC))))
    raw[100:108] = mode
    raw[124:136] = format(len(_dump(_SPEC)), "o").rjust(12 - len(size), "0").encode() + size
    raw[148:156] = b" " * 8
    raw[148:156] = f"{sum(raw[:512]):06o}".encode() + mode[-2:]
    packages.Feed(*_files(tmp_path, ("1.2.3", gzip.compress(raw, mtime=0))), outside=()).confirm()


@pytest.mark.parametrize("case", ["missing", "subfolder", "trailing", "second", "corrupt", "truncated",
                                  "unknown", "bad_tar", "one_marker", "tail", "padding", "executable",
                                  "setuid", "directory", "duplicate_directory", "prefix", "outside",
                                  "native_magic", "hidden_name", "hidden_size", "hidden_link"])
def test_all_archive_boundaries_are_checked(tmp_path, case):
    spec = _member(_ENTRY, _dump(_SPEC))
    raw = _tar(spec)
    if case == "missing":
        raw = _tar(_member("package/README"))
    elif case == "subfolder":
        raw = _tar(_member("pkg/package.json", _dump(_SPEC)))
    elif case == "bad_tar":
        raw = b"!" + raw[1:]
    elif case == "one_marker":
        raw = raw[:1536]
    elif case == "tail":
        raw = raw[:-1] + b"!"
    elif case == "padding":
        raw = raw[:1023] + b"!" + raw[1024:]
    elif case == "executable":
        raw = _tar(spec, _member("package/lib/x", mode=0o755))
    elif case == "setuid":
        raw = _tar(_member(_ENTRY, _dump(_SPEC), mode=0o4644))
    elif case == "directory":
        raw = _tar(spec, _member("package/dir/", b"data", kind=tarfile.DIRTYPE))
    elif case == "duplicate_directory":
        raw = _tar(spec, *[_member("package/dir/", kind=tarfile.DIRTYPE)] * 2)
    elif case == "prefix":
        raw = _tar(spec, _member("package/lib/", kind=tarfile.DIRTYPE), _member("package/lib"))
    elif case == "outside":
        raw = _tar(spec, _member("other/README"))
    elif case == "native_magic":
        raw = _tar(spec, _member("package/local.js", b"\x7fELF"))
    elif case.startswith("hidden_"):
        raw = bytearray(raw)
        raw[{"hidden_name": 99, "hidden_size": 134, "hidden_link": 212}[case]] = 1
        raw[148:156] = b" " * 8
        raw[148:156] = f"{sum(raw[:512]):06o}".encode() + b"\0 "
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
    with pytest.raises(ValueError, match="^yarn_invalid_package$"):
        packages.Feed(*_files(tmp_path, ("1.2.3", data)), outside=())


@pytest.mark.parametrize("case", ["schema", "schema_bool", "format", "missing", "registry", "extra", "package_field",
                                  "name", "version", "digest", "duplicate", "reused", "oversize", "ambiguous"])
def test_approval_shape_and_canonical_release_keys(tmp_path, case):
    folder, path = _files(tmp_path)
    data = json.loads(path.read_bytes())
    entry, = data["releases"]
    if case == "schema":
        data["schema_version"] = 2
    elif case == "schema_bool":
        data["schema_version"] = True
    elif case == "format":
        data["format"] = "depreach.npm.releases"
    elif case == "missing":
        data["releases"] = []
    elif case == "registry":
        data["registry"] = "https://private.invalid"
    elif case == "extra":
        data["extra"] = True
    elif case == "package_field":
        entry["url"] = _REGISTRY
    elif case == "name":
        entry["name"] = "CoDeC"
    elif case == "version":
        entry["version"] = "1.2"
    elif case == "digest":
        entry["sha256"] = entry["sha256"].upper()
    elif case == "duplicate":
        data["releases"].append(dict(entry, sha256="0" * 64))
    elif case == "reused":
        data["releases"].append(dict(entry, version="1.2.4"))
    elif case == "oversize":
        data["releases"] = [dict(entry, version=f"1.0.{i}", sha256=f"{i:064x}") for i in range(130)]
    raw = _dump(data)
    if case == "ambiguous":
        raw = b'{"schema_version":1,' + raw[1:]
    path.write_bytes(raw)
    with pytest.raises(ValueError, match="^yarn_invalid_manifest$"):
        packages.Feed(folder, path, outside=())


@pytest.mark.parametrize("case,reason", [
    ("manifest", "unsafe_feed"), ("extra", "unsafe_feed"), ("nested", "unsafe_feed"),
    ("empty", "package_limit"), ("wrong_hash", "package_hash_mismatch"), ("unused_mismatch", "release_mismatch"),
    ("relative", "unsafe_feed"), ("dotdot", "unsafe_feed"), ("overlap", "unsafe_feed"),
    ("nested_output", "unsafe_feed"), ("missing", "package_missing"),
])
def test_protected_feed_excludes_unknown_or_overlapping_inputs(tmp_path, case, reason):
    entries = [("1.2.3", _archive())]
    if case == "unused_mismatch":
        entries.append(("1.2.4", _archive(spec=dict(_SPEC, version="2.2.4"))))
    folder, path = _files(tmp_path, *entries)
    outside = ()
    if case == "manifest":
        new = folder / "releases.json"
        new.write_bytes(path.read_bytes())
        path = new
    elif case == "extra":
        (folder / "other.tgz").write_bytes(b"private-data")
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
    with pytest.raises(ValueError, match=f"^yarn_{reason}$"):
        packages.Feed(folder, path, outside=outside)


@pytest.mark.parametrize("case", ["manifest", "archive", "extra", "replacement", "sibling"])
def test_revalidate_inputs_before_accepting_a_change(tmp_path, case):
    folder, path = _files(tmp_path, ("1.2.3", _archive()), ("1.2.4", _archive(spec=dict(_SPEC, version="1.2.4"))))
    feed = packages.Feed(folder, path, outside=())
    target = folder / (feed.digests["codec", "1.2.3"] + ".tgz")
    if case == "extra":
        (folder / "extra").mkdir()
    elif case == "replacement":
        original = tmp_path / "original.tgz"
        target.rename(original)
        target.write_bytes(original.read_bytes())
    else:
        if case == "manifest":
            target = path
        elif case == "sibling":
            target = folder / (feed.digests["codec", "1.2.4"] + ".tgz")
        info = target.stat()
        target.write_bytes(b"x" + target.read_bytes()[1:])
        os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    with pytest.raises(ValueError, match="^yarn_feed_changed$"):
        feed.confirm()
    if case != "sibling":
        with pytest.raises(ValueError, match="^yarn_feed_changed$"):
            feed.lookup("codec", "1.2.3")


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
    with pytest.raises(ValueError, match="^yarn_unsafe_feed$"):
        packages.Feed(folder, path, outside=())


@pytest.mark.parametrize("metric", ["_ARCHIVE", "_EXPANDED", "_TOTAL", "_METADATA", "_FILES", "_PACKAGE_JSON"])
def test_exact_limits_then_one_over(tmp_path, monkeypatch, metric):
    a = _archive()
    b = _archive(spec=dict(_SPEC, version="1.2.4"))
    files = _files(tmp_path, ("1.2.3", a), ("1.2.4", b))
    size = len(gzip.decompress(a))
    limits = {"_ARCHIVE": max(len(a), len(b)), "_EXPANDED": size, "_TOTAL": 2 * size,
              "_METADATA": 2 * len(_dump(_SPEC)), "_FILES": 1, "_PACKAGE_JSON": len(_dump(_SPEC))}
    monkeypatch.setattr(packages, metric, limits[metric])
    packages.Feed(*files, outside=()).confirm()
    monkeypatch.setattr(packages, metric, limits[metric] - 1)
    with pytest.raises(ValueError, match="^yarn_package_limit$"):
        packages.Feed(*files, outside=())
