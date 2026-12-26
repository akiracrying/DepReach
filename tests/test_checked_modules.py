"""Synthetic tarballs only. No package manager, registry or project code."""
import base64
import gzip
import hashlib
import io
import json
import os
import stat
import tarfile
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from scripts import checked_modules as modules
from scripts.npm_sources import _archive


@pytest.fixture(autouse=True)
def forbid_execution_and_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or project execution in module staging tests")

    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr(requests.Session, "request", forbidden)


def _json(obj):
    return json.dumps(obj).encode()


def _tgz(members):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, data in members:
            item = tarfile.TarInfo(path)
            if isinstance(data, tuple):
                item.type, item.linkname = data
                data = b""
            item.mode = 0o777
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
    return gzip.compress(stream.getvalue(), mtime=0)


def _package(cache, name, version, *, metadata=None, members=(), raw=None, **fields):
    if raw is None:
        info = {"name": name, "version": version, **fields, **(metadata or {})}
        raw = _tgz([("package/package.json", _json(info)), ("package/index.js", b"// synthetic fixture"),
                    *members])
    url = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
    purl = f"pkg:npm/{name.replace('@', '%40')}@{version}"
    key = hashlib.sha256(_json([purl, url, integrity])).hexdigest()
    path = cache / f"{key}.tgz"
    path.write_bytes(raw)
    return {"version": version, "resolved": url, "integrity": integrity, **fields}, path


def _lock(manifest, entries):
    return {"lockfileVersion": 3, "packages": {"": deepcopy(manifest), **entries}}


class Fixture:
    def __init__(self, base):
        self.out = base / "out"
        self.cache = base / "cache"
        self.cache.mkdir()
        self.manifest = {"name": "app", "dependencies": {"demo": "^1.0.0"}}
        first, self.original = _package(self.cache, "demo", "1.0.0")
        self.before = _lock(self.manifest, {"node_modules/demo": first})
        self.replace()

    def replace(self, **kwargs):
        second, self.updated = _package(self.cache, "demo", "1.1.0", **kwargs)
        self.after = _lock(self.manifest, {"node_modules/demo": second})
        return second

    def run(self, **changes):
        args = dict(before=_json(self.before), after=_json(self.after), manifest=_json(self.manifest),
                    destination=self.out, archive_cache=self.cache, download=False)
        return modules.prepare_modules(**{**args, **changes})

    def blocked(self, expected=None, **changes):
        result = self.run(**changes)
        assert result["status"] == "blocked" and result["reasons"], result
        if expected:
            assert result["reasons"] == [expected]
        assert result["before"] == result["after"] == {"packages": 0, "manifest_sha256": None}
        assert "https://" not in json.dumps(result) and "secret" not in json.dumps(result)
        assert not self.out.exists()
        return result


@pytest.fixture
def tree(tmp_path):
    return Fixture(tmp_path)


def test_real_cache_key_scoped_parent_dev_nested_and_identical_copies(tree):
    cache = tree.cache
    parent, parent_path = _package(cache, "@team/parent", "2.0.0", dependencies={"demo": "^2.0.0"},
                                   engines={"node": ">=24"}, os=["linux"], cpu=["x64"], libc=["glibc"])
    nested, nested_path = _package(cache, "demo", "2.0.0", metadata={"devDependencies": {"test": "^1"}})
    dev, dev_path = _package(cache, "tester", "1.0.0")
    nested_loc = "node_modules/@team/parent/node_modules/demo"
    parent_loc = "node_modules/@team/parent"
    tree.manifest.update(dependencies={"demo": "^1.0.0", "@team/parent": "2"},
                         devDependencies={"tester": "~1.0.0"}, scripts={"test": "must-not-run"})
    for data in (tree.before, tree.after):
        data["packages"].update({"": tree.manifest, parent_loc: parent, nested_loc: nested,
                                 "node_modules/tester": {**dev, "dev": True}})
    instance = {**parent, "purl": "pkg:npm/%40team/parent@2.0.0"}
    assert _archive(instance, cache, offline=True)[1] == parent_path
    cached = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in cache.iterdir()}
    result = tree.run()
    assert result["status"] == "prepared" and result["reasons"] == [], result
    assert result["unique_releases"] == 5 and result["files"] == 16
    expected_size = 0
    for side, source in (("before", tree.original), ("after", tree.updated)):
        base = tree.out / side
        paths = {parent_loc: parent_path, nested_loc: nested_path, "node_modules/tester": dev_path,
                 "node_modules/demo": source}
        rows = [[loc, hashlib.sha256(path.read_bytes()).hexdigest()] for loc, path in sorted(paths.items())]
        canonical = json.dumps(rows, separators=(",", ":")).encode()
        assert result[side] == {"packages": 4, "manifest_sha256": hashlib.sha256(canonical).hexdigest()}
        expected_size += sum(path.stat().st_size for path in paths.values())
        assert json.loads((base / "@team/parent/node_modules/demo/package.json").read_bytes())["version"] == "2.0.0"
        assert json.loads((base / "demo/package.json").read_bytes())["version"] == (
            "1.0.0" if side == "before" else "1.1.0")
        assert (base / "tester/index.js").read_bytes() == b"// synthetic fixture"
    assert result["compressed_bytes"] == expected_size
    assert result["staged_bytes"] == sum(p.stat().st_size for p in tree.out.rglob("*") if p.is_file())
    assert not (tree.out / "before/tester/index.js").samefile(tree.out / "after/tester/index.js")
    assert cached == {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in cache.iterdir()}
    if os.name == "posix":
        for path in tree.out.rglob("*"):
            assert stat.S_IMODE(path.stat().st_mode) == (0o755 if path.is_dir() else 0o644)


def test_parent_and_leaf_can_change_together(tree):
    tree.manifest = {"name": "app", "dependencies": {"parent": "^1"}}
    for data, version in ((tree.before, "1.0.0"), (tree.after, "1.1.0")):
        data["packages"][""] = tree.manifest
        data["packages"]["node_modules/parent"], _ = _package(
            tree.cache, "parent", version, dependencies={"demo": version})
    result = tree.run()
    assert result["status"] == "prepared", result
    for side, version in (("before", "1.0.0"), ("after", "1.1.0")):
        raw = (tree.out / side / "parent/package.json").read_bytes()
        assert json.loads(raw)["dependencies"] == {"demo": version}


def test_nearest_installation_wins_even_with_a_compatible_root_copy(tree):
    wrapper, _ = _package(tree.cache, "wrapper", "1.0.0", dependencies={"demo": "^1"})
    nested, _ = _package(tree.cache, "demo", "2.0.0")
    tree.manifest["dependencies"]["wrapper"] = "1"
    for data in (tree.before, tree.after):
        data["packages"].update({"": tree.manifest, "node_modules/wrapper": wrapper,
                                 "node_modules/wrapper/node_modules/demo": nested})
    tree.blocked("unresolved_module_dependency")


def test_repeated_release_does_not_skip_checks_on_other_locations(tree):
    wrapper, _ = _package(tree.cache, "wrapper", "1.0.0", dependencies={"demo": "^1"})
    tree.manifest["dependencies"]["wrapper"] = "1"
    for data in (tree.before, tree.after):
        demo = data["packages"]["node_modules/demo"]
        data["packages"].update({"": tree.manifest, "node_modules/wrapper": wrapper,
                                 "node_modules/wrapper/node_modules/demo": dict(demo)})
    tree.after["packages"]["node_modules/wrapper/node_modules/demo"]["engines"] = {"node": ">=10"}
    tree.blocked("module_conditions_mismatch")


def test_empty_directories_are_preserved_and_special_modes_stripped(tree):
    tree.replace(members=[("package/lib/", (tarfile.DIRTYPE, "")), ("package/empty/", (tarfile.DIRTYPE, "")),
                          ("package/lib/config.json", b"{}")])
    assert tree.run()["status"] == "prepared"
    assert (tree.out / "after/demo/empty").is_dir()
    assert (tree.out / "after/demo/lib/config.json").read_bytes() == b"{}"


def test_partial_write_failure_cleans_both_trees(tree, monkeypatch):
    original = Path.open

    def fail_after(path, mode="r", *args, **kwargs):
        if mode == "xb" and path.is_relative_to(tree.out / "after"):
            assert (tree.out / "before/demo/package.json").is_file()
            raise OSError("secret")
        return original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_after)
    tree.blocked("module_preparation_failed")
    assert set(tree.out.parent.iterdir()) == {tree.cache}


@pytest.mark.parametrize("side", ["original", "updated"])
@pytest.mark.parametrize("action", ["missing", "corrupted", "hardlinked", "redirected"])
def test_cache_failures_never_rename_repair_or_use_network(tree, side, action, monkeypatch):
    path = getattr(tree, side)
    if action == "missing":
        path.unlink()
    elif action == "corrupted":
        path.write_bytes(tree.original.read_bytes() + b"bad")
    elif action == "hardlinked" and os.name == "posix":
        os.link(path, tree.cache / "other")
    else:
        # Windows sandboxes may disallow link creation. Exercise the exact
        # lstat metadata returned for reparse points and multiply linked files.
        original = Path.lstat

        def linked(item):
            info = original(item)
            if item == path:
                return SimpleNamespace(st_mode=info.st_mode, st_nlink=2 if action == "hardlinked" else 1,
                                       st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                                       if action == "redirected" else 0)
            return info

        monkeypatch.setattr(Path, "lstat", linked)
    before = {p: p.read_bytes() for p in tree.cache.iterdir()}
    tree.blocked()
    assert before == {p: p.read_bytes() for p in tree.cache.iterdir()}


def test_destinations_and_source_modes(tree):
    tree.blocked("invalid_module_source", archive_cache=None)
    tree.blocked("invalid_module_source", download=True)
    tree.blocked("unsafe_archive_cache", destination=tree.cache / "new")
    tree.blocked(archive_cache=tree.cache / "missing")
    tree.out.mkdir()
    sentinel = tree.out / "untouched"
    sentinel.write_bytes(b"keep")
    assert tree.run()["reasons"] == ["module_destination_exists"]
    assert sentinel.read_bytes() == b"keep"


@pytest.mark.parametrize("field,value", [
    ("name", "alias"), ("version", "1.0.0"), ("dependencies", {"secret": "1"}),
    ("dependencies", {"demo": "npm:other@1"}), ("engines", {"node": "<24.22.3"}),
    ("os", ["win32"]), ("cpu", ["arm64"]), ("libc", ["musl"]),
    ("engines", {"node": ">=12"}), ("scripts", {"preinstall": "secret"}),
    ("scripts", {"prepare": "secret"}), ("scripts", {"postinstall": "secret"}),
    ("optionalDependencies", {"other": "^2"}), ("peerDependencies", {"other": "^2"}),
    ("bundledDependencies", ["secret"]), ("bundleDependencies", True), ("bin", "secret"),
    ("gypfile", True), ("binary", {}), ("workspaces", ["secret"]),
])
def test_archive_manifest_is_independently_checked(tree, field, value):
    tree.replace(metadata={field: value})
    tree.blocked()


@pytest.mark.parametrize("patch", [
    {"name": "other"}, {"hasInstallScript": True}, {"optional": True}, {"peer": True},
    {"devOptional": True}, {"link": True}, {"inBundle": True}, {"dev": "false"}, {"dev": True},
    {"version": "^1.0"}, {"integrity": "sha512-" + "A" * 85 + "B=="},
    {"integrity": "sha1-" + "A" * 27 + "="}, {"integrity": "sha512-" + "A" * 86 + "== sha1-test"},
    {"resolved": "http://registry.npmjs.org/demo/-/demo-1.1.0.tgz"},
    {"resolved": "https://secret@registry.npmjs.org/demo/-/demo-1.1.0.tgz"},
    {"resolved": "https://registry.npmjs.org/demo/-/other-1.1.0.tgz"},
    {"resolved": "https://registry.npmjs.org/demo/-/demo-1.1.0.tgz?secret"},
])
def test_both_locks_validated_before_network(tree, patch):
    tree.after["packages"]["node_modules/demo"].update(patch)
    tree.blocked(archive_cache=None, download=True)


@pytest.mark.parametrize("location", [
    "demo", "/node_modules/demo", "node_modules/../../secret", "node_modules/@team/../demo",
    "node_modules\\demo", "node_modules/con.txt", "node_modules/node_modules", "node_modules/demo.",
    "node_modules/other/node_modules/demo", "node_modules/Demo", "node_modules/demo:secret",
])
def test_only_plain_installed_locations(tree, location):
    packages = tree.after["packages"]
    packages[location] = packages.pop("node_modules/demo")
    tree.blocked()


def test_ambiguous_metadata_and_unresolved_graph(tree):
    tree.blocked("invalid_module_json", after=b'{"packages":{},"packages":{}}')
    tree.blocked("invalid_module_json", before=b'{"x":NaN}')
    tree.blocked("invalid_module_json", manifest=b'{"name":"a","name":"b"}')
    tree.blocked("unsupported_module_lock", before=_json({**tree.before, "lockfileVersion": 2}))
    tree.blocked("module_dependencies_mismatch", manifest=_json({"name": "app"}))
    tree.blocked("install_script", manifest=_json({**tree.manifest, "scripts": {"install": "secret"}}))
    tree.blocked("unsupported_package_shape", manifest=_json({**tree.manifest, "overrides": {"demo": "1"}}))
    for spec in ("npm:other@1", "2.x", "git+https://secret/x", "file:secret", {}, ""):
        for obj in (tree.manifest, tree.after["packages"][""], tree.before["packages"][""]):
            obj["dependencies"]["demo"] = spec
        tree.blocked()


def test_extra_unreachable_and_conflicting_releases(tree):
    tree.after["packages"]["node_modules/other"], _ = _package(tree.cache, "other", "1.0.0")
    tree.blocked("orphan_module")
    tree.after["packages"].pop("node_modules/other")
    tree.after["packages"]["node_modules/demo"], _ = _package(tree.cache, "demo", "1.0.0",
                                                             metadata={"type": "module"})
    tree.blocked("conflicting_module_integrity")


@pytest.mark.parametrize("member", [
    ("../secret", b""), ("package/../../secret", b""), ("package//file", b""),
    ("package/file:secret", b""), ("package\\secret", b""), ("/package/secret", b""),
    ("package/index.js", b""), ("package/INDEX.js", b""), ("package/CON", b""),
    ("package/.npmrc", b""), ("package/node_modules/other/a.js", b""),
    ("package/secret", (tarfile.SYMTYPE, "index.js")), ("package/link", (tarfile.LNKTYPE, "package/index.js")),
    ("package/dev", (tarfile.CHRTYPE, "")), ("package/named", (tarfile.FIFOTYPE, "")),
    ("package/binding.gyp", b""), ("package/other.node", b""), ("package/dist/helper.so.1", b""),
    ("package/innocent", b"\x7fELF..."), ("package/data", b"MZ..."),
    ("package/other/package.json", b"{}"), ("package/npm-shrinkwrap.json", b"{}"),
])
def test_reject_unsafe_members_without_residue(tree, member):
    tree.replace(members=[member])
    tree.blocked()
    assert set(tree.out.parent.iterdir()) == {tree.cache}


@pytest.mark.parametrize("paths", [
    ["package/Folder/a", "package/folder/b"],
    ["package/Folder", "package/folder/b"],
    ["package/folder/b", "package/Folder"],
    ["package/dir", "package/dir/child"],
])
def test_ambiguous_directory_prefixes_are_rejected_on_every_platform(tree, paths):
    tree.replace(members=[(path, b"") for path in paths])
    tree.blocked("duplicate_module_member")


@pytest.mark.parametrize("raw", [
    b"not compressed", gzip.compress(b"not tar"), _tgz([("package/index.js", b"only")]),
    _tgz([("package/package.json", b'{"name":"x","name":"demo","version":"1.1.0"}')]),
    _tgz([("package/package.json", b"{}")]) + gzip.compress(b"extra stream"),
])
def test_unreadable_or_ambiguous_archives(tree, raw):
    tree.replace(raw=raw)
    tree.blocked()


@pytest.mark.parametrize("limit,adjust,reason", [
    ("_MAX_COMPRESSED", lambda path: path.stat().st_size * 2 - 1, "module_archive_limit"),
    ("_MAX_EXPANDED", lambda path: len(gzip.decompress(path.read_bytes())) * 2 - 1, "module_expansion_limit"),
    ("_MAX_ENTRIES", lambda _: 7, "module_entry_limit"),
    ("_MAX_SECONDS", lambda _: 0, "module_time_limit"),
    ("_MAX_PACKAGES", lambda _: 0, "module_count_limit"),
    ("_MAX_EDGES", lambda _: 0, "module_edge_limit"),
])
def test_limits_charge_both_instances_even_when_deduplicated(tree, monkeypatch, limit, adjust, reason):
    monkeypatch.setattr(modules, limit, adjust(tree.original))
    tree.blocked(reason, after=_json(tree.before))


class Response:
    def __init__(self, raw, *, status=200, headers=None):
        self.status_code = status
        self.headers = headers if headers is not None else {"Content-Length": str(len(raw))}
        self.raw = raw

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def iter_content(self, chunk_size):
        assert self.status_code == 200 and 0 < chunk_size <= 65536
        yield self.raw[:10]
        yield self.raw[10:]


def test_opt_in_transport_uses_one_request_for_same_release(tree, monkeypatch):
    seen = []

    def request(session, method, url, **options):
        assert session.trust_env is False
        assert method == "GET" and options["allow_redirects"] is False and options["stream"]
        assert options["headers"]["Accept-Encoding"] == "identity"
        assert options["timeout"][0] <= 5 and options["timeout"][1] <= 15
        seen.append(url)
        reply = Response(tree.original.read_bytes())
        return options["hooks"]["response"](reply)

    monkeypatch.setattr(requests.Session, "request", request)
    result = tree.run(archive_cache=None, download=True, after=_json(tree.before))
    assert result["status"] == "prepared" and result["source"] == "npm", result
    assert result["before"] == result["after"]
    assert seen == ["https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"]


@pytest.mark.parametrize("response", [
    Response(b"", status=302, headers={"Location": "https://secret"}),
    Response(b"", status=404), Response(b"bad"), Response(b"x", headers={"Content-Encoding": "gzip"}),
    Response(b"x", headers={"Content-Length": "104857600"}), Response(b"x", headers={"Content-Length": "2"}),
    Response(b"x", headers={"Content-Length": "-1"}),
])
def test_transport_rejects_redirects_bad_sizes_and_bad_hashes(tree, monkeypatch, response):
    monkeypatch.setattr(requests.Session, "request", lambda *args, **kw: response)
    tree.blocked(archive_cache=None, download=True)


@pytest.mark.parametrize("directories", [{}, {"test": "test", "lib": "./src/lib/", "doc": "docs/API"}])
@pytest.mark.parametrize("in_lock", [True, False])
def test_empty_dependency_metadata_and_relative_directory_labels(tree, in_lock, directories):
    fields = {"peerDependencies": {}, "optionalDependencies": {}, "peerDependenciesMeta": {},
              "bundledDependencies": [], "bundleDependencies": [], "directories": directories}
    tree.manifest.update(fields)
    if in_lock:
        for data in (tree.before, tree.after):
            data["packages"][""].update(fields)
        tree.replace(**fields)
    else:
        tree.replace(metadata=fields)
    result = tree.run()
    assert result["status"] == "prepared"
    assert result["before"]["packages"] == result["after"]["packages"] == 1
    assert sorted(p.name for p in (tree.out / "after" / "demo").iterdir()) == ["index.js", "package.json"]


@pytest.mark.parametrize("field,value", [
    ("peerDependencies", []), ("optionalDependencies", []), ("peerDependenciesMeta", []),
    ("peerDependenciesMeta", {"peer": {}}), ("optionalDependencies", None),
    ("bundleDependencies", {}), ("bundledDependencies", {}), ("bundleDependencies", False),
    ("bin", {}), ("link", True), ("workspaces", []), ("overrides", {}), ("acceptDependencies", {}),
    ("directories", []), ("directories", {"bin": "bin"}), ("directories", {"man": "man"}),
    ("directories", {"test": "../escape"}), ("directories", {"doc": "/absolute"}),
    ("directories", {"lib": r"C:\secret"}), ("directories", {"test": "node_modules/tools"}),
    ("directories", {"doc": ""}), ("directories", {"doc": {}}),
])
def test_reject_unsupported_shape_in_lock_and_in_tarball(tree, field, value):
    tree.replace(**{field: value})
    tree.blocked("unsupported_package_shape", archive_cache=None, download=True)
    tree.replace(metadata={field: value})
    tree.blocked("unsupported_package_shape")
