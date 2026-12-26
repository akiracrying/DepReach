"""Entirely synthetic application and CLI bytes. Never start a package manager."""
import base64
import gzip
import hashlib
import io
import json
import os
import stat
import tarfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import checked_modules as modules, checked_pnpm as pnpm
from tests.test_checked_modules import _json, _package, _tgz, forbid_execution_and_network


OLD, NEW = "1.0.0", "1.0.1"
PARENT = "@org/bridge"
FAKE_CLI = b"synthetic pinned bytes, deliberately not an archive"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def test_constant_binds_only_the_reviewed_manager():
    assert pnpm.CLI.name == "pnpm" and pnpm.CLI.version == "11.25.0"
    assert pnpm.CLI.url == "https://registry.npmjs.org/pnpm/-/pnpm-11.25.0.tgz"
    assert pnpm.CLI.integrity == (
        "sha512-XN6SW08HX3Jetx+64YpC/+eEUkeJ8ZthxzHLhyHsKKruFg4BqNWvT+2ypCzb8wDv4j2zVrDUoXtNY+EfirfJVg==")
    key = _json(["pkg:npm/pnpm@11.25.0", pnpm.CLI.url, pnpm.CLI.integrity])
    assert pnpm.CLI.filename() == _sha(key) + ".tgz"


class Fixture:
    def __init__(self, base, monkeypatch):
        self.out, self.cache = base / "out", base / "offline-cache"
        self.cache.mkdir()
        sri = "sha512-" + base64.b64encode(hashlib.sha512(FAKE_CLI).digest()).decode()
        monkeypatch.setattr(pnpm, "CLI", replace(pnpm.CLI, integrity=sri))
        self.cli = self.cache / pnpm.CLI.filename()
        self.cli.write_bytes(FAKE_CLI)
        self.manifest = {"private": True, "packageManager": "pnpm@11.25.0", "dependencies": {PARENT: "^2"},
                         "devDependencies": {"helper": "3.0.0"}, "engines": {"node": ">=24"}}
        self.records, self.paths = {}, {}
        self.add(PARENT, "2.0.0", dependencies={"demo": "^1.0.0"})
        self.add("helper", "3.0.0", dependencies={"demo": ">=1.0.0 <2.0.0"})
        self.add("demo", OLD)
        self.add("demo", NEW, dependencies={})

    def add(self, name, version, **options):
        row, path = _package(self.cache, name, version, **options)
        dist = {"tarball": row.pop("resolved"), "integrity": row.pop("integrity")}
        self.records[name, version] = {"name": name, "dist": dist, **row}
        self.paths[name, version] = path

    def lock(self, version):
        def sri(name, v):
            return self.records[name, v]["dist"]["integrity"]

        return f"""lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false
importers:
  .:
    dependencies:
      '@org/bridge': {{specifier: ^2, version: 2.0.0}}
    devDependencies:
      helper: {{specifier: 3.0.0, version: 3.0.0}}
packages:
  '@org/bridge@2.0.0':
    resolution: {{integrity: {sri(PARENT, "2.0.0")}}}
  demo@{version}:
    resolution: {{integrity: {sri("demo", version)}}}
  helper@3.0.0:
    resolution: {{integrity: {sri("helper", "3.0.0")}}}
snapshots:
  '@org/bridge@2.0.0':
    dependencies:
      demo: {version}
  demo@{version}: {{}}
  helper@3.0.0:
    dependencies:
      demo: {version}
""".encode()

    def run(self, **changes):
        options = dict(before=self.lock(OLD), after=self.lock(NEW), manifest=_json(self.manifest),
                       destination=self.out, archive_cache=self.cache, download=False,
                       lookup_release=lambda name, version: self.records.get((name, version)))
        return pnpm.prepare_modules(**{**options, **changes})

    def blocked(self, reason=None, **changes):
        cached = {p: p.read_bytes() for p in self.cache.iterdir()}
        result = self.run(**changes)
        assert result["status"] == "blocked" and len(result["reasons"]) == 1, result
        if reason:
            assert result["reasons"] == [reason]
        assert result["before"] == result["after"] == {"packages": 0, "manifest_sha256": None}
        assert all(value not in json.dumps(result) for value in ("private-", "https:", "sha512-", "offline-cache"))
        assert not self.out.exists()
        assert cached == {p: p.read_bytes() for p in self.cache.iterdir()}


@pytest.fixture
def tree(tmp_path, monkeypatch):
    return Fixture(tmp_path, monkeypatch)


def test_two_side_private_registries_bind_exact_roots_edges_files_and_bytes(tree):
    cached = {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in tree.cache.iterdir()}
    lookups = []
    result = tree.run(lookup_release=lambda n, v: lookups.append((n, v)) or tree.records[n, v])
    assert result["status"] == "prepared" and result["reasons"] == [], result
    assert set(lookups) == tree.records.keys() and len(lookups) == result["unique_releases"] == 4
    assert result["source"] == "archive_cache" and result["manager"] == "pnpm@11.25.0"
    assert result["cli_sha512"] == pnpm.CLI.integrity
    expanded = 0
    for side, version in (("before", OLD), ("after", NEW)):
        base = tree.out / side
        assert (base / "pnpm.tgz").read_bytes() == FAKE_CLI
        raw = (base / "registry.json").read_bytes()
        assert result[side] == {"packages": 3, "manifest_sha256": _sha(raw)}
        packages = []
        for key in [(PARENT, "2.0.0"), ("demo", version), ("helper", "3.0.0")]:
            path, row = tree.paths[key], tree.records[key]
            assert (base / path.name).read_bytes() == path.read_bytes()
            assert not (base / path.name).samefile(path)
            expanded += len(gzip.decompress(path.read_bytes()))
            packages.append({"name": key[0], "version": key[1], "file": path.name,
                             "integrity": row["dist"]["integrity"], "dependencies": row.get("dependencies", {}),
                             "children": {} if key[0] == "demo" else {"demo": version}})
        expected = {"lock_sha256": _sha(tree.lock(version)), "manifest_sha256": _sha(_json(tree.manifest)),
                    "packages": packages, "roots": {PARENT: "2.0.0", "helper": "3.0.0"}}
        assert json.loads(raw) == expected
        assert {p.name for p in base.iterdir()} == {"registry.json", "pnpm.tgz", *(r["file"] for r in packages)}
    assert result["expanded_bytes"] == expanded and result["files"] == 10
    assert result["compressed_bytes"] == sum(f.stat().st_size for f in tree.out.rglob("*.tgz"))
    assert result["staged_bytes"] == sum(f.stat().st_size for f in tree.out.rglob("*") if f.is_file())
    assert cached == {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in tree.cache.iterdir()}
    assert not (tree.out / "before/pnpm.tgz").samefile(tree.out / "after/pnpm.tgz")
    if os.name == "posix":
        for path in tree.out.rglob("*"):
            assert stat.S_IMODE(path.stat().st_mode) == (0o755 if path.is_dir() else 0o644)


def test_only_explicit_download_uses_bound_release_once_without_installation(tree, monkeypatch):
    seen = []

    def fake_download(release, limit, deadline):
        seen.append(release.url)
        assert release.url.startswith("https://registry.npmjs.org/") and 0 < limit <= 32 * 1024 * 1024
        return (tree.cache / release.filename()).read_bytes()

    tree.manifest.pop("packageManager")
    monkeypatch.setattr(modules, "_download", fake_download)
    tree.blocked("invalid_module_source", archive_cache=None)
    tree.blocked("invalid_module_source", download=True)
    assert seen == []
    result = tree.run(archive_cache=None, download=True)
    assert result["status"] == "prepared" and result["source"] == "npm"
    assert seen[0] == pnpm.CLI.url and len(seen) == len(set(seen)) == 5


@pytest.mark.parametrize("target", ["cli", "before", "after", "shared"])
@pytest.mark.parametrize("action", ["corrupt", "missing", "hardlink", "redirect"])
def test_cache_failures_never_repair_or_contact_registry(tree, target, action, monkeypatch):
    path = {"cli": tree.cli, "before": tree.paths["demo", OLD], "after": tree.paths["demo", NEW],
            "shared": tree.paths[PARENT, "2.0.0"]}[target]
    if action == "corrupt":
        path.write_bytes(path.read_bytes() + b"private-data")
    elif action == "missing":
        path.rename(path.with_suffix(".missing"))
    else:
        original = Path.lstat

        def linked(item):
            info = original(item)
            if item == path:
                return SimpleNamespace(st_mode=info.st_mode, st_nlink=2 if action == "hardlink" else 1,
                                       st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT
                                       if action == "redirect" else 0)
            return info

        monkeypatch.setattr(Path, "lstat", linked)
    tree.blocked({"corrupt": "module_hash_mismatch", "missing": "module_archive_unavailable"}.get(
        action, "unsafe_archive_file"))


@pytest.mark.parametrize("patch", [
    {"name": "other"}, {"version": "2.0.0"}, {"dependencies": {"private-extra": "1"}},
    {"devDependencies": {"private-extra": "1"}}, {"scripts": {"prepare": "private-hook"}},
    {"scripts": {"test": "private-test"}}, {"scripts": {"postinstall": "private-hook"}},
    {"pnpm": {}}, {"requiresBuild": True}, {"optionalDependencies": {"demo": "1"}},
    {"peerDependencies": {"demo": "1"}}, {"dependenciesMeta": {}}, {"bundledDependencies": ["demo"]},
    {"bin": "private-script"}, {"engines": {"node": ">=21"}}, {"gypfile": True},
])
def test_real_archive_manifest_must_match_each_release(tree, patch):
    for version in (OLD, NEW):
        tree.add("demo", version, metadata=patch)
        tree.blocked()
        tree.add("demo", version)


@pytest.mark.parametrize("member", [
    ("package/index.js", b"duplicate"), ("package/INDEX.JS", b"case"), ("package/.npmrc", b"private-config"),
    ("package/.pnpmfile.cjs", b"private-hook"), ("package/pnpm-workspace.yaml", b"private-workspace"),
    ("package/native.node", b"binary"), ("package/helper", b"\x7fELF..."), ("package/binding.gyp", b"native"),
    ("../private-file", b"escape"), ("package/../../private-file", b"escape"),
    ("package/link", (tarfile.SYMTYPE, "index.js")), ("package/link", (tarfile.LNKTYPE, "index.js")),
    ("package/device", (tarfile.CHRTYPE, "")), ("package/pipe", (tarfile.FIFOTYPE, "")),
    ("package/module/package.json", b"{}"), ("package/node_modules/file", b"hidden dependency"),
])
def test_invalid_tar_members_fail_despite_matching_sri(tree, member):
    tree.add("demo", NEW, members=[member])
    tree.blocked()


@pytest.mark.parametrize("raw", [
    b"invalid", gzip.compress(b"not tar"), _tgz([("package/index.js", b"only")]),
    _tgz([("package/package.json", b'{"name":"x","name":"demo","version":"1.0.1"}')]),
    _tgz([("package/package.json", b"{}")]) + gzip.compress(b"extra member"),
])
def test_noncanonical_or_unverifiable_archive(tree, raw):
    tree.add("demo", NEW, raw=raw)
    tree.blocked()


@pytest.mark.parametrize("case", ["gnu", "permissions", "padding"])
def test_tar_headers_and_data_padding_are_checked_before_passing_bytes_on(tree, case):
    stream = io.BytesIO()
    body = _json({"name": "demo", "version": NEW})
    with tarfile.open(fileobj=stream, mode="w", format=(
            tarfile.GNU_FORMAT if case == "gnu" else tarfile.USTAR_FORMAT)) as tar:
        entry = tarfile.TarInfo("package/package.json")
        entry.size = len(body)
        if case == "permissions":
            entry.mode = 0o4755
        tar.addfile(entry, io.BytesIO(body))
    data = bytearray(stream.getvalue())
    if case == "padding":
        data[512 + len(body)] = 1
    tree.add("demo", NEW, raw=gzip.compress(data, mtime=0))
    tree.blocked("invalid_module_tarball" if case == "padding" else "unsupported_tar_member")


@pytest.mark.parametrize("patch", [
    {"dependencies": {"demo": "1"}}, {"scripts": {"install": "private-hook"}},
    {"devDependencies": {}}, {"engines": {"node": "<24"}}, {"packageManager": "pnpm@11.25.1"},
    {"packageManager": "pnpm@11.25.0+sha512." + "a" * 128}, {"pnpm": {}}, {"workspaces": []},
])
def test_manifest_mismatch_fails_before_metadata_lookup(tree, patch):
    tree.blocked(manifest=_json({**tree.manifest, **patch}), lookup_release=lambda *_: pytest.fail("unexpected"))


def test_lock_transition_is_exact_and_does_not_allow_unrelated_drift(tree):
    raw, changed = tree.lock(OLD), tree.lock(NEW)
    tree.blocked("module_set_mismatch", after=raw)
    tree.blocked("invalid_candidate_version", before=changed, after=raw)
    tree.blocked("unexpected_module_changes", after=changed + b"\n")
    tree.blocked("unexpected_module_changes", after=changed.replace(b"true", b"false"))
    tree.blocked("incomplete_pnpm_graph", after=changed.replace(b"demo: 1.0.1", b"demo: 1.0.0", 1))
    tree.blocked("root_declaration_mismatch", before=raw.replace(b"specifier: ^2", b"specifier: ^1"))
    tree.blocked("unsupported_pnpm_yaml", before=raw.replace(b"settings:", b"settings: &a"))
    tree.blocked("unsupported_pnpm_yaml", after=changed.replace(b"settings:", b"settings: {}\nsettings:"))
    tree.blocked("unsupported_pnpm_resolution", after=changed.replace(b"{integrity:", b"{tarball: private, integrity:"))


def test_release_metadata_is_revalidated_for_both_sides(tree):
    def error(*_):
        raise RuntimeError("private-provider-token")

    tree.blocked("lookup_failed", lookup_release=error)
    tree.blocked("missing_release_metadata", lookup_release=lambda *_: None)
    tree.records["helper", "3.0.0"]["dependencies"]["demo"] = "1.0.0"
    tree.blocked("dependency_range_mismatch")
    tree.records["helper", "3.0.0"]["dependencies"]["demo"] = "^1.0.0"
    tree.blocked("module_dependencies_mismatch")
    tree.records["helper", "3.0.0"]["dependencies"]["demo"] = ">=1.0.0 <2.0.0"
    tree.records["demo", OLD]["dist"]["tarball"] = "https://private-registry"
    tree.blocked("registry_tarball_mismatch")


@pytest.mark.parametrize("declaration", ["^1", "^1.0.0"])
def test_direct_parent_may_change_only_when_exact_child_and_declaration_survive(tree, declaration):
    tree.add(PARENT, "2.0.1", dependencies={"demo": declaration})
    after = tree.lock(OLD).replace(b"2.0.0", b"2.0.1").replace(
        tree.records[PARENT, "2.0.0"]["dist"]["integrity"].encode(),
        tree.records[PARENT, "2.0.1"]["dist"]["integrity"].encode())
    if declaration == "^1":
        tree.blocked("dependency_shape_changed", after=after)
        return
    assert tree.run(after=after)["status"] == "prepared"
    registry = json.loads((tree.out / "after/registry.json").read_bytes())
    assert registry["roots"][PARENT] == "2.0.1"
    assert registry["packages"][0]["children"] == {"demo": OLD}


def test_confirmation_rebinds_every_release_without_looking_at_archives(tree, monkeypatch):
    prepared = tree.run()
    assert prepared["status"] == "prepared"
    before, after = tree.lock(OLD), tree.lock(NEW)
    lookups = []

    def forbidden(*_):
        pytest.fail("Confirmation must use only caller-supplied bytes and metadata")

    def lookup(name, version):
        lookups.append((name, version))
        return tree.records[name, version]

    def confirm(**changes):
        args = dict(before=before, after=after, manifest=_json(tree.manifest),
                    prepared=prepared, lookup_release=lookup)
        return pnpm.confirm_preparation(**{**args, **changes})

    monkeypatch.setattr(modules, "_local", forbidden)
    monkeypatch.setattr(modules, "_download", forbidden)
    assert confirm()
    assert len(lookups) == 4 and set(lookups) == tree.records.keys()
    assert not confirm(before=before + b"\n", after=after + b"\n")
    assert not confirm(after=after + b"\n")
    assert not confirm(manifest=_json(tree.manifest) + b"\n")
    assert not confirm(lookup_release=lambda *_: None)
    assert not confirm(before=None)
    assert not confirm(after=b"")
    assert not confirm(manifest=None)
    tree.records[PARENT, "2.0.0"]["dependencies"]["demo"] = "^1"
    assert not confirm()  # Still compatible, but the registry bytes would differ.


def test_confirmation_rejects_missing_or_inconsistent_proof(tree):
    proof = tree.run()
    assert proof["status"] == "prepared"

    def accepted(value):
        return pnpm.confirm_preparation(tree.lock(OLD), tree.lock(NEW), _json(tree.manifest), value,
                                        lookup_release=lambda n, v: tree.records[n, v])

    assert not accepted(None)
    for key in proof:
        assert not accepted({k: v for k, v in proof.items() if k != key}), key
    for key, value in [("status", "blocked"), ("reasons", ["incomplete"]), ("manager", "pnpm@11.25.1"),
                       ("cli_sha512", "sha512-wrong"), ("source", "private-source"), ("unique_releases", 5),
                       ("files", True), ("files", 11), ("expanded_bytes", 0), ("compressed_bytes", -1),
                       ("staged_bytes", proof["staged_bytes"] + 1)]:
        assert not accepted({**proof, key: value}), key
    for side in ("before", "after"):
        for key, value in [("manifest_sha256", "0" * 64), ("packages", 4), ("packages", 3.0)]:
            assert not accepted({**proof, side: {**proof[side], key: value}})
    assert not accepted({**proof, "before": proof["after"], "after": proof["before"]})


def test_shared_packages_and_cli_are_counted_twice_for_resource_limits(tree, monkeypatch):
    def multiplier(key):
        return 1 if key[0] == "demo" else 2

    expanded = sum(len(gzip.decompress(p.read_bytes())) * multiplier(key) for key, p in tree.paths.items())
    compressed = 2 * len(FAKE_CLI) + sum(p.stat().st_size * multiplier(key) for key, p in tree.paths.items())
    with monkeypatch.context() as cap:
        cap.setattr(pnpm, "_MAX_EXPANDED", expanded - 1)
        tree.blocked("module_expansion_limit")
    with monkeypatch.context() as cap:
        cap.setattr(modules, "_MAX_COMPRESSED", compressed - 1)
        tree.blocked("module_archive_limit")
    with monkeypatch.context() as cap:
        cap.setattr(modules, "_MAX_ARCHIVE", len(FAKE_CLI) - 1)
        tree.blocked("module_archive_limit")
    with monkeypatch.context() as cap:
        cap.setattr(pnpm, "_MAX_PATHS", 11)
        tree.blocked("module_entry_limit")
    with monkeypatch.context() as cap:
        cap.setattr(pnpm, "_MAX_REGISTRY", 16)
        tree.blocked("module_registry_limit")
    with monkeypatch.context() as cap:
        cap.setattr(modules, "_MAX_SECONDS", 0)
        tree.blocked("module_time_limit")
    monkeypatch.setattr(pnpm, "_MAX_EXPANDED", expanded)
    monkeypatch.setattr(modules, "_MAX_COMPRESSED", compressed)
    assert tree.run()["status"] == "prepared"


def test_partial_write_failure_cleans_both_sides(tree, monkeypatch):
    original = Path.open

    def fail_after(path, mode="r", *args, **kwargs):
        if mode == "xb" and path == tree.out / "after" / tree.paths["demo", NEW].name:
            assert (tree.out / "before" / tree.paths["demo", OLD].name).is_file()
            raise OSError("private-error")
        return original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_after)
    tree.blocked("module_preparation_failed")
    assert set(tree.out.parent.iterdir()) == {tree.cache}


def test_no_overwriting_existing_directory_or_staging_under_cache(tree):
    tree.blocked("unsafe_archive_cache", destination=tree.cache / "new")
    tree.out.mkdir()
    sentinel = tree.out / "private-file"
    sentinel.write_bytes(b"untouched")
    assert tree.run()["reasons"] == ["module_destination_exists"]
    assert sentinel.read_bytes() == b"untouched"
