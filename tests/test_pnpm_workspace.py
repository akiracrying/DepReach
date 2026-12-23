"""Verify pnpm workspace membership using only discovery-approved authored files."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from scripts import pnpm_lock, pnpm_workspace
from tests.test_pnpm_lock import WORKSPACE


_ONE = "apps/one/package.json"
_TWO = "apps/two/package.json"
_PATHS = {_ONE, _TWO}
_CONFIG = "pnpm-workspace.yaml"
_ROOT = "package.json"
_FILES = {_ROOT, _CONFIG, *_PATHS}
_EMPTY_ROOT = WORKSPACE.replace("  .:\n    devDependencies:\n      helper:\n        specifier: ^3\n"
                                "        version: 3.2.0", "  .: {}")


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(json.dumps(data).encode())


@pytest.fixture
def lock(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network connections or processes in pnpm workspace tests")

    for api in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(api, forbidden)
    path = tmp_path / "pnpm-lock.yaml"
    path.write_bytes(WORKSPACE.encode())
    (tmp_path / _CONFIG).write_bytes(b"packages:\n  - 'apps/*'\n")
    _write(tmp_path / _ROOT, {"private": True, "packageManager": "pnpm@11.25.0", "devDependencies": {"helper": "^3"}})
    _write(tmp_path / _ONE, {"name": "one", "dependencies": {"@org/plugin": "^1"}})
    _write(tmp_path / _TWO, {"name": "two", "dependencies": {"alias": "npm:@org/plugin@1"}})
    return path


def _proof(lock, *, paths=_PATHS, include_dev=True):
    bom, data = pnpm_lock.read_pnpm_capture(lock, include_dev=include_dev, workspace_paths=paths)
    proof = bom["depreach"].pop("workspace_files", None)
    # The optional proof does not alter snapshot identity, edges or supply observations.
    assert pnpm_lock.read_pnpm_capture(lock, include_dev=include_dev) == (bom, data)
    assert "private-" not in json.dumps(bom)
    return proof


def _hashes(lock, paths=_FILES):
    return {key: hashlib.sha256((lock.parent / key).read_bytes()).hexdigest() for key in paths}


@pytest.mark.parametrize("include_dev", [True, False])
@pytest.mark.parametrize("config", ["packages: ['apps/*']", "packages:\n  - apps/one\n  - apps/two\n"])
def test_alias_peer_and_shared_importer_declarations_bound_to_bytes(lock, config, include_dev):
    (lock.parent / _CONFIG).write_bytes(config.encode())
    assert _proof(lock, include_dev=include_dev) == _hashes(lock)


def test_empty_root_does_not_require_a_root_package(lock):
    lock.write_bytes(_EMPTY_ROOT.encode())
    (lock.parent / _ROOT).rename(lock.parent / "outside")
    assert _proof(lock) == _hashes(lock, _FILES - {_ROOT})
    _write(lock.parent / _ROOT, {"private": True})
    assert _proof(lock) == _hashes(lock)


def test_plain_numeric_pattern_is_not_a_directory_literal(lock):
    lock.write_bytes(WORKSPACE.replace("apps/one:", "100:").encode())
    target = "100/package.json"
    (lock.parent / "apps/one").rename(lock.parent / "100")
    (lock.parent / _CONFIG).write_bytes(b"packages: [100, 'apps/two']")
    assert _proof(lock, paths={target, _TWO}) is None
    lock.write_bytes(WORKSPACE.replace("apps/one:", "'100':").encode())
    (lock.parent / _CONFIG).write_bytes(b"packages: ['100', 'apps/two']")
    assert _proof(lock, paths={target, _TWO}) == _hashes(lock, {_CONFIG, _ROOT, target, _TWO})


def test_capture_reads_each_approved_file_once_and_ignores_outside_pattern(lock, monkeypatch):
    expected = _hashes(lock)
    other = "docs/package.json"
    _write(lock.parent / other, {"private": True})
    actual, original = Counter(), pnpm_workspace.declaration_bytes
    reads, open_file = [], Path.open

    def capture(path, limit):
        key = path.relative_to(lock.parent).as_posix()
        assert key in _FILES
        actual[key] += 1
        return original(path, limit)

    def only_lock(path, *args, **kwargs):
        assert path == lock
        reads.append(path)
        return open_file(path, *args, **kwargs)

    monkeypatch.setattr(pnpm_workspace, "declaration_bytes", capture)
    monkeypatch.setattr(Path, "open", only_lock)
    bom, _ = pnpm_lock.read_pnpm_capture(lock, workspace_paths={*_PATHS, other})
    assert bom["depreach"]["workspace_files"] == expected
    assert actual == Counter(_FILES) and reads == [lock]


@pytest.mark.parametrize("paths", [None, set(), [_ONE, _TWO], {_ONE}, {"other/package.json"}])
def test_no_manifest_lookups_without_authorized_names(lock, paths, monkeypatch):
    original = pnpm_workspace.declaration_bytes

    def config_only(path, limit):
        assert paths and path == lock.parent / _CONFIG
        return original(path, limit)

    monkeypatch.setattr(pnpm_workspace, "declaration_bytes", config_only)
    assert _proof(lock, paths=paths) is None
    assert "workspace_files" not in pnpm_lock.read_pnpm_lock(lock)["depreach"]


@pytest.mark.parametrize("path", [
    "../other/package.json", "/apps/one/package.json", "apps//one/package.json", r"apps\one\package.json",
    "apps/con/package.json", "apps/foo:bar/package.json", "apps/.hidden/package.json",
    "apps/../service/package.json", "apps/one/other.json", "Apps/three/package.json", "package.json",
])
def test_unsafe_and_case_ambiguous_path_sets_are_rejected_before_io(lock, path, monkeypatch):
    monkeypatch.setattr(pnpm_workspace, "declaration_bytes", lambda *args: pytest.fail("Unexpected path lookup"))
    assert _proof(lock, paths={*_PATHS, path}) is None


@pytest.mark.parametrize("config", [
    b"packages: ['apps/**']", b"packages: ['!apps/one']", b"packages: ['apps/o*']",
    b"packages: ['apps/*', 'apps/one']", b"packages: ['apps/one']", b"packages: ['apps/one', 'missing']",
    b"packages: ['../outside']", b"packages: ['apps/*']\ncatalog: {}", b"packages: []",
    b"packages: apps/*", b"packages: ['apps/*']\npackages: ['apps/*']",
    b"packages: &a ['apps/*']\nreference: *a", b"packages: [!!str 'apps/*']",
    b"packages: ['apps/*']\n---\npackages: ['apps/*']", b"\xff", b" " * 65537,
])
def test_unmodeled_ambiguous_and_incomplete_workspace_patterns_abstain(lock, config):
    (lock.parent / _CONFIG).write_bytes(config)
    assert _proof(lock) is None


@pytest.mark.parametrize("extra", [
    {"dependencies": {"@org/plugin": "^1.0.0"}}, {"dependencies": {"@org/plugin": "workspace:*"}},
    {"dependencies": {"@org/plugin": "^1", "extra": "2"}}, {"dependencies": {}},
    {"devDependencies": {"@org/plugin": "^1"}}, {"optionalDependencies": {"other": "1"}},
    {"peerDependencies": {"other": "1"}}, {"overrides": {"other": "1"}}, {"pnpm": {"overrides": {}}},
    {"scripts": {"prepare": "private-hook"}}, {"workspaces": ["apps/*"]}, {"name": "two"},
])
def test_every_manifest_must_match_supported_declarations_exactly(lock, extra):
    _write(lock.parent / _ONE, {"name": "one", "dependencies": {"@org/plugin": "^1"}, **extra})
    assert _proof(lock) is None


@pytest.mark.parametrize("raw", [
    b'{"dependencies": {}, "dependencies": {"@org/plugin":"^1"}}',
    b'{"dependencies": {"@org/plugin":"^2", "@org/plugin":"^1"}}',
    b'{"dependencies": {"@org/plugin":"^1"}, "description": NaN}',
    b'\xff', b'', b'{}', b' ' * (1024 * 1024 + 1),
])
def test_json_must_be_unique_and_bounded(lock, raw):
    (lock.parent / _ONE).write_bytes(raw)
    assert _proof(lock) is None


@pytest.mark.parametrize("name", sorted(_FILES))
def test_missing_required_workspace_file_never_confirms_other_importers(lock, name):
    (lock.parent / name).rename(lock.parent / "unavailable")
    assert _proof(lock) is None


def test_dev_group_must_match_even_when_excluded_from_comparison(lock):
    _write(lock.parent / _ROOT, {"devDependencies": {"helper": "^3.0.0"}})
    assert _proof(lock, include_dev=False) is None


@pytest.mark.parametrize("lock_text", [
    WORKSPACE.replace("version: 3.2.0", "version: 2.0.0"),
    WORKSPACE.replace("version: 3.2.0", "version: 3.5.0"),
    WORKSPACE.replace("version: 3.2.0", "version: link:private-local"),
    WORKSPACE.replace("version: 3.2.0", "version: 3.2.0\n        injected: true"),
    WORKSPACE.replace("autoInstallPeers: true", "other: true"),
    WORKSPACE + "\noverrides: {}\n", WORKSPACE + "\npatchedDependencies: {}\n",
])
def test_unresolved_importer_or_competing_lock_settings_fail_closed(lock, lock_text):
    lock.write_bytes(lock_text.encode())
    assert _proof(lock, include_dev=False) is None


def test_no_empty_extra_importer_can_hide_a_discovery_gap(lock):
    extra = "apps/extra/package.json"
    _write(lock.parent / extra, {"private": True})
    paths = {*_PATHS, extra}
    assert _proof(lock, paths=paths) is None
    lock.write_bytes(WORKSPACE.replace("importers:\n", "importers:\n  apps/extra: {}\n").encode())
    assert _proof(lock, paths=paths) is None


@pytest.mark.parametrize("target", [_ONE, _CONFIG, "apps"])
def test_linked_inputs_are_not_read(lock, monkeypatch, target):
    path = lock.parent / target
    original, read = Path.lstat, pnpm_workspace.declaration_bytes

    def linked(candidate):
        return SimpleNamespace(st_mode=stat.S_IFLNK) if candidate == path else original(candidate)

    def guard(candidate, limit):
        assert candidate != path and not candidate.is_relative_to(path)
        return read(candidate, limit)

    monkeypatch.setattr(Path, "lstat", linked)
    monkeypatch.setattr(pnpm_workspace, "declaration_bytes", guard)
    assert _proof(lock) is None


@pytest.mark.parametrize("filename", [_TWO, "pnpm-lock.yaml"])
def test_hardlinked_input_is_not_accepted(lock, monkeypatch, filename):
    path = lock.parent / filename
    try:
        os.link(path, lock.parent / "hardlink")
    except OSError:
        original = Path.lstat

        def linked(candidate):
            info = original(candidate)
            if candidate == path:
                return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2, st_size=info.st_size)
            return info

        monkeypatch.setattr(Path, "lstat", linked)
    assert _proof(lock) is None


@pytest.mark.parametrize("change", ["lock", "new_root"])
def test_initial_lock_and_absence_of_optional_root_are_rechecked(lock, monkeypatch, change):
    lock.write_bytes(_EMPTY_ROOT.encode())
    root = lock.parent / _ROOT
    root.rename(lock.parent / "outside")
    original = pnpm_workspace.declaration_bytes

    def race(path, limit):
        raw = original(path, limit)
        if path == lock.parent / _TWO:
            if change == "lock":
                lock.write_bytes(WORKSPACE.encode())
            else:
                _write(root, {"devDependencies": {"helper": "^3"}})
        return raw

    monkeypatch.setattr(pnpm_workspace, "declaration_bytes", race)
    bom, _ = pnpm_lock.read_pnpm_capture(lock, workspace_paths=_PATHS)
    assert "workspace_files" not in bom["depreach"]


def test_limits_and_source_changes_invalidate_the_whole_proof(lock, monkeypatch):
    expected = sum((lock.parent / name).stat().st_size for name in _FILES)
    monkeypatch.setattr(pnpm_workspace, "_MAX_TOTAL", expected - 1)
    assert _proof(lock) is None
    monkeypatch.setattr(pnpm_workspace, "_MAX_TOTAL", expected)
    assert _proof(lock) == _hashes(lock)
    monkeypatch.setattr(pnpm_workspace, "_MAX_IMPORTERS", 2)
    assert _proof(lock) is None
    monkeypatch.setattr(pnpm_workspace, "_MAX_IMPORTERS", 3)
    original = pnpm_workspace.declaration_bytes

    def change_after_read(path, limit):
        raw = original(path, limit)
        if path == lock.parent / _TWO:
            _write(lock.parent / _ONE, {"private": True})
        return raw

    monkeypatch.setattr(pnpm_workspace, "declaration_bytes", change_after_read)
    assert _proof(lock) is None
