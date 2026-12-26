"""Use authored packages only. The optional CLI comes from an explicit offline cache."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from scripts import checked_pnpm
from scripts.ci_data import NpmReleases
from tests.test_check_node import _ENV, node
from tests.test_pnpm_fix_smoke import _archive
from tests.test_pnpm_node_smoke import _TARBALL, _cache_cli, _fixture


_HARNESS = Path(__file__).with_name("check_pnpm_test.cjs").resolve()
_CHECKER = _HARNESS.parents[1] / "scripts" / "check_pnpm.cjs"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _run(node, tmp_path, *args):
    result = subprocess.run([node, *args], env=_ENV, cwd=tmp_path, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=60)
    assert result.stdout == b"" and result.stderr == b"", result.stderr
    return result.returncode


def _scoped(tmp_path):
    root, source = tmp_path / "project", tmp_path / "modules"
    root.mkdir()
    source.mkdir()
    name, version = "@scope/demo", "1.0.0"
    manifest = json.dumps({"name": "app", "version": version, "devDependencies": {name: version}}).encode()
    archive = _archive({"name": name, "version": version, "dependencies": {}})
    sri = "sha512-" + base64.b64encode(hashlib.sha512(archive).digest()).decode()
    lock = f"""lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false
importers:
  .:
    devDependencies:
      '{name}':
        specifier: {version}
        version: {version}
packages:
  '{name}@{version}':
    resolution: {{integrity: {sri}}}
snapshots:
  '{name}@{version}': {{}}
""".encode()
    row = {"name": name, "version": version, "dependencies": {}, "children": {},
           "file": _sha(archive) + ".tgz", "integrity": sri}
    registry = json.dumps({"lock_sha256": _sha(lock), "manifest_sha256": _sha(manifest),
                           "packages": [row], "roots": {name: version}}).encode()
    (root / "package.json").write_bytes(manifest)
    (root / "pnpm-lock.yaml").write_bytes(lock)
    (source / row["file"]).write_bytes(archive)
    (source / "registry.json").write_bytes(registry)
    return root, source, _sha(registry)


def test_checker_refuses_host_entrypoint(node, tmp_path):
    assert _run(node, tmp_path, _CHECKER) == 1
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("mode", ["inputs", "registry"])
def test_checker_contract(node, tmp_path, mode):
    assert _run(node, tmp_path, _HARNESS, mode, *_scoped(tmp_path)) == 0


@pytest.mark.skipif(not _TARBALL.is_absolute(), reason="requires the exact offline pnpm CLI archive")
@pytest.mark.parametrize("side", ["before", "after", "scoped"])
def test_frozen_install_and_graph_validation(node, tmp_path, side):
    tar = shutil.which("tar")
    assert tar
    if side == "scoped":
        root, source, expected = _scoped(tmp_path)
        (source / "pnpm.tgz").write_bytes(_TARBALL.read_bytes())
    else:
        case = _fixture(tmp_path, "passing")
        _cache_cli(case.cache)
        root, source = case.root, tmp_path / "modules" / side
        prepared = checked_pnpm.prepare_modules(
            case.before, case.after, (root / "package.json").read_bytes(), source.parent,
            archive_cache=case.cache, download=False,
            lookup_release=NpmReleases(snapshot=tmp_path / "releases.json").lookup)
        assert prepared["status"] == "prepared", prepared
        expected = prepared[side]["manifest_sha256"]
        case.lock.write_bytes(getattr(case, side))
    assert _run(node, tmp_path, _HARNESS, "install", root, source, expected, tar) == 0
