"""Synthetic pnpm snapshots. Never invoke pnpm or read importer files."""
import hashlib
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import pnpm_lock
from scripts.pnpm_lock import read_pnpm_lock


WORKSPACE = """lockfileVersion: '9.0'
settings:
  autoInstallPeers: true
importers:
  .:
    devDependencies:
      helper:
        specifier: ^3
        version: 3.2.0
  apps/one:
    dependencies:
      '@org/plugin':
        specifier: ^1
        version: 1.0.0(host@18.0.0)
  apps/two:
    dependencies:
      alias:
        specifier: npm:@org/plugin@1
        version: '@org/plugin@1.0.0(host@19.0.0)'
packages:
  '@org/plugin@1.0.0':
    resolution: {integrity: sha512-test}
    peerDependencies:
      host: 18 || 19
  host@18.0.0:
    resolution: {integrity: sha512-fixture-18}
  host@19.0.0:
    resolution: {integrity: sha512-fixture-19}
  helper@3.2.0:
    resolution: {integrity: sha512-test}
snapshots:
  '@org/plugin@1.0.0(host@18.0.0)':
    dependencies:
      host: 18.0.0
  '@org/plugin@1.0.0(host@19.0.0)':
    dependencies:
      host: 19.0.0
  host@18.0.0: {}
  host@19.0.0: {}
  helper@3.2.0:
    dependencies:
      host: 18.0.0
"""


def inventory(tmp_path, text=WORKSPACE, **options):
    path = tmp_path / "pnpm-lock.yaml"
    raw = text.encode("utf-8")
    path.write_bytes(raw)
    result = read_pnpm_lock(path, **options)
    assert result["bomFormat"] == "CycloneDX" and result["specVersion"] == "1.5"
    meta = result["depreach"]
    assert meta["provider"] == "pnpm" and meta["evidence"] == "lockfile"
    assert meta["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert meta["installed_tree_verified"] is meta["source_artifacts_verified"] is False
    refs = {item["bom-ref"] for item in result["components"]}
    assert len(refs) == len(result["components"])
    refs.add(result["metadata"]["component"]["bom-ref"])
    for row in result["dependencies"]:
        assert row["ref"] in refs and refs.issuperset(row["dependsOn"])
    return result


def test_importers_preserve_peer_context_and_name_aliases(tmp_path):
    bom = inventory(tmp_path)
    meta = bom["depreach"]
    assert meta["completeness"] == "complete" and not meta["reasons"]
    assert len(bom["components"]) == 5
    purls = {row["bom-ref"]: row["purl"] for row in bom["components"]}
    graph = {row["ref"]: row["dependsOn"] for row in bom["dependencies"]}
    origins = {item["path"]: item["dependencies"][0] for item in meta["importers"]}
    left, right = origins["apps/one"]["ref"], origins["apps/two"]["ref"]
    assert left != right
    assert purls[left] == purls[right] == "pkg:npm/%40org/plugin@1.0.0"
    assert origins["apps/two"]["name"] == "alias"
    assert origins["."]["kind"] == "devDependencies"
    assert set(graph[bom["metadata"]["component"]["bom-ref"]]) == {left, right, origins["."]["ref"]}
    assert [purls[ref] for ref in graph[left]] == ["pkg:npm/host@18.0.0"]
    assert [purls[ref] for ref in graph[right]] == ["pkg:npm/host@19.0.0"]
    assert inventory(tmp_path) == bom


def test_prod_only_keeps_shared_dependencies_and_stable_refs(tmp_path):
    all_components = inventory(tmp_path)["components"]
    prod = inventory(tmp_path, include_dev=False)
    assert prod["depreach"]["include_dev"] is False and not prod["depreach"]["reasons"]
    assert len(prod["components"]) == 4
    assert prod["components"] == [row for row in all_components if row["name"] != "helper"]
    assert prod["depreach"]["importers"][0] == {"path": ".", "dependencies": []}


def test_snapshot_edges_not_inferred_from_peer_suffix(tmp_path):
    data = WORKSPACE.replace("    dependencies:\n      host: 19.0.0", "    optional: true")
    bom = inventory(tmp_path, data)
    origin = bom["depreach"]["importers"][2]["dependencies"][0]["ref"]
    assert not any(row["ref"] == origin for row in bom["dependencies"])
    assert {"pnpm_peer_unresolved", "pnpm_disconnected_snapshot", "pnpm_optional_installation_unknown"
            }.issubset(bom["depreach"]["reasons"])


def test_optional_peer_absent_is_not_required(tmp_path):
    data = WORKSPACE.replace("host: 18 || 19", """host: 18 || 19
      absent: 1
    peerDependenciesMeta:
      absent:
        optional: true""")
    assert not inventory(tmp_path, data)["depreach"]["reasons"]


def test_mismatched_importer_and_missing_exact_snapshot(tmp_path):
    text = WORKSPACE.replace("specifier: ^1", "specifier: ^2").replace("host: 19.0.0", "host: 19.1.0")
    meta = inventory(tmp_path, text)["depreach"]
    assert meta["completeness"] == "partial"
    assert {"pnpm_declaration_mismatch", "missing_dependency", "pnpm_disconnected_snapshot"
            }.issubset(meta["reasons"])


def test_nested_peer_suffix_and_cycle_are_bounded(tmp_path):
    text = """lockfileVersion: 9.0
importers:
  .:
    dependencies:
      one: {specifier: '^1', version: 1.0.0(two@2.0.0(three@3.0.0))}
snapshots:
  one@1.0.0(two@2.0.0(three@3.0.0)):
    dependencies:
      two: 2.0.0(three@3.0.0)
  two@2.0.0(three@3.0.0):
    dependencies:
      cycle: one@1.0.0(two@2.0.0(three@3.0.0))
"""
    bom = inventory(tmp_path, text)
    assert len(bom["dependencies"]) == 3 and len(bom["components"]) == 2
    assert "pnpm_package_metadata_missing" in bom["depreach"]["reasons"]


def test_links_and_url_resolutions_are_never_followed_or_exported(tmp_path, monkeypatch):
    text = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      local: {specifier: 'workspace:*', version: 'link:../secret'}
      tarball: {specifier: './secret.tgz', version: 'file:./secret.tgz'}
      external: {specifier: '1', version: '1.0.0'}
packages:
  external@1.0.0:
    resolution: {tarball: 'https://secret.invalid/package.tgz'}
snapshots:
  external@1.0.0: {}
"""
    original = Path.open

    def only_lockfile(path, *args, **kwargs):
        assert path == tmp_path / "pnpm-lock.yaml"
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", only_lockfile)
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("unexpected process"))
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: pytest.fail("unexpected connection"))
    bom = inventory(tmp_path, text)
    assert "secret" not in json.dumps(bom)
    assert not bom["components"] and not bom["dependencies"]
    assert bom["depreach"]["completeness"] == "unknown"
    assert {"pnpm_local_reference", "pnpm_source_unmodeled"}.issubset(bom["depreach"]["reasons"])


def test_metadata_only_does_not_invent_a_snapshot(tmp_path):
    text = WORKSPACE.split("snapshots:")[0]
    bom = inventory(tmp_path, text)
    assert not bom["components"] and "pnpm_metadata_without_snapshot" in bom["depreach"]["reasons"]


@pytest.mark.parametrize("text", [
    "lockfileVersion: '6.0'\nimporters: {.: {}}",
    "lockfileVersion: '9.0'\nimporters: {}",
    "lockfileVersion: '9.0'\nimporters: {.: []}",
    WORKSPACE + "\n---\nsecond: document",
    WORKSPACE + "\nlockfileVersion: '9.0'",
    WORKSPACE + "\nkey: {one: 2, one: 3}",
    WORKSPACE + "\nkey: !!python/object/apply:os.system ['never-run-this']",
    WORKSPACE + "\nkey: !custom field",
    WORKSPACE + "\nkey: &data [value]\nother: *data",
    WORKSPACE + "\nkey: *undefined",
    WORKSPACE + "\nkey: {<<: {merged: true}}",
    WORKSPACE + "\nkey: {[complex, key]: value}",
    WORKSPACE + "\nkey: " + "[" * 100 + "1" + "]" * 100,
    WORKSPACE + "\nkey: " + "x" * 8193,
    WORKSPACE.replace("apps/one:", "../outside:"),
    WORKSPACE.replace("apps/one:", "C:/outside:"),
    WORKSPACE.replace("apps/one:", "apps//one:"),
])
def test_malformed_unsafe_or_unsupported_yaml_rejected(tmp_path, text):
    with pytest.raises(ValueError):
        inventory(tmp_path, text)


@pytest.mark.parametrize("field", ["_MAX_BYTES", "_MAX_NODES"])
def test_budgets_are_hard_limits(tmp_path, monkeypatch, field):
    monkeypatch.setattr(pnpm_lock, field, 10)
    with pytest.raises(ValueError, match="limit"):
        inventory(tmp_path)


def test_linked_path_rejected_before_open(tmp_path, monkeypatch):
    original = Path.lstat

    def fake_link(path):
        return SimpleNamespace(st_mode=stat.S_IFLNK) if path == tmp_path else original(path)

    monkeypatch.setattr(Path, "lstat", fake_link)
    with pytest.raises(ValueError, match="linked"):
        read_pnpm_lock(tmp_path / "pnpm-lock.yaml")
