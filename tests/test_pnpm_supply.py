"""Compare synthetic pnpm v9 declarations with no checkout, registries or package execution."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from scripts import npm_supply, pnpm_lock, pnpm_supply, supply_diff
from tests.test_npm_supply import _digest, _sri
from tests.test_pnpm_lock import WORKSPACE


_PURL = "pkg:npm/leaf@1.2.3"
_URL = "https://registry.npmjs.org/leaf/-/leaf-1.2.3.tgz"
_GATEWAY = "pkg:npm/gateway@2.0.0"
_WORKSPACE = (WORKSPACE.replace("sha512-test", _sri())
              .replace("sha512-fixture-18", _sri(byte=18)).replace("sha512-fixture-19", _sri(byte=19)))


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network, package execution or external processes")

    for api in ("socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(api, forbidden)


def _lock(resolution=None, *, version="1.2.3"):
    if resolution is None:
        resolution = "integrity: " + _sri()
    return f"""lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      gateway: {{specifier: ^2, version: 2.0.0}}
packages:
  gateway@2.0.0:
    resolution: {{integrity: {_sri(byte=1)}}}
  leaf@{version}:
    resolution: {{{resolution}}}
snapshots:
  gateway@2.0.0:
    dependencies:
      leaf: {version}
  leaf@{version}: {{}}
"""


def _read(tmp_path, text, *, include_dev=True):
    path = tmp_path / "pnpm-lock.yaml"
    path.write_bytes(text.encode())
    bom, data = pnpm_lock.read_pnpm_capture(path, include_dev=include_dev)
    assert pnpm_lock.read_pnpm_lock(path, include_dev=include_dev) == bom
    assert bom["depreach"]["input_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    assert data.keys() == {"instances", "tree_complete", "gaps"}
    saved = deepcopy(data)
    rows, gaps = pnpm_supply.capture(data)
    assert data == saved and gaps == sorted(set(gaps))
    assert [r["location"] for r in rows] == sorted(set(r["purl"] for r in rows))
    assert all(r["has_install_script"] is False for r in rows)
    safe = json.dumps([bom, data, rows, gaps])
    assert not any(token in safe for token in ("https://", "sha512-", "private-", "node_modules/"))
    return bom, rows, gaps


def _compare(tmp_path, old, new, **options):
    before = _read(tmp_path, old, **options)[1:]
    after = _read(tmp_path, new, **options)[1:]
    return supply_diff.compare(before, after)


def _event(kind, purl=_PURL):
    return {"kind": kind, "purl": purl, "location": purl, "previous_purl": purl}


def test_capture_and_inventory_share_exactly_one_read_and_parse(tmp_path, monkeypatch):
    path = tmp_path / "pnpm-lock.yaml"
    path.write_bytes(_lock().encode())
    reads, documents = [], []
    original, parse = Path.open, pnpm_lock._LockLoader.get_single_data

    def only_input(location, *args, **kwargs):
        assert location == path and not reads
        reads.append(location)
        return original(location, *args, **kwargs)

    def single_document(loader):
        documents.append(loader)
        return parse(loader)

    monkeypatch.setattr(Path, "open", only_input)
    monkeypatch.setattr(pnpm_lock._LockLoader, "get_single_data", single_document)
    bom, data = pnpm_lock.read_pnpm_capture(path)
    assert reads == [path] and len(documents) == 1
    assert bom["depreach"]["completeness"] == "complete" and data["tree_complete"] is True
    rows, gaps = pnpm_supply.capture(data)
    assert not gaps and len(rows) == 2
    gateway, leaf = rows
    assert gateway["purl"] == _GATEWAY and leaf["purl"] == _PURL
    assert leaf["integrity"] == {"sha512": [_digest("sha512").hex()]}
    assert leaf["source_sha256"] != npm_supply._sha("https://registry.npmjs.org")
    assert leaf["tarball_sha256"] != npm_supply._sha(_URL)
    assert supply_diff.compare((rows, gaps), (rows, gaps)) == {
        "compared": 2, "added": 0, "removed": 0, "gaps": [], "events": []}


def test_shared_transitive_descriptor_across_aliases_and_peer_contexts(tmp_path):
    bom, rows, gaps = _read(tmp_path, _WORKSPACE)
    assert len(bom["components"]) == 5 and len(rows) == 4 and not gaps
    plugin = "pkg:npm/%40org/plugin@1.0.0"
    assert [item["purl"] for item in rows].count(plugin) == 1
    prod, rows, gaps = _read(tmp_path, _WORKSPACE, include_dev=False)
    assert len(prod["components"]) == 4 and len(rows) == 3 and not gaps
    assert {row["purl"] for row in rows} == {plugin, "pkg:npm/host@18.0.0", "pkg:npm/host@19.0.0"}
    changed = _WORKSPACE.replace(_sri(), _sri(byte=6), 1)
    assert _compare(tmp_path, _WORKSPACE, changed)["events"] == [_event("integrity_changed", plugin)]
    changed = _WORKSPACE.replace(_sri(byte=19), _sri(byte=21))
    assert _compare(tmp_path, _WORKSPACE, changed, include_dev=False)["events"] == [
        _event("integrity_changed", "pkg:npm/host@19.0.0")]
    changed_dev = _sri(byte=6).join(_WORKSPACE.rsplit(_sri(), 1))
    assert _compare(tmp_path, _WORKSPACE, changed_dev, include_dev=False)["events"] == []
    assert _compare(tmp_path, _WORKSPACE, changed_dev)["events"] == [
        _event("integrity_changed", "pkg:npm/helper@3.2.0")]


@pytest.mark.parametrize("reverse", [True, False])
def test_implicit_and_explicit_declarations_differ_without_asserting_effective_origin(tmp_path, reverse):
    implicit = _lock()
    explicit = _lock(f"integrity: {_sri()}, tarball: {_URL}")
    _, rows, gaps = _read(tmp_path, explicit)
    assert not gaps
    assert rows[-1]["source_sha256"] == npm_supply._sha("https://registry.npmjs.org")
    assert rows[-1]["tarball_sha256"] == npm_supply._sha(_URL)
    old, new = (explicit, implicit) if reverse else (implicit, explicit)
    result = _compare(tmp_path, old, new)
    assert result == {"compared": 2, "added": 0, "removed": 0, "gaps": [], "events": [_event("source_changed")]}
    assert not _compare(tmp_path, explicit, explicit)["events"]


@pytest.mark.parametrize("resolution,kinds,gaps", [
    (f"integrity: {_sri(byte=42)}", ["integrity_changed"], []),
    (f"integrity: {_sri(byte=42)}, tarball: {_URL}", ["integrity_changed", "source_changed"], []),
    ("", ["integrity_removed"], ["npm_integrity_missing", "npm_strong_integrity_missing", "pnpm_inventory_incomplete"]),
    (f"integrity: {_sri('sha1')}", ["integrity_removed"], ["npm_strong_integrity_missing"]),
    (f"integrity: {_sri('sha256')}", [], ["npm_integrity_incomparable"]),
    ("integrity: private-broken", [], ["npm_integrity_invalid", "npm_strong_integrity_missing"]),
    ("integrity: " + "x" * 4097, [], ["npm_strong_integrity_missing", "npm_supply_limit"]),
])
def test_transitive_integrity_evidence_and_unconfirmed_digests(tmp_path, resolution, kinds, gaps):
    result = _compare(tmp_path, _lock(), _lock(resolution))
    assert result["compared"] == 2 and result["gaps"] == gaps
    assert result["events"] == [_event(kind) for kind in kinds]


def test_updates_change_release_key_instead_of_reporting_unrelated_digests_or_scripts(tmp_path):
    changed = _lock(f"integrity: {_sri(byte=7)}", version="1.2.4").replace(
        "  leaf@1.2.4:\n", "  leaf@1.2.4:\n    requiresBuild: true\n    hasInstallScript: true\n")
    assert _compare(tmp_path, _lock(), changed) == {
        "compared": 1, "added": 1, "removed": 1, "gaps": [], "events": []}


@pytest.mark.parametrize("resolution", [
    "tarball: 'https://private-user:private-password@private-mirror.invalid/file?q=private-query'",
    "tarball: https://registry.npmjs.org/other/-/other-1.2.3.tgz",
    "tarball: ../private-local", "tarball: [unknown]", "directory: private-source", "revision: private-commit",
])
def test_untrusted_sources_cannot_enter_the_pairs_but_other_evidence_survives(tmp_path, resolution):
    text = _lock(f"integrity: {_sri()}, {resolution}")
    _, rows, gaps = _read(tmp_path, text)
    assert [row["purl"] for row in rows] == [_GATEWAY]
    assert gaps == ["pnpm_inventory_incomplete", "pnpm_source_unmodeled"]
    result = _compare(tmp_path, _lock(), text.replace(_sri(byte=1), _sri(byte=2)))
    assert result["events"] == [_event("integrity_changed", _GATEWAY)]


def test_missing_package_and_disconnected_graph_are_explicit_gaps(tmp_path):
    data = _lock().replace("  leaf@1.2.3:\n    resolution: {integrity: " + _sri() + "}\n", "")
    _, rows, gaps = _read(tmp_path, data)
    assert [row["purl"] for row in rows] == [_GATEWAY]
    assert gaps == ["pnpm_inventory_incomplete", "pnpm_package_metadata_missing"]
    disconnected = _lock().replace("      leaf: 1.2.3", "      leaf: 1.0.0")
    _, rows, gaps = _read(tmp_path, disconnected)
    assert len(rows) == 2 and gaps == ["pnpm_inventory_incomplete"]
    _, rows, gaps = _read(tmp_path, disconnected, include_dev=False)
    assert len(rows) == 1 and gaps == ["pnpm_inventory_incomplete"]


def test_distinct_lock_keys_with_one_normalized_identity_are_ambiguous(tmp_path):
    text = _lock().replace("snapshots:", "  Leaf@1.2.3:\n    resolution: {integrity: " + _sri(byte=9)
                           + "}\nsnapshots:\n  Leaf@1.2.3: {}")
    text = text.replace("      leaf: 1.2.3", "      leaf: 1.2.3\n      Leaf: 1.2.3")
    bom, rows, gaps = _read(tmp_path, text)
    assert len(bom["components"]) == 3 and [row["purl"] for row in rows] == [_GATEWAY]
    assert gaps == ["npm_identity_invalid", "pnpm_inventory_incomplete"]


def test_no_observations_when_every_declaration_is_external(tmp_path):
    text = _lock("tarball: file:private-archive").replace(
        "integrity: " + _sri(byte=1), "tarball: file:private-gateway")
    bom, rows, gaps = _read(tmp_path, text)
    assert not bom["components"] and not rows
    assert gaps == ["npm_inventory_invalid", "pnpm_inventory_incomplete", "pnpm_source_unmodeled"]
    assert not _compare(tmp_path, _lock(), text)["removed"]


def test_capture_limits_do_not_truncate_ordinary_inventory_or_claim_package_removal(tmp_path, monkeypatch):
    before = _read(tmp_path, _lock())[1:]
    monkeypatch.setattr(pnpm_supply, "_LIMIT", 1)
    bom, rows, gaps = _read(tmp_path, _lock())
    assert len(bom["components"]) == 2 and not rows and "npm_supply_limit" in gaps
    assert supply_diff.compare(before, (rows, gaps))["removed"] == 0


def test_internal_capture_rejects_duplicate_rows_unknown_gaps_and_private_data(tmp_path):
    path = tmp_path / "pnpm-lock.yaml"
    path.write_bytes(_lock().encode())
    _, data = pnpm_lock.read_pnpm_capture(path)
    rows = data["instances"]
    for bad in (None, {}, {**data, "tree_complete": 1}, {**data, "instances": [rows[0], rows[0]]},
                {**data, "gaps": ["private-value"]}, {**data, "instances": [{**rows[0], "resolved": "private-url"}]},
                {**data, "instances": [{**rows[0], "source_sha256": "private-source"}]},
                {**data, "instances": [{**rows[0], "integrity": {"sha512": ["private-hash"]}}]}):
        assert pnpm_supply.capture(bad) == ([], ["npm_inventory_invalid"])
