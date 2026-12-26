"""Synthetic Yarn documents. Never run yarn or inspect workspace directories."""
import hashlib
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import yarn_lock
from scripts.discovery import DependencyPaths
from scripts.yarn_lock import read_yarn_lock


MANIFEST = {
    "dependencies": {"left": "^1", "right": "^2", "renamed": "npm:@org/real@^3"},
    "devDependencies": {"helper": "^4"},
}
CLASSIC = """# yarn lockfile v1
left@^1:
  version "1.1.0"
  resolved "https://registry.yarnpkg.com/left/-/left-1.1.0.tgz#abc"
  integrity sha512-fixture==
  dependencies:
    leaf "^1"

right@^2:
  version "2.0.1"
  resolved "https://registry.npmjs.org/right/-/right-2.0.1.tgz"
  dependencies:
    leaf "^2"

"renamed@npm:@org/real@^3":
  version "3.2.1"
  resolved "https://registry.npmjs.org/@org/real/-/real-3.2.1.tgz"

helper@^4:
  version "4.0.0"
  resolved "https://registry.npmjs.org/helper/-/helper-4.0.0.tgz"
  dependencies:
    leaf "~1.1.0"

leaf@^1, "leaf@~1.1.0":
  version "1.1.2"
  resolved "https://registry.npmjs.org/leaf/-/leaf-1.1.2.tgz"

leaf@^2:
  version "2.2.2"
  resolved "https://registry.npmjs.org/leaf/-/leaf-2.2.2.tgz"
"""
BERRY = """__metadata:
  version: 8
  cacheKey: 10c0

"root@workspace:.":
  version: 0.0.0-use.local
  resolution: "root@workspace:."
  dependencies:
    left: "npm:^1"
    right: "npm:^2"
    renamed: "npm:@org/real@^3"
    helper: "npm:^4"
  linkType: soft

"left@npm:^1":
  version: 1.1.0
  resolution: "left@npm:1.1.0"
  dependencies:
    leaf: "npm:^1"
  linkType: hard

"right@npm:^2":
  version: 2.0.1
  resolution: "right@npm:2.0.1"
  dependencies:
    leaf: "npm:^2"

"renamed@npm:@org/real@^3":
  version: 3.2.1
  resolution: "@org/real@npm:3.2.1"

"helper@npm:^4":
  version: 4.0.0
  resolution: "helper@npm:4.0.0"
  dependencies:
    leaf: "npm:~1.1.0"

"leaf@npm:^1, leaf@npm:~1.1.0":
  version: 1.1.2
  resolution: "leaf@npm:1.1.2"

"leaf@npm:^2":
  version: 2.2.2
  resolution: "leaf@npm:2.2.2"
"""


@pytest.fixture(autouse=True)
def forbid_external(monkeypatch):
    # Windows may query host metadata through the system shell on first use.
    from packaging.markers import default_environment
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No processes or network during Yarn inventory")
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)


def inventory(root, text, manifest=MANIFEST, **options):
    lock = root / "yarn.lock"
    file = root / "package.json"
    raw = text.encode("utf-8")
    lock.write_bytes(raw)
    if manifest is not None:
        file.write_text(json.dumps(manifest), encoding="utf-8")
    bom = read_yarn_lock(lock, **options)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    meta = bom["depreach"]
    assert meta["provider"] == "yarn" and meta["evidence"] == "lockfile"
    assert meta["installed_tree_verified"] is meta["source_artifacts_verified"] is False
    assert meta["lockfile_sha256"] == hashlib.sha256(raw).hexdigest()
    digest = hashlib.sha256(file.read_bytes()).hexdigest() if manifest is not None else None
    assert meta["manifest_sha256"] == digest
    refs = {r["bom-ref"] for r in bom["components"]}
    assert len(refs) == len(bom["components"])
    refs.add(bom["metadata"]["component"]["bom-ref"])
    for row in bom["dependencies"]:
        assert row["ref"] in refs and refs.issuperset(row["dependsOn"])
    return bom


def purls(bom):
    return {entry["bom-ref"]: entry["purl"] for entry in bom["components"]}


@pytest.mark.parametrize(("text", "version"), [(CLASSIC, "1"), (BERRY, "8")])
def test_real_lock_identity_per_version_grouped_descriptors_and_aliases(tmp_path, text, version):
    bom = inventory(tmp_path, text)
    meta = bom["depreach"]
    assert meta["lockfile_version"] == version
    assert meta["completeness"] == "complete" and not meta["reasons"]
    assert len(bom["components"]) == 6 and len(meta["importers"]) == 1
    direct = {row["name"]: row for row in meta["importers"][0]["dependencies"]}
    packages = purls(bom)
    assert packages[direct["renamed"]["ref"]] == "pkg:npm/%40org/real@3.2.1"
    assert direct["helper"]["kind"] == "devDependencies"
    assert "renamed" not in repr(bom["components"])
    paths = DependencyPaths(bom)
    leaves = {pkg: ref for ref, pkg in packages.items() if "/leaf@" in pkg}
    small, large = leaves["pkg:npm/leaf@1.1.2"], leaves["pkg:npm/leaf@2.2.2"]
    assert small != large
    assert paths.parents[small] == {direct["left"]["ref"], direct["helper"]["ref"]}
    assert paths.parents[large] == {direct["right"]["ref"]}
    assert [s["purl"] for s in paths.path(large)["steps"]] == [
        "pkg:npm/right@2.0.1", "pkg:npm/leaf@2.2.2",
    ]
    assert inventory(tmp_path, text) == bom


@pytest.mark.parametrize("text", [CLASSIC, BERRY])
def test_production_filter_preserves_shared_instances_and_tracks_both_inputs(tmp_path, text):
    all_bom = inventory(tmp_path, text)
    prod = inventory(tmp_path, text, include_dev=False)
    assert not prod["depreach"]["reasons"] and prod["depreach"]["include_dev"] is False
    assert purls(prod) == {ref: name for ref, name in purls(all_bom).items() if "/helper@" not in name}
    changed = inventory(tmp_path, text, {**MANIFEST, "scripts": {"prepare": "do not execute"}})
    assert changed["depreach"]["input_sha256"] != all_bom["depreach"]["input_sha256"]
    assert changed["depreach"]["lockfile_sha256"] == all_bom["depreach"]["lockfile_sha256"]
    assert "do not execute" not in json.dumps(changed)


@pytest.mark.parametrize("text", [CLASSIC, BERRY])
def test_offline_ci_reports_only_the_affected_transitive_version(tmp_path, text):
    from scripts.ci import main
    root = tmp_path / "source"
    root.mkdir()
    inventory(root, text)
    snapshot, output = tmp_path / "advisories.json", tmp_path / "report"
    snapshot.write_text(json.dumps([{"id": "TEST-1", "affected": [
        {"package": {"ecosystem": "npm", "name": "leaf"}, "versions": ["2.2.2"]},
    ]}]), encoding="utf-8")
    assert main([str(root), "--offline", "--omit-dev", "--advisories", str(snapshot),
                 "--fail-on", "any", "--output", str(output)]) == 1
    summary = json.loads((output / "summary.json").read_bytes())
    assert summary["projects_scanned"] == 1 and summary["versions_checked"] == 5
    assert summary["projects"][0]["provider"] == "yarn"
    finding, = json.loads((output / "findings.json").read_bytes())
    assert finding["purl"] == "pkg:npm/leaf@2.2.2" and finding["manifest"] == "yarn.lock"
    assert finding["reachability"]["status"] == "unsupported"
    assert finding["reachability"]["is_reachable"] is None
    path, = finding["dependency_paths"]
    assert [step["purl"] for step in path["steps"]] == ["pkg:npm/right@2.0.1", "pkg:npm/leaf@2.2.2"]


def test_classic_missing_manifest_leaves_roots_unknown_but_keeps_lock_edges(tmp_path):
    bom = inventory(tmp_path, CLASSIC, None, include_dev=False)
    assert len(bom["components"]) == 6
    assert not bom["depreach"]["importers"]
    assert {"dev_scope_not_distinguishable", "yarn_manifest_missing"}.issubset(bom["depreach"]["reasons"])
    assert len(bom["dependencies"]) == 3
    assert all(DependencyPaths(bom).path(ref)["status"] == "unknown" for ref in purls(bom))


@pytest.mark.parametrize("version", ["4", "5", "6", "7", "8", "9", "10"])
def test_berry_workspace_root_without_manifest_does_not_infer_dev_scope(tmp_path, version):
    text = BERRY.replace("version: 8", "version: " + version)
    bom = inventory(tmp_path, text, None)
    assert bom["depreach"]["lockfile_version"] == version
    assert len(bom["components"]) == 6
    assert len(bom["depreach"]["importers"][0]["dependencies"]) == 4
    assert "dev_scope_not_distinguishable" in inventory(tmp_path, text, None, include_dev=False)["depreach"]["reasons"]


def test_workspace_is_an_importer_and_no_external_files_are_inspected(tmp_path, monkeypatch):
    text = BERRY.replace('    left: "npm:^1"', '    sub: "workspace:*"') + """
"sub@workspace:*, sub@workspace:packages/sub":
  version: 0.0.0-use.local
  resolution: "sub@workspace:packages/sub"
  dependencies:
    left: "npm:^1"
  linkType: soft
"""
    original = Path.open

    def only_inputs(path, *args, **kwargs):
        assert path in {tmp_path / "package.json", tmp_path / "yarn.lock"}
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", only_inputs)
    bom = inventory(tmp_path, text, None)
    assert all("sub" not in pkg for pkg in purls(bom).values())
    main, sub = bom["depreach"]["importers"]
    assert main["path"] == "." and sub["path"] == "packages/sub"
    assert sub["dependencies"][0]["name"] == "left"
    assert "yarn_local_reference" in bom["depreach"]["reasons"]


@pytest.mark.parametrize("spec", [
    "workspace:*", "file:../secret.tgz", "link:../secret", "portal:/secret",
    "git+https://secret.invalid/lib", "https://secret.invalid/dep.tgz", "secret/repo",
    "patch:alias@npm%3A1.0.0#../secret",
])
@pytest.mark.parametrize("classic", [True, False])
def test_untrusted_or_local_descriptor_never_creates_npm_component(tmp_path, spec, classic):
    if classic:
        text = f'# yarn lockfile v1\n"dep@{spec}":\n  version "1.0.0"\n'
    else:
        text = f'__metadata:\n  version: 8\n"dep@{spec}":\n  version: 1.0.0\n  resolution: "dep@npm:1.0.0"\n'
    bom = inventory(tmp_path, text, {"dependencies": {"dep": spec}})
    assert not bom["components"] and not bom["dependencies"]
    assert bom["depreach"]["completeness"] == "unknown"
    assert "secret" not in json.dumps(bom)


@pytest.mark.parametrize("source", [
    "git+ssh://secret.invalid/lib", "https://secret.invalid/dep/-/dep-1.0.0.tgz",
    "https://registry.npmjs.org/other/-/other-1.0.0.tgz",
    "https://registry.npmjs.org/dep/-/dep-2.0.0.tgz",
    "https://registry.npmjs.org@secret.invalid/dep/-/dep-1.0.0.tgz",
])
def test_classic_noncanonical_or_conflicting_resolution_is_not_registry_evidence(tmp_path, source):
    text = f'# yarn lockfile v1\ndep@^1:\n  version "1.0.0"\n  resolved "{source}"'
    bom = inventory(tmp_path, text, {"dependencies": {"dep": "^1"}})
    assert not bom["components"] and "yarn_source_unmodeled" in bom["depreach"]["reasons"]
    assert source not in json.dumps(bom)


@pytest.mark.parametrize("resolution", [
    "left@file:../secret", "left@npm:1.1.0::__archiveUrl=https://secret.invalid/dep.tgz",
    "left@git+ssh://secret.invalid/dep", "left@npm:1.9.9", "other@npm:1.1.0",
])
def test_berry_resolution_must_match_exact_name_version_and_protocol(tmp_path, resolution):
    bom = inventory(tmp_path, BERRY.replace("left@npm:1.1.0", resolution))
    assert "pkg:npm/left@1.1.0" not in purls(bom).values()
    assert "yarn_resolution_mismatch" in bom["depreach"]["reasons"]
    assert "secret" not in json.dumps(bom)


def test_semver_compatible_but_different_specifier_never_borrows_a_target(tmp_path):
    text = BERRY.replace('    leaf: "npm:^2"', '    leaf: "npm:>=2"')
    bom = inventory(tmp_path, text)
    assert "missing_dependency" in bom["depreach"]["reasons"]
    ref = next(ref for ref, pkg in purls(bom).items() if pkg == "pkg:npm/leaf@2.2.2")
    assert DependencyPaths(bom).path(ref)["status"] == "unknown"


def test_conflicting_normalized_descriptors_keep_versions_without_an_invented_edge(tmp_path):
    text = BERRY + """
"leaf@^2":
  version: 2.3.0
  resolution: "leaf@npm:2.3.0"
"""
    bom = inventory(tmp_path, text)
    assert "ambiguous_dependency" in bom["depreach"]["reasons"]
    refs = [ref for ref, pkg in purls(bom).items() if "leaf@2" in pkg]
    assert len(refs) == 2 and all(DependencyPaths(bom).path(ref)["status"] == "unknown" for ref in refs)


@pytest.mark.parametrize("first", [True, False])
def test_non_registry_resolution_blocks_same_normalized_descriptor_either_order(tmp_path, first):
    bad = '"leaf@^2":\n  version: 2.2.2\n  resolution: "leaf@file:local"\n'
    text = bad + BERRY if first else BERRY + bad
    bom = inventory(tmp_path, text)
    ref = next(ref for ref, pkg in purls(bom).items() if pkg == "pkg:npm/leaf@2.2.2")
    assert "ambiguous_dependency" in bom["depreach"]["reasons"]
    assert DependencyPaths(bom).path(ref)["status"] == "unknown"


def test_two_spellings_of_one_descriptor_group_are_unambiguous(tmp_path):
    bom = inventory(tmp_path, BERRY.replace('"leaf@npm:^2":', '"leaf@npm:^2, leaf@^2":'))
    assert not bom["depreach"]["reasons"]


def test_mismatched_application_name_does_not_confirm_a_workspace_root(tmp_path):
    bom = inventory(tmp_path, BERRY, {**MANIFEST, "name": "another-app"})
    assert "yarn_manifest_mismatch" in bom["depreach"]["reasons"]
    assert not bom["depreach"]["importers"][0]["dependencies"]


def test_manifest_disagreement_and_out_of_range_lock_never_resolve_edges(tmp_path):
    text = BERRY.replace("leaf@npm:^2", "leaf@npm:^3").replace('leaf: "npm:^2"', 'leaf: "npm:^3"')
    manifest = {**MANIFEST, "dependencies": {**MANIFEST["dependencies"], "right": "^1"}}
    bom = inventory(tmp_path, text, manifest)
    assert {"yarn_manifest_mismatch", "yarn_range_mismatch"}.issubset(bom["depreach"]["reasons"])
    for ref, pkg in purls(bom).items():
        if "leaf@2" in pkg or "/right@" in pkg:
            assert DependencyPaths(bom).path(ref)["status"] == "unknown"


def test_peer_and_optional_conditions_are_gaps_and_cycles_terminate(tmp_path):
    text = BERRY.replace('  resolution: "leaf@npm:2.2.2"', """  resolution: "leaf@npm:2.2.2"
  dependencies:
    right: "npm:^2"
  peerDependencies:
    peer: "^1"
  dependenciesMeta:
    right:
      optional: true""")
    bom = inventory(tmp_path, text)
    assert len(bom["components"]) == 6
    assert {"yarn_peers_unverified", "yarn_install_conditions_unverified"}.issubset(bom["depreach"]["reasons"])


@pytest.mark.parametrize("text", [
    "", "# yarn lockfile v2\nfoo@^1:\n  version '1.0.0'",
    CLASSIC + 'left@^1:\n  version "1.2.3"',
    CLASSIC + 'leaf@^1, leaf@~1:\n  version "1.2.3"',
    CLASSIC + '  version "2.2.2"', CLASSIC + '  dependencies:\n    x "1"\n    x "2"',
    CLASSIC + '      x "deep"', CLASSIC + '  x !tag value', CLASSIC + '  x &anchor',
    BERRY.replace("version: 8", "version: 999"), BERRY.replace("version: 8", "version: []"),
    BERRY + "---\nsecond: document",
    BERRY + "__metadata: {version: 8}", BERRY + '"leaf@npm:^1": {}',
    BERRY + "bad: {x: 1, x: 2}", BERRY + "bad: !!python/object/apply:os.system ['never-run']",
    BERRY + "bad: !custom value", BERRY + "bad: &alias [1]\nnext: *alias",
    BERRY + "bad: {<<: {merged: true}}", BERRY + "bad: {[a,b]: 1}",
    BERRY + "bad: " + "[" * 100 + "1" + "]" * 100,
    BERRY + "bad: " + "x" * 8193, BERRY.replace("root@workspace:.", "root@workspace:../secret"),
])
def test_unsupported_unsafe_or_duplicate_input_rejected(tmp_path, text):
    with pytest.raises(ValueError):
        inventory(tmp_path, text)


@pytest.mark.parametrize("manifest", [
    '{"dependencies": {"dep": "1", "dep": "2"}}', '{"test":NaN}', "[]", '{"dependencies":null}',
    '{"nested":' + "[" * 100 + "1" + "]" * 100 + "}",
])
def test_manifest_must_be_bounded_json_without_duplicate_keys(tmp_path, manifest):
    (tmp_path / "package.json").write_text(manifest, encoding="utf-8")
    with pytest.raises(ValueError):
        inventory(tmp_path, CLASSIC, None)


@pytest.mark.parametrize("limit", ["_MAX_BYTES", "_MAX_EDGES", "_MAX_NODES", "_MAX_DEPTH", "_MAX_GRAPH_DEPTH"])
def test_budgets_are_hard_limits(tmp_path, monkeypatch, limit):
    monkeypatch.setattr(yarn_lock, limit, 1)
    with pytest.raises(ValueError, match="limit"):
        inventory(tmp_path, BERRY)


@pytest.mark.parametrize("relative", [".", "package.json", "yarn.lock"])
def test_reject_links_to_the_lock_manifest_or_project_root(tmp_path, monkeypatch, relative):
    original = Path.lstat

    def fake_link(path):
        return SimpleNamespace(st_mode=stat.S_IFLNK) if path == tmp_path / relative else original(path)

    monkeypatch.setattr(Path, "lstat", fake_link)
    with pytest.raises(ValueError, match="linked"):
        inventory(tmp_path, CLASSIC)
