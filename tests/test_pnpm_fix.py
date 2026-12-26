"""Handwritten pnpm v9 lock documents and synthetic npm release records."""
import copy
import hashlib
import json

import pytest

from scripts import pnpm_fix
from scripts.pnpm_lock import read_pnpm_lock
from scripts.remediation import build_plan
from tests.test_npm_fix import dist, release


OLD, NEW = "1.0.0", "1.0.1"
CHILD = "@org/plugin"
OLD_SHA = dist(CHILD, OLD)["integrity"]
NEW_SHA = dist(CHILD, NEW)["integrity"]
LOCK = f"""lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      bridge:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      helper:
        specifier: ~2.3.4
        version: 2.3.4

packages:

  '@org/plugin@1.0.0':
    resolution: {{integrity: {OLD_SHA}}}
  bridge@1.0.0:
    resolution: {{integrity: {dist('bridge', OLD)['integrity']}}}
  helper@2.3.4:
    resolution: {{integrity: {dist('helper', '2.3.4')['integrity']}}}
  other@1.0.0:
    resolution:
      integrity: '{dist('other', OLD)['integrity']}'

snapshots:
  # Проверка @org/plugin@1.0.0 {OLD_SHA}
  "@org/plugin@1.0.0":
    dependencies:
      other: 1.0.0
  bridge@1.0.0:
    dependencies:
      '@org/plugin': '1.0.0'  # 1.0.0
  helper@2.3.4:
    dependencies:
      '@org/plugin': 1.0.0
  other@1.0.0: {{}}
"""
MANIFEST = {"private": True, "name": "fixture", "packageManager": "pnpm@11.25.0",
            "scripts": {"test": "private-script", "test:unit": "private-script"},
            "dependencies": {"bridge": "^1.0.0"}, "devDependencies": {"helper": "~2.3.4"}}


def _records():
    return {
        ("bridge", OLD): {**release("bridge", OLD), "dependencies": {CHILD: "^1.0.0"}},
        ("bridge", NEW): {**release("bridge", NEW), "dependencies": {CHILD: "^1.0.0"}},
        ("helper", "2.3.4"): {**release("helper", "2.3.4"), "dependencies": {CHILD: ">=1.0.0 <2.0.0"}},
        ("other", OLD): release("other", OLD),
        (CHILD, OLD): {**release(CHILD, OLD), "dependencies": {"other": "1.0.0"}},
        (CHILD, NEW): {**release(CHILD, NEW), "dependencies": {"other": "1.0.0"},
                       "scripts": {"test": "private-script"}},
    }


def _plan(name=CHILD, current=OLD, target=NEW):
    digest = hashlib.sha256(f"{name}@{current}".encode()).hexdigest()
    return build_plan([{"purl": f"pkg:npm/{name.replace('@', '%40')}@{current}", "source": "osv",
                        "cve": "TEST-1", "osv_fix_versions": [target],
                        "component_refs": ["depreach:pnpm:" + digest]}])


def _run(*, lock=LOCK, manifest=MANIFEST, plan=None, records=None, findings=lambda _: [], lookup=None,
         status="blocked", reason=None, **options):
    raw = lock.encode("utf-8") if isinstance(lock, str) else lock
    data = manifest if isinstance(manifest, bytes) else json.dumps(manifest).encode()
    plan = _plan() if plan is None else plan
    records = _records() if records is None else records
    before = copy.deepcopy((plan, records))
    result, info = pnpm_fix.propose_updates(
        raw, data, plan, lookup_release=lookup or (lambda n, v: records.get((n, v))),
        lookup_findings=findings, **options)
    assert (plan, records) == before
    assert info["strategy"] == "pnpm_frozen_graph" and info["verification"] == "metadata_only"
    assert info["archive_verified"] is False and info["project_tests"] == "not_run"
    assert info["before_sha256"] == hashlib.sha256(raw).hexdigest()
    assert info["after_sha256"] == hashlib.sha256(result).hexdigest()
    assert not any(token in json.dumps(info) for token in ("private-", "https:", "sha512-"))
    assert info["status"] == status, info
    if status == "blocked":
        assert raw == result and info["reason"]
        if reason:
            assert info["reason"] == reason
        for action in info["actions"]:
            assert action["status"] == "blocked" and action["reasons"] == [info["reason"]]
    else:
        assert info["reason"] is None
    return result, info


@pytest.mark.parametrize("crlf,bom", [(False, False), (True, False), (True, True)])
def test_scoped_transitive_child_updated_under_both_parents_only(tmp_path, crlf, bom):
    raw = LOCK.rstrip().replace("\n", "\r\n" if crlf else "\n").encode("utf-8-sig" if bom else "utf-8")
    releases, checked = [], []
    records = _records()

    def lookup(name, version):
        releases.append((name, version))
        return records[name, version]

    result, info = _run(lock=raw, lookup=lookup, findings=lambda p: checked.append(p) or [], status="proposed")
    assert len(releases) == 5 and set(releases) == records.keys() - {("bridge", NEW)}
    assert checked == ["pkg:npm/%40org/plugin@1.0.1"]
    assert info["actions"] == [{"status": "proposed", "reasons": [], "purl": "pkg:npm/%40org/plugin@1.0.0",
                                 "target_purl": checked[0], "candidate_version": NEW,
                                 "incoming_count": 2, "dependency_count": 1}]
    expected = raw.replace(b"@org/plugin@1.0.0'", b"@org/plugin@1.0.1'").replace(
        b'@org/plugin@1.0.0"', b'@org/plugin@1.0.1"').replace(
        b"'@org/plugin': '1.0.0'", b"'@org/plugin': '1.0.1'").replace(
        b"'@org/plugin': 1.0.0", b"'@org/plugin': 1.0.1").replace(OLD_SHA.encode(), NEW_SHA.encode(), 1)
    assert result == expected
    path = tmp_path / "pnpm-lock.yaml"
    path.write_bytes(result)
    bom = read_pnpm_lock(path)
    assert bom["depreach"]["completeness"] == "complete"
    assert {row["purl"] for row in bom["components"]} == {
        checked[0], "pkg:npm/bridge@1.0.0", "pkg:npm/helper@2.3.4", "pkg:npm/other@1.0.0"}


def test_direct_nonleaf_replaces_one_importer_version_and_retains_all_specs():
    manifest = {**MANIFEST, "engines": {"node": ">=22"}}
    result, info = _run(plan=_plan("bridge"), manifest=manifest, node_version="24.22.3", status="proposed")
    assert info["actions"][0]["incoming_count"] == 1
    assert result == LOCK.replace("bridge@1.0.0:", "bridge@1.0.1:").replace(
        "version: 1.0.0", "version: 1.0.1").replace(
        dist("bridge", OLD)["integrity"], dist("bridge", NEW)["integrity"]).encode()
    _run(manifest=manifest, reason="target_node_unspecified")
    _run(manifest=manifest, node_version="20.0.0", reason="node_engine_mismatch")


def test_same_package_at_a_second_exact_version_is_unchanged():
    second = "1.0.2"
    records = _records()
    records[CHILD, second] = release(CHILD, second)
    raw = LOCK.replace("packages:\n", "packages:\n  '@org/plugin@1.0.2':\n"
                       f"    resolution: {{integrity: {dist(CHILD, second)['integrity']}}}\n").replace(
        "snapshots:\n", "snapshots:\n  '@org/plugin@1.0.2': {}\n").replace(
        "'@org/plugin': 1.0.0", "'@org/plugin': 1.0.2")
    result, info = _run(lock=raw, records=records, status="proposed")
    assert info["actions"][0]["incoming_count"] == 1
    assert result.count(b"1.0.2") == 3 and result.count(b"1.0.1") == 3
    _run(lock=raw, records=records, plan=_plan(target=second), reason="target_already_present")


def test_dev_only_direct_parent_keeps_its_child():
    records = _records()
    records["helper", "2.3.5"] = {**release("helper", "2.3.5"), "dependencies": {CHILD: ">=1.0.0 <2.0.0"}}
    result, info = _run(records=records, plan=_plan("helper", "2.3.4", "2.3.5"), status="proposed")
    assert info["actions"][0]["incoming_count"] == 1
    expected = LOCK.replace("version: 2.3.4", "version: 2.3.5").replace("helper@2.3.4:", "helper@2.3.5:")
    assert result == expected.replace(dist("helper", "2.3.4")["integrity"],
                                      dist("helper", "2.3.5")["integrity"]).encode()


def test_leaf_with_direct_and_transitive_edges_uses_all_constraints():
    records = _records()
    direct = {"dependencies": {**MANIFEST["dependencies"], CHILD: "^1.0.0"}}
    raw = LOCK.replace("      bridge:\n", "      '@org/plugin':\n        specifier: ^1.0.0\n"
                       "        version: 1.0.0\n      bridge:\n")
    raw = raw.replace("    dependencies:\n      other: 1.0.0", "    dependencies: {}")
    raw = raw.replace("  other@1.0.0: {}", "").replace(
        f"  other@1.0.0:\n    resolution:\n      integrity: '{dist('other', OLD)['integrity']}'", "")
    for version in (OLD, NEW):
        records[CHILD, version].pop("dependencies")
    result, info = _run(lock=raw, manifest={**MANIFEST, **direct}, records=records, status="proposed")
    assert info["actions"][0]["incoming_count"] == 3 and info["actions"][0]["dependency_count"] == 0
    assert result.count(NEW.encode()) == 5
    direct["dependencies"][CHILD] = "1.0.0"
    _run(lock=raw.replace("specifier: ^1.0.0", "specifier: 1.0.0", 1), manifest={**MANIFEST, **direct},
         records=records, reason="dependency_range_mismatch")


@pytest.mark.parametrize("key,fields,reason", [
    (("bridge", OLD), {"dependencies": {CHILD: "1.0.0"}}, "dependency_range_mismatch"),
    (("helper", "2.3.4"), {"dependencies": {CHILD: "<1.0.1"}}, "dependency_range_mismatch"),
    (("helper", "2.3.4"), {"dependencies": {CHILD: "^1.0.1"}}, "dependency_range_mismatch"),
    (("helper", "2.3.4"), {"dependencies": {CHILD: "npm:demo@1"}}, "dependency_range_unsupported"),
    ((CHILD, NEW), {"dependencies": {"other": "^1.0.0"}}, "dependency_shape_changed"),
    ((CHILD, NEW), {"dependencies": {}}, "dependency_shape_changed"),
    ((CHILD, OLD), {"dependencies": {"other": "2"}}, "dependency_range_mismatch"),
    (("other", OLD), {"dependencies": {"private-name": "1"}}, "dependency_shape_changed"),
    ((CHILD, NEW), {"version": OLD}, "release_identity_mismatch"),
    ((CHILD, OLD), {"name": "private-name"}, "release_identity_mismatch"),
    ((CHILD, NEW), {"deprecated": "private-reason"}, "deprecated_release"),
    ((CHILD, NEW), {"dist": {**dist(CHILD, NEW), "integrity": OLD_SHA}}, "unchanged_archive_integrity"),
    ((CHILD, NEW), {"dist": {**dist(CHILD, NEW), "integrity": "sha512-private"}}, "invalid_sha512_integrity"),
    (("other", OLD), {"dist": {**dist("other", OLD), "integrity": OLD_SHA}}, "installed_release_mismatch"),
    (("bridge", OLD), {"dist": {**dist("bridge", OLD), "tarball": "https://private"}}, "registry_tarball_mismatch"),
])
def test_release_proof_must_cover_the_whole_graph(key, fields, reason):
    records = _records()
    records[key].update(fields)
    _run(records=records, reason=reason)


@pytest.mark.parametrize("key", [(CHILD, OLD), (CHILD, NEW), ("helper", "2.3.4"), ("other", OLD)])
def test_every_release_must_be_present(key):
    records = _records()
    del records[key]
    _run(records=records, reason="missing_release_metadata")


@pytest.mark.parametrize("fields", [
    {"scripts": {"postinstall": "private-hook"}}, {"scripts": {"prepare": "private-hook"}},
    {"scripts": {"build": "private-hook"}}, {"hasInstallScript": True}, {"bin": "private-file"},
    {"optionalDependencies": {"other": "1"}}, {"peerDependencies": {"other": "1"}},
    {"bundledDependencies": ["other"]}, {"workspaces": []}, {"engines": {"node": ">=20"}},
    {"os": ["linux"]}, {"libc": ["glibc"]}, {"cpu": ["x64"]}, {"pnpm": {}},
    {"gypfile": True}, {"requiresBuild": True}, {"patched": True}, {"dependenciesMeta": {}},
])
def test_unsupported_metadata_on_installed_or_target_is_never_ignored(fields):
    for key in [(CHILD, NEW), ("helper", "2.3.4")]:
        records = _records()
        records[key].update(fields)
        _run(records=records)


@pytest.mark.parametrize("fields", [
    {"dependencies": {"bridge": "*"}}, {"dependencies": {}}, {"devDependencies": {"bridge": "^1.0.0"}},
    {"optionalDependencies": {"bridge": "1"}}, {"scripts": {"preinstall": "private-hook"}},
    {"scripts": {"test:custom": "private-hook"}}, {"workspaces": ["private-path"]},
    {"overrides": {}}, {"pnpm": {}}, {"packageManager": "npm@10.0.0"}, {"private": "true"},
    {"engines": {"pnpm": ">=9"}},
])
def test_manifest_mismatch_or_opaque_settings_fail_before_registry(fields):
    _run(manifest={**MANIFEST, **fields}, lookup=lambda *_: pytest.fail("unexpected registry lookup"))


@pytest.mark.parametrize("old,new", [
    ("lockfileVersion: '9.0'", "lockfileVersion: '6.0'"),
    ("lockfileVersion: '9.0'", "lockfileVersion: 9.0"),
    ("autoInstallPeers: true", "autoInstallPeers: 'true'"),
    ("  .:\n", "  apps/a: {}\n  .:\n"),
    ("  .:\n", "  .: &x\n"),
    ("settings:", "settings: !!map"),
    ("settings:", "settings: {}\nsettings:"),
    ("settings:", "settings: {}\n'settings':"),
    ("settings:", "settings:\n  <<: {}"),
    ("settings:", "settings:\n  unknown: true"),
    ("importers:", "overrides: {}\nimporters:"),
    ("importers:", "patchedDependencies: {}\nimporters:"),
    ("version: 1.0.0", "version: 1.0.0(private@2.0.0)"),
    ("version: 1.0.0", "version: 'file:private-path'"),
    ("version: 1.0.0", "version: 'private-name@1.0.0'"),
    ("version: 1.0.0", 'version: "1.0.\\x30"'),
    ("version: 1.0.0", "version: >-\n          1.0.0"),
    ("version: 1.0.0", "version: 1.0.0\n        version: 1.0.0"),
    ("resolution: {integrity:", "resolution: {tarball: 'https://private', integrity:"),
    ("resolution: {integrity:", "peerDependencies: {}\n    resolution: {integrity:"),
    ("resolution: {integrity:", "hasBin: true\n    resolution: {integrity:"),
    ("  other@1.0.0: {}", "  other@1.0.0: {optional: true}"),
    ("  other@1.0.0: {}", "  other@1.0.0: {dependencies: {bridge: 1.0.0}}"),
    ("  other@1.0.0: {}", ""),
    ("      other: 1.0.0", "      other: 1.1.0"),
    ("      other: 1.0.0", "      other: 1.0.0-beta"),
    ("    dependencies:\n      other: 1.0.0", "    dependencies: {}"),
    ("      other: 1.0.0", "      other: *x"),
])
def test_unmodeled_yaml_or_graph_fails_before_registry(old, new):
    assert old in LOCK
    _run(lock=LOCK.replace(old, new, 1), lookup=lambda *_: pytest.fail("unexpected registry lookup"))


@pytest.mark.parametrize("sri", ["sha1-private", OLD_SHA + " " + NEW_SHA, OLD_SHA[:-3] + "x=="])
def test_malformed_integrity_never_reaches_a_provider(sri):
    _run(lock=LOCK.replace(OLD_SHA, sri), lookup=lambda *_: pytest.fail("unexpected registry lookup"),
         reason="invalid_sha512_integrity")


@pytest.mark.parametrize("spec", ["npm:other@1.0.0", "workspace:^1", "file:private-name", "git+https://private"])
def test_root_aliases_and_other_sources_cannot_be_numeric_constraints(spec):
    manifest = {**MANIFEST, "dependencies": {"bridge": spec}}
    raw = LOCK.replace("specifier: ^1.0.0", f"specifier: {spec}")
    _run(lock=raw, manifest=manifest, lookup=lambda *_: pytest.fail("unexpected registry lookup"),
         reason="dependency_range_unsupported")


def test_bounded_input_unique_json_and_ambiguous_documents(monkeypatch):
    def no_lookup(*_):
        pytest.fail("unexpected registry lookup")

    _run(manifest=b'{"private": false,' + json.dumps(MANIFEST).encode()[1:], lookup=no_lookup)
    _run(manifest=b" " * (1 + 1024 * 1024), lookup=no_lookup, reason="pnpm_input_limit")
    _run(lock=b"#" * (1 + 2 * 1024 * 1024), lookup=no_lookup, reason="pnpm_input_limit")
    _run(lock=LOCK + "---\n{}\n", lookup=no_lookup)
    _run(lock=LOCK + "\n" + "\n".join(" " * n + "nest:" for n in range(20)), lookup=no_lookup)
    _run(lock=b"\xff", lookup=no_lookup)
    monkeypatch.setattr(pnpm_fix, "_MAX_EDGES", 4)
    _run(lookup=no_lookup, reason="pnpm_input_limit")
    monkeypatch.setattr(pnpm_fix, "_MAX_PACKAGES", 3)
    _run(lookup=no_lookup, reason="pnpm_input_limit")


def test_plan_and_candidate_lookup_fail_closed():
    def error(*_):
        raise RuntimeError("private-provider-token")

    _run(lookup=error, reason="lookup_failed")
    _run(findings=error, reason="lookup_failed")
    _run(findings=lambda _: None, reason="advisory_lookup_unavailable")
    _run(findings=lambda _: [{"cve": "private-detail"}], reason="candidate_has_findings")
    _run(plan=_plan(target="2.0.0"), reason="incompatible_release_branch")
    _run(plan=_plan(name="other-private", target=NEW), reason="missing_installation")
    _run(plan={"actions": _plan()["actions"] * 2}, reason="single_package_plan_required")
    _run(plan=build_plan([]), status="no_changes")
    selected = _plan()
    selected["actions"][0]["instances"][0]["component_ref"] = "private-wrong"
    _run(plan=selected, reason="installation_set_changed")
    selected = _plan()
    selected["actions"][0]["candidate_version"] = "1.0.2"
    _run(plan=selected, reason="conflicting_advisory_versions")
