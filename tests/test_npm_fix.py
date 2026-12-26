"""Synthetic, offline release metadata and hand-authored npm trees."""
import base64
import copy
import hashlib
import json

import pytest

from scripts.npm_constraints import validate_lock
from scripts.npm_fix import propose_updates
from scripts.npm_inventory import read_npm_inventory
from scripts.npm_paths import instance_ref
from scripts.remediation import build_plan


def dist(name, version):
    digest = hashlib.sha512(f"{name}@{version}".encode()).digest()
    return {"integrity": "sha512-" + base64.b64encode(digest).decode(),
            "tarball": f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"}


def release(name, version):
    return {"name": name, "version": version, "dist": dist(name, version)}


def leaf(name="leaf", version="1.0.0", **conditions):
    info = dist(name, version)
    return {"version": version, "resolved": info["tarball"], "integrity": info["integrity"], **conditions}


def snapshot(tmp_path, entries=None, *, root=None, lock_version=3, **options):
    root = root if root is not None else {"name": "example", "dependencies": {"leaf": "^1.0.0"}}
    doc = {"name": "example", "lockfileVersion": lock_version,
           "packages": {"": root, **(entries or {"node_modules/leaf": leaf()})}}
    data = (json.dumps(doc, indent=2) + "\n").replace("\n", "\r\n").encode()
    (tmp_path / "package.json").write_text(json.dumps(root), encoding="utf-8")
    (tmp_path / "package-lock.json").write_bytes(data)
    return read_npm_inventory(tmp_path, **options), data


def plan(name="leaf", locations=()):
    return build_plan([{"purl": f"pkg:npm/{name}@1.0.0", "source": "osv", "cve": "TEST-1",
                        "osv_fix_versions": ["1.1.0"], "component_refs": [instance_ref(i) for i in locations]}])


def apply(inv, raw, selected=None, *, lookup_release=release, lookup_findings=lambda _: [], **options):
    before = copy.deepcopy(inv)
    result, evidence = propose_updates(inv, raw, plan() if selected is None else selected,
                                       lookup_release=lookup_release, lookup_findings=lookup_findings, **options)
    assert inv == before
    assert evidence["before_sha256"] == hashlib.sha256(raw).hexdigest()
    assert evidence["after_sha256"] == hashlib.sha256(result).hexdigest()
    assert "secret" not in json.dumps(evidence) and "https://" not in json.dumps(evidence)
    if evidence["status"] == "blocked":
        assert raw == result and evidence["reason"]
        assert all(action["status"] == "blocked" for action in evidence["actions"])
    return result, evidence


def test_scoped_alias_updates_exactly_one_entry_and_never_touches_disk(tmp_path):
    item = leaf("@team/pkg")
    item["name"] = "@team/pkg"
    inv, raw = snapshot(tmp_path, {"node_modules/a": item},
                        root={"dependencies": {"a": "npm:@team/pkg@^1"}})
    queried = []
    after, evidence = apply(inv, raw, plan("%40team/pkg", ["node_modules/a"]),
                            lookup_findings=lambda purl: queried.append(purl) or [])
    assert evidence["status"] == "proposed" and evidence["reason"] is None
    assert queried == ["pkg:npm/%40team/pkg@1.1.0"]
    assert evidence["actions"][0]["locations"] == ["node_modules/a"]
    assert (tmp_path / "package-lock.json").read_bytes() == raw
    expected = raw.replace(b"1.0.0", b"1.1.0").replace(
        item["integrity"].encode(), dist("@team/pkg", "1.1.0")["integrity"].encode())
    assert after == expected
    (tmp_path / "package-lock.json").write_bytes(after)
    updated = read_npm_inventory(tmp_path)
    assert not validate_lock(updated)
    assert updated["tree_complete"] and updated["instances"][0]["purl"] == queried[0]


def diamond(tmp_path, spec="1.x", *, kind="dependencies", nested=False):
    entries = {"node_modules/left": {**leaf("left"), "dependencies": {"leaf": "^1"}},
               "node_modules/right": {**leaf("right"), kind: {"leaf": spec}},
               "node_modules/leaf": leaf()}
    if nested:
        entries["node_modules/left/node_modules/leaf"] = leaf()
    return snapshot(tmp_path, entries, root={"dependencies": {"left": "1", "right": "1"}})


def test_every_copy_updated_including_nested(tmp_path):
    inv, raw = diamond(tmp_path, nested=True)
    locations = ["node_modules/leaf", "node_modules/left/node_modules/leaf"]
    after, evidence = apply(inv, raw, plan(locations=locations))
    assert evidence["status"] == "proposed"
    assert evidence["actions"][0]["locations"] == locations
    expected = json.loads(raw)
    for location in locations:
        expected["packages"][location] = leaf(version="1.1.0")
    assert json.loads(after) == expected
    _, blocked = apply(inv, raw, plan(locations=locations[:1]))
    assert blocked["reason"] == "installation_set_changed"


@pytest.mark.parametrize("kind", ["dependencies", "optionalDependencies", "peerDependencies"])
@pytest.mark.parametrize("nested", [False, True])
def test_one_incompatible_parent_blocks_all_copies(tmp_path, kind, nested):
    inv, raw = diamond(tmp_path, "~1.0.0", kind=kind, nested=nested)
    _, blocked = apply(inv, raw)
    assert blocked["reason"] == "dependency_range_mismatch"


@pytest.mark.parametrize(("changes", "reason"), [
    ({"version": "9.0.0"}, "release_identity_mismatch"),
    ({"name": "substitute"}, "release_identity_mismatch"),
    ({"deprecated": "do not use"}, "deprecated_release"),
    ({"engines": {"node": ">=25"}}, "release_conditions_changed"),
    ({"libc": ["musl"]}, "release_conditions_changed"),
    ({"os": ["darwin"]}, "release_conditions_changed"),
    ({"cpu": ["x64"]}, "release_conditions_changed"),
    ({"dependencies": {"other": "1"}}, "non_leaf_package"),
    ({"peerDependencies": {"host": "1"}}, "non_leaf_package"),
    ({"optionalDependencies": {"extra": "2"}}, "non_leaf_package"),
    ({"scripts": {"postinstall": "never run this"}}, "install_script"),
    ({"gypfile": True}, "install_script"),
    ({"bin": {"tool": "run.js"}}, "unsupported_package_shape"),
    ({"dist": None}, "missing_release_dist"),
])
def test_release_shape_must_be_verified(tmp_path, changes, reason):
    inv, raw = snapshot(tmp_path)
    _, blocked = apply(inv, raw, lookup_release=lambda n, v: {**release(n, v), **changes})
    assert blocked["reason"] == reason


@pytest.mark.parametrize("field,value", [
    ("tarball", "https://secret@registry.npmjs.org/leaf/-/leaf-1.1.0.tgz"),
    ("tarball", "https://registry.npmjs.org/leaf/-/leaf-1.1.0.tgz?secret=1"),
    ("tarball", "https://registry.npmjs.org/other/-/leaf-1.1.0.tgz"),
    ("tarball", "https://registry.npmjs.org.invalid/leaf/-/leaf-1.1.0.tgz"),
    ("tarball", "http://registry.npmjs.org/leaf/-/leaf-1.1.0.tgz"),
    ("integrity", "sha1-deadbeef"), ("integrity", "sha512-YWJj"),
    ("integrity", "sha512-" + "A" * 85 + "B=="), ("integrity", None),
])
def test_bad_candidate_provenance_never_produces_a_patch(tmp_path, field, value):
    def lookup(name, version):
        data = release(name, version)
        data["dist"][field] = value
        return data

    inv, raw = snapshot(tmp_path)
    _, blocked = apply(inv, raw, lookup_release=lookup)
    assert blocked["reason"] == ("registry_tarball_mismatch" if field == "tarball" else "invalid_sha512_integrity")


@pytest.mark.parametrize("changes", [
    {"resolved": "https://registry.npmjs.org/other/-/other-1.0.0.tgz"},
    {"resolved": "https://secret.invalid/package.tgz"},
    {"integrity": ""}, {"hasInstallScript": True}, {"inBundle": True},
])
def test_old_lock_also_requires_registry_source_and_leaf_shape(tmp_path, changes):
    inv, raw = snapshot(tmp_path, {"node_modules/leaf": {**leaf(), **changes}})
    _, blocked = apply(inv, raw)
    assert blocked["status"] == "blocked"


def test_abort_entire_batch_if_second_target_still_has_findings(tmp_path):
    inv, raw = snapshot(tmp_path, {"node_modules/leaf": leaf(), "node_modules/second": leaf("second")},
                        root={"dependencies": {"leaf": "1", "second": "1"}})
    batch = {"actions": plan()["actions"] + plan("second")["actions"]}
    _, blocked = apply(inv, raw, batch, lookup_findings=lambda p: ["secret"] if "second" in p else [])
    assert blocked["reason"] == "candidate_has_findings"
    assert len(blocked["actions"]) == 2 and all(a["status"] == "blocked" for a in blocked["actions"])


def test_unavailable_and_failed_providers(tmp_path):
    def failing(*_):
        raise RuntimeError("secret")

    inv, raw = snapshot(tmp_path)
    for key, provider, reason in [("lookup_release", failing, "lookup_failed"),
                                  ("lookup_findings", failing, "lookup_failed"),
                                  ("lookup_release", lambda n, v: None, "missing_release_metadata"),
                                  ("lookup_findings", lambda p: None, "advisory_lookup_unavailable")]:
        _, blocked = apply(inv, raw, **{key: provider})
        assert blocked["reason"] == reason


def test_stale_lock_and_incomplete_selection(tmp_path):
    inv, raw = snapshot(tmp_path, lock_version=2)
    assert apply(inv, raw)[1]["reason"] == "unsupported_lockfile_version"
    inv, raw = snapshot(tmp_path, omit_dev=True)
    assert apply(inv, raw)[1]["reason"] == "incomplete_installation_scope"
    inv, raw = snapshot(tmp_path)
    assert apply(inv, raw + b"\n")[1]["reason"] == "lock_changed"
    inv["selection"].update(node_version="22.1.0", libc="glibc")
    assert apply(inv, raw, node_version="24.0.0", libc="glibc")[1]["reason"] == "selection_changed"
    assert apply(inv, raw, node_version="22.1.0", libc="musl")[1]["reason"] == "selection_changed"
    assert apply(inv, raw, node_version="22.1.0", libc="glibc")[1]["status"] == "proposed"


def test_nonleaf_or_orphan_is_not_automatically_rewritten(tmp_path):
    inv, raw = diamond(tmp_path)
    assert apply(inv, raw, plan("left"))[1]["reason"] == "non_leaf_package"
    inv, raw = snapshot(tmp_path, root={"name": "empty"})
    assert apply(inv, raw)[1]["reason"] == "installation_path_unknown"


def test_unactionable_or_contradictory_plan(tmp_path):
    inv, raw = snapshot(tmp_path)
    assert apply(inv, raw, {"actions": []})[1]["status"] == "no_changes"
    absent = build_plan([{"purl": "pkg:npm/leaf@1.0.0"}])
    assert apply(inv, raw, absent)[1]["reason"] == "no_verified_candidate"
    for bad in ({"purl": "https://secret.invalid/pkg"}, {"candidate_version": "0.9.9"},
                {"candidate_version": "1.1.0-beta.1"}, {"candidate_version": "1.1.1"}):
        selected = plan()
        selected["actions"][0].update(bad)
        assert apply(inv, raw, selected)[1]["status"] == "blocked"


@pytest.mark.parametrize(("field", "value", "reason"), [
    ("overrides", {"leaf": "1.0.0"}, "root_overrides_unsupported"),
    ("workspaces", ["packages/*"], "root_workspaces_unsupported"),
    ("bundleDependencies", ["leaf"], "root_bundles_unsupported"),
    ("bundledDependencies", True, "root_bundles_unsupported"),
])
def test_unmodeled_root_settings_not_reflected_in_lock(tmp_path, field, value, reason):
    _, raw = snapshot(tmp_path)
    path = tmp_path / "package.json"
    package = json.loads(path.read_bytes())
    package[field] = value
    path.write_text(json.dumps(package), encoding="utf-8")
    inv = read_npm_inventory(tmp_path)
    assert apply(inv, raw)[1]["reason"] == reason


def test_same_archive_cannot_represent_two_distinct_versions(tmp_path):
    inv, raw = snapshot(tmp_path)

    def stale(name, version):
        data = release(name, version)
        data["dist"]["integrity"] = dist(name, "1.0.0")["integrity"]
        return data

    _, blocked = apply(inv, raw, lookup_release=stale)
    assert blocked["reason"] == "unchanged_archive_integrity"


@pytest.mark.parametrize(("other_version", "reason"), [
    ("1.0.0", "inconsistent_source_integrity"), ("1.1.0", "inconsistent_target_integrity")])
def test_existing_copies_must_agree_on_integrity(tmp_path, other_version, reason):
    duplicate = leaf(version=other_version)
    duplicate["integrity"] = dist("different", other_version)["integrity"]
    inv, raw = snapshot(tmp_path, {"node_modules/leaf": leaf(), "node_modules/parent/node_modules/leaf": duplicate,
                                   "node_modules/parent": {"version": "1.0.0", "dependencies": {"leaf": "1"}}},
                        root={"dependencies": {"parent": "1", "leaf": "1"}})
    assert apply(inv, raw)[1]["reason"] == reason


def test_dropped_edge_does_not_hide_conflicting_range(tmp_path):
    inv, raw = diamond(tmp_path, "1.0.0", kind="peerDependencies")
    inv["edges"] = [e for e in inv["edges"] if e["kind"] != "peerDependencies"]
    assert apply(inv, raw)[1]["reason"] == "inventory_edges_changed"


def test_dropped_advisories_never_authorize_an_update(tmp_path):
    inv, raw = snapshot(tmp_path)
    selected = plan()
    selected["actions"][0]["advisories"] = []
    assert apply(inv, raw, selected)[1]["reason"] == "missing_advisory_evidence"


_EMPTY_EXTRAS = {"optionalDependencies": {}, "peerDependencies": {}, "peerDependenciesMeta": {},
                 "bundleDependencies": [], "bundledDependencies": []}


@pytest.mark.parametrize("directories", [{}, {"test": "./test", "doc": "docs/api/", "lib": "src/lib"}])
def test_descriptive_directories_and_empty_declarations_do_not_add_edges(tmp_path, directories):
    fields = {**_EMPTY_EXTRAS, "directories": directories}
    inv, raw = snapshot(tmp_path, {"node_modules/leaf": leaf(**fields)},
                        root={"dependencies": {"leaf": "^1"}, **fields})
    after, evidence = apply(inv, raw, lookup_release=lambda n, v: {**release(n, v), **fields})
    assert evidence["status"] == "proposed" and len(inv["edges"]) == 1
    expected = json.loads(raw)
    expected["packages"]["node_modules/leaf"] = leaf(version="1.1.0", **fields)
    assert json.loads(after) == expected


@pytest.mark.parametrize("field,value", [
    ("dependencies", []), ("peerDependencies", []), ("peerDependenciesMeta", []),
    ("optionalDependencies", None), ("optionalDependencies", []), ("bundleDependencies", {}),
    ("bundledDependencies", {}), ("bundledDependencies", False), ("bundledDependencies", ["secret"]),
    ("peerDependenciesMeta", {"host": {"optional": True}}), ("bin", {}), ("binary", {}),
    ("workspaces", []), ("overrides", {}), ("acceptDependencies", {}), ("resolutions", {}),
    ("link", True), ("link", ""), ("directories", None), ("directories", []),
    ("directories", {"bin": "bin"}), ("directories", {"other": "lib"}),
])
def test_empty_wrong_type_or_unsupported_release_shape_stays_blocked(tmp_path, field, value):
    inv, raw = snapshot(tmp_path)
    _, report = apply(inv, raw, lookup_release=lambda n, v: {**release(n, v), field: value})
    assert report["status"] == "blocked"


@pytest.mark.parametrize("path", [
    "", ".", "..", "lib/../other", "x//y", "/absolute", "//server/path", r"C:\test", r".\lib",
    "https://secret.invalid/lib", "node_modules/other", "Lib/NODE_MODULES", ".git", "nul", "x/COM1.txt",
    "trailing.", " leading", "a/" * 33, "x" * 215, 0, None, {},
])
def test_unsafe_directory_hints_are_refused_in_source_and_candidate(tmp_path, path):
    directories = {"lib": path}
    inv, raw = snapshot(tmp_path, {"node_modules/leaf": leaf(directories=directories)})
    assert apply(inv, raw)[1]["reason"] == "unsupported_package_shape"
    inv, raw = snapshot(tmp_path)
    _, report = apply(inv, raw, lookup_release=lambda n, v: {**release(n, v), "directories": directories})
    assert report["reason"] == "unsupported_package_shape"


@pytest.mark.parametrize("field,value,reason", [
    ("bundleDependencies", {}, "root_bundles_unsupported"),
    ("bundledDependencies", False, "root_bundles_unsupported"),
    ("overrides", {}, "root_overrides_unsupported"),
    ("workspaces", [], "root_workspaces_unsupported"),
    ("directories", {"bin": "bin"}, "unsupported_package_shape"),
])
def test_root_lock_rejects_malformed_or_unsupported_empty_fields(tmp_path, field, value, reason):
    inv, raw = snapshot(tmp_path, root={"dependencies": {"leaf": "^1"}, field: value})
    assert apply(inv, raw)[1]["reason"] == reason


def test_parent_fallback_skips_directory_bin_but_allows_descriptive_metadata(tmp_path):
    from scripts.npm_parent import propose_parent_update
    original = {"dependencies": {"leaf": "~1.0.0"}, "directories": {"test": "test"}, **_EMPTY_EXTRAS}
    inv, raw = snapshot(tmp_path, {"node_modules/parent": leaf("parent", "2.0.0", **original),
                                   "node_modules/leaf": leaf()}, root={"dependencies": {"parent": "^2"}})
    updated = {**original, "dependencies": {"leaf": "^1.1.0"}}
    records = [release("leaf", "1.1.0"), {**release("parent", "2.0.0"), **original},
               {**release("parent", "2.0.1"), **updated, "directories": {"bin": "tools"}},
               {**release("parent", "2.1.0"), **updated}]
    after, report = propose_parent_update(inv, raw, plan(), release_records=records, lookup_findings=lambda _: [])
    assert report["status"] == "proposed" and report["rejected"] == {"unsupported_package_shape": 1}
    assert json.loads(after)["packages"]["node_modules/parent"] == leaf("parent", "2.1.0", **updated)
