"""Offline equivalents of npm range, peer and platform selection examples."""
import copy
import json

import pytest

from scripts.npm_constraints import satisfies, validate_lock
from scripts.npm_inventory import read_npm_inventory


@pytest.mark.parametrize(("spec", "accepted", "rejected"), [
    ("", "0.0.0", "1.0.0-alpha"),
    ("x", "2.0.0", "0.0.1-0"),
    ("v1.2.3", "1.2.3+build", "1.2.4"),
    ("=1.2.3+local", "1.2.3+other", "1.2.3-rc"),
    ("^1.2.3", "1.9.9", "2.0.0"),
    ("^0.2.3", "0.2.9", "0.3.0"),
    ("^0.0.3", "0.0.3", "0.0.4"),
    ("^0.0", "0.0.99", "0.1.0"),
    ("^0.x", "0.9.0", "1.0.0"),
    ("~1", "1.9.9", "2.0.0"),
    ("~> 1.2", "1.2.9", "1.3.0"),
    ("~1.2.3", "1.2.3", "1.2.2"),
    ("1.2.x", "1.2.0", "1.3.0"),
    ("1.*.*", "1.0.0", "2.0.0"),
    (">1.2", "1.3.0", "1.2.99"),
    ("<=1", "1.99.99", "2.0.0"),
    ("<1.2.x", "1.1.0", "1.2.0"),
    (">= 1.2 < 2 || ^3", "3.1.0", "2.1.0"),
    ("1.2 - 2.3", "2.3.99", "2.4.0"),
    ("1.2.3 - 2.3.4", "2.3.4", "2.3.5"),
    (">=1.2.3-alpha.2 <1.3.0", "1.2.3-alpha.10", "1.2.3-alpha.1"),
    ("^1.2.3-beta", "1.2.3-rc", "1.2.4-alpha"),
    ("^1.2.3-beta", "1.2.3", "1.2.3-42"),
    ("1.2.3-beta.1 || ~2.0", "1.2.3-beta.1", "1.2.3-beta.2"),
    ("* || ^1.2.3-alpha", "1.2.3", "1.2.3-alpha.1"),
    (">=0.0.0 || ^0.1.0-rc", "0.1.0", "0.1.0-rc.3"),
])
def test_npm_ranges(spec, accepted, rejected):
    assert satisfies(accepted, spec) is True
    assert satisfies(rejected, spec) is False


@pytest.mark.parametrize("spec", [
    "latest", "git+https://secret.invalid/lib", "workspace:*", "file:../workspace", "1.x.2", "^1.2.3 || tag",
    "01.2.3", "1.2.3-alpha.02", "~1.2.3-", "1.2.3 ||", ">", "1.2.3.4", "9007199254740992.0.0",
    "^1.0.0" + " " * 4096, None, {},
])
def test_unsupported_is_not_a_success_or_mismatch(spec):
    assert satisfies("1.2.3", spec) is None


def test_invalid_or_partial_candidate_versions():
    for version in (None, "1.2", "1.2.x", "v1.02.0", "2.3.4-01", "1." + "0" * 300):
        assert satisfies(version, "*") is None


def inventory(tmp_path, package, instances=None, *, locked=None, **options):
    lock = {"lockfileVersion": 3, "packages": {"": package if locked is None else locked, **(instances or {})}}
    (tmp_path / "package.json").write_text(json.dumps(package), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    return read_npm_inventory(tmp_path, **options)


def reasons(inv, **options):
    return {i["reason"] for i in validate_lock(inv, **options)}


def test_validate_nearest_nested_version_instead_of_compatible_ancestor(tmp_path):
    inv = inventory(tmp_path, {"dependencies": {"app": "^1", "shared": "^1"}}, {
        "node_modules/app": {"version": "1.2.3", "dependencies": {"shared": "^1"}},
        "node_modules/app/node_modules/shared": {"version": "2.0.0"},
        "node_modules/shared": {"version": "1.0.0"},
    })
    original = copy.deepcopy(inv)
    assert validate_lock(inv) == [{"reason": "dependency_range_mismatch", "name": "shared",
                                   "location": "node_modules/app/node_modules/shared",
                                   "kind": "dependencies", "parent": "node_modules/app"}]
    assert inv == original


def test_alias_identity_and_range_checked_independently(tmp_path):
    inv = inventory(tmp_path, {"dependencies": {
        "good": "npm:@org/real@^1.2", "alias": "npm:real@^2", "bad": "npm:other@1", "plain": "1",
        "unversioned": "npm:real", "unknown": "git+https://secret.invalid/foo"}}, {
        "node_modules/" + name: {"version": "1.2.3", "name": "@org/real" if name == "good" else "real"}
        for name in ("good", "alias", "bad", "plain", "unversioned", "unknown")
    })
    issues = validate_lock(inv)
    assert {(i["name"], i["reason"]) for i in issues} == {
        ("alias", "dependency_range_mismatch"), ("bad", "dependency_identity_mismatch"),
        ("plain", "dependency_identity_mismatch"), ("unknown", "dependency_identity_mismatch"),
        ("unknown", "dependency_range_unsupported")}
    assert "secret" not in json.dumps(issues)


def test_peer_installed_below_consumer_and_bad_optional_peer(tmp_path):
    inv = inventory(tmp_path, {"dependencies": {"plugin": "*"}}, {
        "node_modules/plugin": {
            "version": "1.2.3", "peerDependencies": {"host": "^1", "extra": "^3", "other": "1"},
            "peerDependenciesMeta": {"extra": {"optional": True}, "other": {"optional": True}}},
        "node_modules/plugin/node_modules/host": {"version": "1.2.3"},
        "node_modules/host": {"version": "1.2.4"},
        "node_modules/extra": {"version": "2.0.0"},
    })
    assert {(row["name"], row["reason"]) for row in validate_lock(inv)} == {
        ("host", "peer_dependency_installed_locally"), ("extra", "dependency_range_mismatch")}


def test_absent_required_peer_and_platform_already_recorded_once(tmp_path):
    inv = inventory(tmp_path, {"dependencies": {"plugin": "*"}}, {
        "node_modules/plugin": {"version": "1.0.0", "peerDependencies": {"host": "^1"}, "os": ["linux"]}})
    assert {i["reason"] for i in inv["issues"]} == {"dependency_instance_unresolved", "target_platform_unspecified"}
    assert not validate_lock(inv)


def test_dev_profile_separate_from_runtime(tmp_path):
    root = {"dependencies": {"tool": "1"}, "devDependencies": {"test": "2"}}
    packages = {"node_modules/tool": {"version": "1.0.0", "devDependencies": {"ignored": "1"}},
                "node_modules/test": {"version": "3.0.0", "dev": True, "engines": {"node": ">=25"}}}
    dev = inventory(tmp_path, root, packages)
    prod = inventory(tmp_path, root, packages, omit_dev=True)
    assert reasons(dev, node_version="24.0.0") == {"node_engine_mismatch", "dependency_range_mismatch"}
    assert not validate_lock(prod, node_version="24.0.0")


def test_node_engines_include_prerelease_and_missing_target(tmp_path):
    inv = inventory(tmp_path, {"engines": {"node": ">=22 <25"}, "dependencies": {"lib": "*"}}, {
        "node_modules/lib": {"version": "1.0.0", "engines": {"node": "^24"}}})
    assert not validate_lock(inv, node_version="v24.1.0-rc.2")
    assert reasons(inv) == {"target_node_unspecified"}
    assert reasons(inv, node_version="24") == {"node_engine_unsupported"}
    assert reasons(inv, node_version="20.1.0") == {"node_engine_mismatch"}
    assert reasons(inventory(tmp_path, {"engines": {"node": "current", "npm": "10"}})) == {
        "node_engine_unsupported", "engine_constraint_unsupported"}


def test_root_conditions_are_not_required_in_an_older_lock(tmp_path):
    root = {"engines": {"node": "^24"}, "cpu": ["x64", "arm64"], "os": "linux"}
    inv = inventory(tmp_path, root, locked={"cpu": ["arm64", "x64"]}, target_os="linux", target_cpu="x64")
    assert not validate_lock(inv, node_version="24.1.2")
    conflict = inventory(tmp_path, root, locked={"os": ["win32"]}, target_os="linux", target_cpu="x64")
    assert validate_lock(conflict, node_version="24.1.2") == [
        {"reason": "root_condition_mismatch", "location": "", "dimension": "os"}]


def test_os_cpu_and_libc_negation(tmp_path):
    root = {"os": ["linux", "!darwin"], "cpu": ["!arm"], "dependencies": {"lib": "*"}}
    packages = {"node_modules/lib": {"version": "1.0.0", "libc": "glibc"}}
    inv = inventory(tmp_path, root, packages, target_os="linux", target_cpu="arm64")
    assert not validate_lock(inv, libc="glibc")
    assert reasons(inv) == {"target_platform_unspecified"}
    other = inventory(tmp_path, root, packages, target_os="darwin", target_cpu="arm")
    assert {(i["dimension"], i["location"]) for i in validate_lock(other, libc="musl")} == {
        ("os", ""), ("cpu", ""), ("libc", "node_modules/lib")}


def test_invalid_local_platform_data_is_a_gap(tmp_path):
    inv = inventory(tmp_path, {"os": ["any"], "cpu": [], "libc": [1]})
    assert validate_lock(inv) == [
        {"reason": "platform_constraint_unsupported", "location": "", "dimension": "libc"}]
