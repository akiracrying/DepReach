"""Registry resolution from bounded Bun lock data, separate from runtime evidence."""
import hashlib
import json

import pytest

from scripts.bun_lock import read_bun_lock
from scripts.ci import _workspace_candidates
from scripts.polyglot import _ROOT
from tests.test_bun_ci import _project, _registry, _save
from tests.test_ci import write


def _graph(root, manifest, packages, *, include_dev=True):
    write(root / "package.json", manifest)
    _save(root, manifest, packages)
    bom = read_bun_lock(root / "bun.lock", include_dev=include_dev)
    nodes = {item["bom-ref"]: item["purl"] for item in bom["components"]}
    edges = {row["ref"]: row["dependsOn"] for row in bom["dependencies"]}
    assert len(bom["components"]) == len(nodes)
    assert all(target in nodes for values in edges.values() for target in values)
    return nodes, edges, set(bom["depreach"]["reasons"])


def test_scoped_parent_uses_nested_alias_before_hoisted_copy(tmp_path):
    packages = {"@s/bridge": _registry("@s/bridge", "2.0.0", dependencies={"@s/local": "npm:@s/leaf@^1"}),
                "@s/bridge/@s/local": _registry("@s/leaf", "1.2.3"),
                "@s/local": _registry("@s/local", "3.0.0")}
    nodes, edges, reasons = _graph(tmp_path, {"dependencies": {"@s/bridge": "2", "@s/local": "3"}}, packages)
    assert reasons == {"bun_installation_not_verified"}
    assert {nodes[key] for key in edges[_ROOT]} == {"pkg:npm/%40s/bridge@2.0.0", "pkg:npm/%40s/local@3.0.0"}
    parent, = (key for key in edges[_ROOT] if "bridge" in nodes[key])
    assert [nodes[key] for key in edges[parent]] == ["pkg:npm/%40s/leaf@1.2.3"]


@pytest.mark.parametrize("record,reason", [
    (_registry("leaf", "2.0.0"), "dependency_range_mismatch"),
    (_registry("other", "1.0.0"), "bun_alias_mismatch"),
    (["leaf@link:../private", {}], "unmodeled_dependency"),
])
def test_unresolved_nearby_slot_never_falls_back_to_compatible_top_level(tmp_path, record, reason):
    nodes, edges, reasons = _graph(tmp_path, {"dependencies": {"bridge": "1", "leaf": "1"}}, {
        "bridge": _registry("bridge", "1.0.0", dependencies={"leaf": "1"}),
        "bridge/leaf": record, "leaf": _registry("leaf", "1.0.0"),
    })
    assert reason in reasons and len(edges[_ROOT]) == 2
    parent, = (key for key in edges[_ROOT] if "bridge" in nodes[key])
    assert not edges.get(parent)
    assert "private" not in json.dumps([nodes, edges, sorted(reasons)])


def test_independent_installation_slots_are_stable_even_with_one_purl(tmp_path):
    manifest = {"dependencies": {"one": "1", "two": "1"}}
    packages = {name: _registry(name, "1.0.0", dependencies={"leaf": "1"}) for name in ("one", "two")}
    packages.update({name + "/leaf": _registry("leaf", "1.0.0") for name in ("one", "two")})
    first = _graph(tmp_path, manifest, packages)
    assert first == _graph(tmp_path, manifest, dict(reversed(list(packages.items()))))
    nodes, edges, reasons = first
    children = {target for parent in edges[_ROOT] for target in edges[parent]}
    assert len(children) == 2 and {nodes[k] for k in children} == {"pkg:npm/leaf@1.0.0"}
    assert reasons == {"bun_installation_not_verified"}


@pytest.mark.parametrize("peer", [True, False])
def test_omit_dev_preserves_shared_copy_and_retains_uncertain_entries(tmp_path, peer):
    production = {"dependencies": {"shared": "^1"}}
    if peer:
        production["peerDependencies"] = {"plugin": "*"}
    nodes, edges, reasons = _graph(tmp_path, {"dependencies": {"app-lib": "1"}, "devDependencies": {"test": "1"}}, {
        "app-lib": _registry("app-lib", "1.0.0", **production),
        "test": _registry("test", "1.0.0", dependencies={"shared": "^1"}),
        "shared": _registry("shared", "1.0.0")}, include_dev=False)
    assert ("dev_scope_not_distinguishable" in reasons) == peer
    assert ("pkg:npm/test@1.0.0" in nodes.values()) == peer
    lib, = edges[_ROOT]
    assert [nodes[child] for child in edges[lib]] == ["pkg:npm/shared@1.0.0"]


@pytest.mark.parametrize("body", [b'{"dependencies":{bad', b'{"dependencies":false}', b'{"dependencies": {},}'])
def test_invalid_manifest_keeps_the_lock_inventory_without_claiming_a_root_path(tmp_path, body):
    _project(tmp_path)
    (tmp_path / "package.json").write_bytes(body)
    bom = read_bun_lock(tmp_path / "bun.lock", include_dev=False)
    assert len(bom["components"]) == 3 and not any(edge["ref"] == _ROOT for edge in bom["dependencies"])
    assert "bun_manifest_invalid" in bom["depreach"]["reasons"]
    assert bom["depreach"]["manifest_sha256"] == hashlib.sha256(body).hexdigest()


def test_do_not_offer_nested_bun_manifests_to_pnpm(tmp_path):
    gaps = [{"path": f"apps/{path}/package.json", "reason": "unsupported_or_missing_lock"}
            for path in ("one/nested", "other")]
    inputs = [tmp_path / "pnpm-lock.yaml", tmp_path / "apps/one/bun.lock"]
    assert _workspace_candidates(tmp_path, inputs, gaps) == {tmp_path: {"apps/other/package.json"}}
