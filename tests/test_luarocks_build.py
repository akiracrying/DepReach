"""Exercise protected, scope-aware LuaRocks graphs and saved evidence."""
import hashlib
import json

import pytest

from scripts import luarocks_build, polyglot, snapshot_graph


_LOCK = """return {
    dependencies = { gateway = "3.1-1", ["team/codec"] = "2.0-2" },
    build_dependencies = { ["team/codec"] = "2.0-2" },
    test_dependencies = { ["team/codec"] = "2.0-1" }
}
"""
_REGISTRY = "https://luarocks.org"
_RUNTIME, _BUILD, _TEST = "dependencies", "build_dependencies", "test_dependencies"
_DEP = {"name": "team/codec", "requirement": "~> 2, >= 2.0-2"}
_APP = {"scope": _RUNTIME, "root": True, "purl": "pkg:luarocks/gateway@3.1-1", "dependencies": [_DEP]}
_TARGET = {"scope": _RUNTIME, "root": False, "purl": "pkg:luarocks/team/codec@2.0-2", "dependencies": []}
_TOOL = dict(_TARGET, scope=_BUILD, root=True)
_TEST_ONLY = dict(_TARGET, scope=_TEST, root=False, dependencies=None, purl="pkg:luarocks/team/codec@2.0-1")
_ALL = (_APP, _TARGET, _TOOL, _TEST_ONLY)


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make(root, data=_LOCK, packages=_ALL):
    inventory = root / "inventory"
    inventory.mkdir(exist_ok=True)
    lock = inventory / "luarocks.lock"
    lock.write_bytes(data.encode())
    receipt = root / "approval.json"
    receipt.write_text(json.dumps({"schema": 1, "lock_sha256": _digest(lock), "registry": _REGISTRY,
                                   "packages": packages}), encoding="utf-8")
    return lock, receipt, root / "out"


def _saved(paths, *, raw=False, include_dev=True):
    lock, receipt, _ = paths
    if raw:
        bom = polyglot.read_lock(lock, include_dev=include_dev)
        metadata, build = bom.pop("depreach"), None
    else:
        selection = luarocks_build.Selection(*paths)
        bom, metadata, _, _ = selection.scan()
        build = selection.build
        assert build == dict(schema=1, registry=_REGISTRY, lock_sha256=_digest(lock), build_sha256=_digest(receipt))
    assert metadata["evidence"] == "lockfile" and metadata["input_sha256"] == _digest(lock)
    assert metadata["installed_tree_verified"] is metadata["source_artifacts_verified"] is False
    saved = {k: metadata[k] for k in ("input_sha256", "luarocks_counts", "luarocks_graph_sha256",
                                     "provider", "completeness")}
    saved.update(instances=len(bom["components"]), manifest="lua/" + lock.name if raw else lock.name,
                 manifest_sha256=None, update="not_requested", inventory_reasons=metadata["reasons"])
    if build:
        saved["luarocks_build"] = build
    luarocks_build.validate_saved(saved, bom, include_dev)
    return saved, bom


@pytest.mark.parametrize("include_dev", [True, False])
def test_raw_lock_exposes_only_counts(tmp_path, include_dev):
    saved, bom = _saved(_make(tmp_path), raw=True, include_dev=include_dev)
    assert not bom["components"] and not bom["dependencies"]
    assert saved["luarocks_counts"] == dict(locked=4, approved=0, runtime=2, build=1, test=1, interpreter=0,
                                             roots=0, edges=0, missing=0, undeclared=0)
    assert saved["completeness"] == "unknown" and "luarocks_registry_unapproved" in saved["inventory_reasons"]
    assert ("dev_scope_not_distinguishable" in saved["inventory_reasons"]) == (not include_dev)
    assert not any(name in json.dumps([saved, bom]) for name in ("gateway", "codec", "team", "2.0-2"))


def test_scope_and_revision_are_independent(tmp_path):
    paths = _make(tmp_path)
    saved, bom = _saved(paths)
    assert saved["luarocks_counts"] == dict(locked=4, approved=4, runtime=2, build=1, test=1, interpreter=0,
                                             roots=2, edges=1, missing=0, undeclared=1)
    assert saved["completeness"] == "partial"
    assert saved["inventory_reasons"] == ["luarocks_dependencies_undeclared", "luarocks_installation_unverified",
                                           "luarocks_roots_unknown"]
    tool, app, child, test = bom["components"]
    assert child["purl"] == tool["purl"] == _TARGET["purl"]
    assert child["bom-ref"] != tool["bom-ref"]
    assert luarocks_build.package(child).namespace == "team"
    assert luarocks_build.details(tool) == dict(scope=_BUILD, root=True, dependencies_known=True)
    assert luarocks_build.details(test) == dict(scope=_TEST, root=False, dependencies_known=False)
    assert test["version"] == "2.0-1"
    graph = luarocks_build.Selection(*paths).scan()[2]
    route = graph.path(child["bom-ref"])
    assert route["luarocks"] == dict(scope=_RUNTIME, root=False, dependencies_known=True)
    assert [row["to"] for row in route["steps"]] == [app["bom-ref"], child["bom-ref"]]
    assert len(graph.path(tool["bom-ref"])["steps"]) == 1
    assert graph.path(test["bom-ref"])["status"] == "unknown"


def test_approved_parent_is_not_implicitly_a_root(tmp_path):
    paths = _make(tmp_path, packages=[dict(_APP, root=False), _TARGET])
    saved, bom = _saved(paths)
    assert not saved["luarocks_counts"]["roots"] and saved["luarocks_counts"]["edges"] == 1
    route = luarocks_build.Selection(*paths).scan()[2].path(bom["components"][1]["bom-ref"])
    assert route["status"] == "unknown" and not route["steps"]
    assert [row["purl"] for row in route["locked_parents"]] == [_APP["purl"]]


@pytest.mark.parametrize("name", ["team/codec", "other/codec", "codec", "private", "lua"])
def test_unapproved_or_absent_edges_do_not_cross_namespaces_or_scopes(tmp_path, name):
    app = dict(_APP, dependencies=[dict(_DEP, name=name)])
    saved, bom = _saved(_make(tmp_path, packages=[app, _TOOL]))
    assert saved["luarocks_counts"]["missing"] == 1 and not saved["luarocks_counts"]["edges"]
    assert {"luarocks_dependency_unresolved", "luarocks_unapproved_rock"} <= set(saved["inventory_reasons"])
    assert not any(value in json.dumps([saved, bom]) for value in ("private", "other", _DEP["requirement"]))


def test_unapproved_rock_and_interpreter_are_counted_separately(tmp_path):
    data = _LOCK.replace("gateway =", 'lua = "5.4-1", private = "9.1-5", gateway =')
    app = dict(_APP, dependencies=[_DEP, {"name": "lua", "requirement": "~> 5.4"},
                                   {"name": "private", "requirement": ""}])
    saved, bom = _saved(_make(tmp_path, data, [app, *_ALL[1:]]))
    assert saved["luarocks_counts"] == dict(locked=6, approved=4, runtime=4, build=1, test=1, interpreter=1,
                                             roots=2, edges=1, missing=2, undeclared=1)
    assert {"luarocks_unapproved_rock", "luarocks_interpreter_unverified"} <= set(saved["inventory_reasons"])
    assert not any(name in json.dumps([saved, bom]) for name in ("private", "5.4", "9.1-5"))
    for name in ("lua", "private"):
        bad = dict(_APP, dependencies=[{"name": name, "requirement": ">= 10"}])
        with pytest.raises(ValueError):
            luarocks_build.Selection(*_make(tmp_path, data, [bad]))


def test_independent_namespaces_and_shortest_route(tmp_path):
    data = _LOCK.replace("gateway =", '["alt/codec"] = "2.0-2", gateway =')
    alt = dict(_TARGET, purl="pkg:luarocks/alt/codec@2.0-2", dependencies=[_DEP])
    app = dict(_APP, dependencies=[dict(_DEP, name="alt/codec"), _DEP])
    paths = _make(tmp_path, data, [alt, app, _TARGET])
    saved, bom = _saved(paths)
    assert saved["luarocks_counts"]["edges"] == 3
    first, parent, target = bom["components"]
    route = luarocks_build.Selection(*paths).scan()[2].path(target["bom-ref"])
    assert [row["to"] for row in route["steps"]] == [parent["bom-ref"], target["bom-ref"]]
    assert route["steps"][-1]["alternate_parents"] == [first["bom-ref"]]


@pytest.mark.parametrize("packages", [
    [], [_APP, _APP], [dict(_APP, root=1)], [dict(_APP, scope=[])], [dict(_APP, scope=_TEST)],
    [dict(_APP, scope="runtime")], [dict(_APP, dependencies={})], [dict(_APP, extra=0)],
    [dict(_TARGET, scope=_TEST)], [dict(_TARGET, purl="pkg:luarocks/codec@2.0-2")],
    [dict(_TARGET, purl="pkg:luarocks/team/codec@2.0-1")], [dict(_TARGET, purl="pkg:cocoapods/codec@2.0-2")],
    [dict(_TARGET, purl="pkg:luarocks/team/codec@2.0-2?repository_url=mirror")],
    [dict(_TARGET, purl="pkg:luarocks/lua@5.4-1")],
    [dict(_APP, dependencies=[_DEP, dict(_DEP, requirement="")])],
    [dict(_APP, dependencies=[dict(_DEP, requirement=">= 2.0-3")])],
    [dict(_APP, dependencies=[dict(_DEP, name="secret", requirement="any")])],
    [dict(_APP, dependencies=[dict(_DEP, name="INVALID")])],
    [dict(_APP, dependencies=[dict(_DEP, extra=0)])],
    [dict(_APP, dependencies=[dict(_DEP, requirement=3)]), _TARGET],
    [dict(_APP, dependencies=[dict(_DEP, requirement="~= 2.0-2")]), _TARGET],
    [dict(_APP, dependencies=[{"name": "gateway", "requirement": ""}])],
    [_APP, dict(_TARGET, dependencies=[{"name": "gateway", "requirement": ""}])],
])
def test_invalid_approval_contradiction_or_cycle(tmp_path, packages):
    data = _LOCK.replace("gateway =", 'lua = "5.4-1", gateway =')
    with pytest.raises(ValueError):
        luarocks_build.Selection(*_make(tmp_path, data, packages))


@pytest.mark.parametrize("changes", [dict(schema=True), dict(extra=0), dict(lock_sha256="0" * 64),
                                      dict(registry="https://mirror.invalid/"), dict(packages=None)])
def test_bad_header(tmp_path, changes):
    paths = _make(tmp_path)
    receipt = paths[1]
    receipt.write_text(json.dumps(dict(json.loads(receipt.read_text()), **changes)), encoding="utf-8")
    with pytest.raises(ValueError):
        luarocks_build.Selection(*paths)


@pytest.mark.parametrize("file", [0, 1])
def test_confirm_input_identity(tmp_path, file):
    paths = _make(tmp_path)
    selection = luarocks_build.Selection(*paths)
    paths[file].write_bytes(paths[file].read_bytes() + b"\n")
    with pytest.raises(ValueError):
        selection.scan()


@pytest.mark.parametrize("limit", ["_MAX_METADATA", "_MAX_LINKS"])
def test_limits_at_selection_and_replay(tmp_path, monkeypatch, limit):
    paths = _make(tmp_path)
    saved, bom = _saved(paths)
    size = sum(len(item["properties"][-1]["value"]) for item in bom["components"])
    monkeypatch.setattr(luarocks_build, limit, 0 if limit == "_MAX_LINKS" else size - 1)
    with pytest.raises(ValueError):
        luarocks_build.Selection(*paths)
    with pytest.raises(ValueError):
        luarocks_build.validate_saved(saved, bom, True)


def test_include_dev_and_graph_digest(tmp_path):
    paths = _make(tmp_path)
    saved, bom = _saved(paths)
    with pytest.raises(ValueError):
        luarocks_build.validate_saved(saved, bom, False)
    saved["luarocks_graph_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        luarocks_build.validate_saved(saved, bom, True)
    lock, receipt, _ = paths
    raw = lock.read_bytes()
    approval = json.loads(receipt.read_text()), _digest(receipt)
    with pytest.raises(ValueError):
        luarocks_build.project(polyglot._Inventory("luarocks", False), raw.decode(), raw, approval=approval)


def _reject_after_reseal(saved, bom):
    saved["luarocks_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], saved["luarocks_counts"], saved["inventory_reasons"], saved.get("luarocks_build"))
    with pytest.raises(ValueError):
        luarocks_build.validate_saved(saved, bom, True)


def test_hidden_interpreter_cannot_share_a_scope_with_namespaced_lua(tmp_path):
    data = 'return {dependencies = {["team/lua"]="5.4-1", private="2.1-1"}}'
    app = dict(_APP, purl="pkg:luarocks/team/lua@5.4-1", dependencies=[])
    saved, bom = _saved(_make(tmp_path, data, [app]))
    saved["luarocks_counts"]["interpreter"] = 1
    saved["inventory_reasons"] = ["luarocks_installation_unverified", "luarocks_interpreter_unverified"]
    _reject_after_reseal(saved, bom)


@pytest.mark.parametrize("mutate", [
    lambda s: s.update(provider="purl"),
    lambda s: s.update(manifest="inner/luarocks.lock"),
    lambda s: s.update(manifest_sha256="0" * 64),
    lambda s: s.update(update="applied"),
    lambda s: s.update(instances=True),
    lambda s: s.update(completeness="complete"),
    lambda s: s.update(inventory_reasons=[]),
    lambda s: s.pop("luarocks_build"),
    lambda s: s["luarocks_build"].update(schema=True),
    lambda s: s["luarocks_build"].update(lock_sha256="0" * 64),
    lambda s: s["luarocks_build"].update(registry="https://mirror.invalid/"),
    lambda s: s["luarocks_counts"].update(approved=1),
    lambda s: s["luarocks_counts"].update(locked=5),
    lambda s: s["luarocks_counts"].update(runtime=1, test=2),
    lambda s: s["luarocks_counts"].update(roots=3),
    lambda s: s["luarocks_counts"].update(undeclared=0),
    lambda s: s["luarocks_counts"].update(missing=1),
    lambda s: s["luarocks_counts"].update(edges=True),
    lambda s: s["luarocks_counts"].update(extra=0),
    lambda s: s["luarocks_counts"].update(locked=6, interpreter=2, runtime=4),
])
def test_saved_counts_and_approval_consistency(tmp_path, mutate):
    saved, bom = _saved(_make(tmp_path))
    mutate(saved)
    _reject_after_reseal(saved, bom)


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(version=True),
    lambda b: b["components"].reverse(),
    lambda b: b["dependencies"].clear(),
    lambda b: b["dependencies"][0].update(dependsOn=["depreach:luarocks:1"]),
    lambda b: b["components"][0].update(extra=0),
    lambda b: b["components"][0].update(name="other"),
    lambda b: b["components"][0].update(version="2.0-1"),
    lambda b: b["components"][0].update(group="other"),
    lambda b: b["components"][1].update(group=None),
    lambda b: b["components"][0]["properties"].reverse(),
    lambda b: b["components"][0]["properties"][0].update(value=_RUNTIME),
    lambda b: b["components"][0]["properties"][1].update(value=True),
    lambda b: b["components"][0]["properties"][1].update(value="false"),
    lambda b: b["components"][1]["properties"][2].update(value="[]"),
    lambda b: b["components"][1]["properties"][2].update(value='{"missing":true,"requires":{}}'),
    lambda b: b["components"][1]["properties"][2].update(value='{"missing":1,"requires":null}'),
    lambda b: b["components"][1]["properties"][2].update(value='{"missing":0,"missing":0,"requires":{}}'),
    lambda b: b["components"][1]["properties"][2].update(value='{"missing":0,"requires":{"other":""}}'),
    lambda b: b["components"][1]["properties"][2].update(value='{"missing":0,"requires":{"team/codec":">2.0-2"}}'),
])
def test_saved_scope_constraints_and_edges(tmp_path, mutate):
    saved, bom = _saved(_make(tmp_path))
    mutate(bom)
    _reject_after_reseal(saved, bom)
