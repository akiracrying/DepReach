"""Reconcile Deno selection receipts and graphs before using a saved inventory."""
import hashlib
import json

import pytest

from scripts import ci, deno_build, polyglot, snapshot_graph, watch
from tests.deno_fixtures import CODEC, GATEWAY, ROOT, approval, integrity, package, prepare, read, write


def _saved(tmp_path, *, raw=False, include_dev=True):
    prepare(tmp_path)
    lock, receipt = tmp_path / "inventory/deno.lock", tmp_path / "approval.json"
    if raw:
        bom = polyglot.read_lock(lock, include_dev=include_dev)
        inventory = bom.pop("depreach")
        build = None
    else:
        selected = deno_build.Selection(lock, receipt, tmp_path / "out")
        bom, inventory, _, _ = selected.scan()
        build = selected.build
    assert inventory["evidence"] == "lockfile"
    assert inventory["installed_tree_verified"] is inventory["source_artifacts_verified"] is False
    saved = {k: inventory[k] for k in ("input_sha256", "deno_counts", "deno_graph_sha256", "provider", "completeness")}
    saved.update(instances=len(bom["components"]), manifest="pkg/deno.lock" if raw else "deno.lock",
                 manifest_sha256=None, update="not_requested", inventory_reasons=inventory["reasons"])
    if build:
        saved["deno_build"] = build
    deno_build.validate_saved(saved, bom, include_dev)
    return saved, bom


def _reject(saved, bom, *, rehash=True, include_dev=True):
    if rehash:
        saved["deno_graph_sha256"] = snapshot_graph.digest(
            bom, saved["input_sha256"], saved["deno_counts"], saved["inventory_reasons"], saved.get("deno_build"))
    with pytest.raises(ValueError):
        deno_build.validate_saved(saved, bom, include_dev)


@pytest.mark.parametrize("change", [
    lambda p: p.update(provider="npm"),
    lambda p: p.update(manifest="member/deno.lock"),
    lambda p: p.update(manifest_sha256="b" * 64),
    lambda p: p.update(instances=2.0),
    lambda p: p.update(completeness="complete"),
    lambda p: p.update(update="applied"),
    lambda p: p.update(inventory_reasons=[]),
    lambda p: p.update(input_sha256="0" * 64),
    lambda p: p.pop("deno_build"),
    lambda p: p["deno_build"].update(schema=True),
    lambda p: p["deno_build"].update(build_sha256="x" * 64),
    lambda p: p["deno_build"].update(lock_sha256="f" * 64),
    lambda p: p["deno_build"].update(registry="https://registry.npmjs.org.invalid"),
    lambda p: p["deno_build"].update(unknown=True),
    lambda p: p["deno_counts"].update(aliases=True),
    lambda p: p["deno_counts"].update(aliases=0),
    lambda p: p["deno_counts"].update(approved=1),
    lambda p: p["deno_counts"].update(edges=2),
    lambda p: p["deno_counts"].update(roots=0),
    lambda p: p["deno_counts"].update(peers=1),
    lambda p: p["deno_counts"].update(npm=1),
    lambda p: p["deno_counts"].update(redirects=-1),
    lambda p: p["deno_counts"].update(jsr=10_001),
    lambda p: p["deno_counts"].update(untrusted=0),
])
def test_saved_project_contradictions_survive_rehash(tmp_path, change):
    saved, bom = _saved(tmp_path)
    change(saved)
    _reject(saved, bom)


@pytest.mark.parametrize("field,value", [
    ("optional", 50_000), ("missing", 50_000), ("links", 1), ("overrides", 1), ("platform", 3)
])
def test_cross_field_budgets_and_excluded_builds(tmp_path, field, value):
    from scripts.deno_lock import reasons

    saved, bom = _saved(tmp_path)
    saved["deno_counts"][field] = value
    saved["inventory_reasons"] = sorted(reasons(saved["deno_counts"]))
    _reject(saved, bom)


@pytest.mark.parametrize("change", [
    lambda b: b.update(version=True),
    lambda b: b["metadata"]["component"].update(name="private-app"),
    lambda b: b["components"].reverse(),
    lambda b: b["components"][0].update(name="alias"),
    lambda b: b["components"][0].update(group="@scope"),
    lambda b: b["components"][0].update(version="1.2.4"),
    lambda b: b["components"][0].update(purl="pkg:npm/codec@1.2.3?private=1"),
    lambda b: b["components"][0]["properties"].reverse(),
    lambda b: b["components"][0]["properties"][0].update(value="a" * 64),
    lambda b: b["components"][0]["properties"][1].update(value="sha512-invalid"),
    lambda b: b["components"][0]["properties"][2].update(value="true"),
    lambda b: b["components"][0]["properties"][3].update(value="true"),
    lambda b: b["components"][1]["properties"][4].update(name="depreach:untrusted"),
    lambda b: b["dependencies"].clear(),
    lambda b: b["dependencies"][0].update(dependsOn=["depreach:deno:2"]),
    lambda b: b["dependencies"][-1].update(dependsOn=["depreach:deno:1"]),
])
def test_saved_instance_contradictions_survive_rehash(tmp_path, change):
    saved, bom = _saved(tmp_path)
    change(bom)
    _reject(saved, bom)


@pytest.mark.parametrize("aliases", [
    None, "{}", "[", "[[]]", "[0]", '["alias"]', '[["a",null]]', '[["a","depreach:deno:1",true]]',
    '[["Alias","depreach:deno:1"]]', '[["alias", "depreach:deno:1"]]', '[["alias","depreach:deno:3"]]',
    '[["alias","depreach:deno:2"]]', '[["alias","depreach:root"]]',
    '[["z","depreach:deno:1"],["a","depreach:deno:1"]]',
    '[["a","depreach:deno:1"],["a","depreach:deno:1"]]',
])
def test_recheck_requires_canonical_aliases_on_recorded_edges(tmp_path, aliases):
    saved, bom = _saved(tmp_path)
    bom["components"][1]["properties"][-1]["value"] = aliases
    if aliases and aliases.count("depreach:deno:1") == 2:
        saved["deno_counts"]["aliases"] = 2
    _reject(saved, bom)


@pytest.mark.parametrize("raw,include_dev", [(True, False), (True, True), (False, True)])
def test_lock_digest_and_scope_are_stable_across_rechecks(tmp_path, raw, include_dev):
    saved, bom = _saved(tmp_path, raw=raw, include_dev=include_dev)
    _reject(saved, bom, include_dev=not include_dev)
    saved["deno_graph_sha256"] = "0" * 64
    _reject(saved, bom, rehash=False, include_dev=include_dev)


@pytest.mark.parametrize("name", ["deno.lock", "approval.json"])
def test_selection_rejects_late_input_change(tmp_path, name):
    prepare(tmp_path)
    lock, receipt = tmp_path / "inventory/deno.lock", tmp_path / "approval.json"
    selection = deno_build.Selection(lock, receipt, tmp_path / "out")
    changed = lock if name == "deno.lock" else receipt
    changed.write_bytes(changed.read_bytes() + b"\n")
    with pytest.raises(ValueError):
        selection.scan()


def test_watch_stops_before_lookup_for_rehashed_alias_to_an_unrelated_instance(tmp_path, monkeypatch):
    argv = prepare(tmp_path, "conflicting")
    assert ci.main(argv) == 1
    saved = tmp_path / "out"
    summary, sbom = saved / "summary.json", saved / "project-0001/sbom.json"
    report, bom = read(summary), read(sbom)
    project, = report["projects"]
    gateway, = [c for c in bom["components"] if c["name"] == "gateway"]
    unrelated, = [c for c in bom["components"] if c["version"] == "1.2.4"]
    gateway["properties"][-1]["value"] = json.dumps([["alias", unrelated["bom-ref"]]], separators=(",", ":"))
    write(sbom, bom)
    project["sbom_sha256"] = hashlib.sha256(sbom.read_bytes()).hexdigest()
    project["deno_graph_sha256"] = snapshot_graph.digest(
        bom, project["input_sha256"], project["deno_counts"], project["inventory_reasons"], project["deno_build"])
    write(summary, report)
    monkeypatch.setattr(ci.Advisories, "prefetch", lambda *a: pytest.fail("unexpected lookup"))
    output = tmp_path / "watch"
    assert watch.main([str(saved), *argv[1:4], "-o", str(output)]) == 4
    assert read(output / "watch.json")["error"]["stage"] == "previous_report"
    assert not (output / "findings.json").exists()


@pytest.mark.parametrize("change", ["collision", "missing_alias", "different_bytes", "duplicate_id", "cycle"])
def test_two_peer_copies_need_distinct_bindings_and_one_release_digest(tmp_path, change):
    first, second = [CODEC + "_opaque@" + version for version in ("1.0.0", "2.0.0")]
    data = {"version": "5", "specifiers": {ROOT: "2.0.0"}, "npm": {
        GATEWAY: package(GATEWAY, first, "other@npm:" + second), first: package(CODEC), second: package(CODEC)}}
    lock = write(tmp_path / "inventory/deno.lock", data)
    receipt = write(tmp_path / "approval.json", approval(lock, data["npm"], [ROOT]))
    selected = deno_build.Selection(lock, receipt, tmp_path / "out")
    bom, inventory, paths, _ = selected.scan()
    components = bom["components"]
    a, b, parent = components
    assert a["purl"] == b["purl"] and a["bom-ref"] != b["bom-ref"]
    assert b"opaque" not in json.dumps(bom).encode()
    assert set(paths.previous) == {paths.root, a["bom-ref"], b["bom-ref"], parent["bom-ref"]}
    counts = inventory["deno_counts"]
    saved = dict(manifest="deno.lock", provider="deno", input_sha256=inventory["input_sha256"], manifest_sha256=None,
                 update="not_requested", instances=3, completeness="partial", inventory_reasons=inventory["reasons"],
                 deno_build=selected.build, deno_counts=counts, deno_graph_sha256=inventory["deno_graph_sha256"])
    deno_build.validate_saved(saved, bom, True)
    if change == "different_bytes":
        a["properties"][1]["value"] = integrity("different")
    elif change == "duplicate_id":
        a["properties"][0]["value"] = b["properties"][0]["value"]
    elif change == "cycle":
        bom["dependencies"].insert(0, {"ref": a["bom-ref"], "dependsOn": [parent["bom-ref"]]})
        counts["edges"] += 1
    elif change == "missing_alias":
        parent["properties"][-1]["value"] = "[]"
        counts["aliases"] = 0
    else:
        prop = parent["properties"][-1]
        prop["value"] = prop["value"].replace("other", "codec")
    _reject(saved, bom)


@pytest.mark.parametrize("aliases", [True, False])
@pytest.mark.parametrize("ordinary", [True, False])
def test_root_and_parent_bindings_require_exact_import_spelling(tmp_path, aliases, ordinary):
    lock = tmp_path / "inventory/deno.lock"
    packages = {CODEC: package(CODEC), GATEWAY: package(GATEWAY), "codec@1.2.4": package("codec@1.2.4")}
    deps = ["first@npm:" + CODEC, "second@npm:" + CODEC] if aliases else []
    if ordinary:
        deps.append("codec@1.2.4")
    packages[GATEWAY]["dependencies"] = deps
    raw = {"version": "5", "specifiers": {ROOT: "2.0.0", "npm:gateway@2.0.0": "2.0.0"}, "npm": packages}
    write(lock, raw)
    meta = write(tmp_path / "build.json", approval(lock, packages, [ROOT]))
    selection = deno_build.Selection(lock, meta, tmp_path / "out")
    refs = {item["purl"]: item["bom-ref"] for item in selection.bom["components"]}
    parent = refs["pkg:npm/" + GATEWAY]
    child = refs["pkg:npm/" + CODEC]
    assert selection.bindings[None] == {ROOT: parent}
    required = {"first": child, "second": child} if aliases else {}
    if ordinary:
        required["codec"] = refs["pkg:npm/codec@1.2.4"]
    assert selection.bindings[parent] == required
    assert selection.bindings[child] == {}
    assert selection.inventory["deno_counts"]["edges"] == int(aliases) + int(ordinary)
    assert selection.inventory["deno_counts"]["aliases"] == 2 * int(aliases)
    assert ROOT not in json.dumps(selection.bom)


def test_required_imports_cannot_gain_optional_or_excluded_packages(tmp_path):
    lock = tmp_path / "inventory/deno.lock"
    packages = {CODEC: package(CODEC), GATEWAY: package(GATEWAY, "extra")}
    packages[GATEWAY]["optionalDependencies"] = ["codec"]
    write(lock, {"version": "5", "specifiers": {ROOT: "2.0.0"},
                 "npm": {**packages, "extra@1.0.0": package("extra@1.0.0")}})
    meta = write(tmp_path / "build.json", approval(lock, packages, [ROOT]))
    selection = deno_build.Selection(lock, meta, tmp_path / "out")
    assert selection.bindings[selection.bindings[None][ROOT]] == {}
    assert selection.inventory["deno_counts"]["optional"] == 1
    assert selection.inventory["deno_counts"]["missing"] == 1


@pytest.mark.parametrize("pin,request_key", [
    ("2", "^2"), ("2", "^2.0"), ("2", "^2.0.0"), ("2", "2.x"),
    ("2", "2.X"), ("2", "2.*"), ("2.0", "2.0.x"),
])
@pytest.mark.parametrize("separate", [True, False])
def test_shortened_requests_respect_separately_locked_keys(tmp_path, pin, request_key, separate):
    lock = tmp_path / "inventory/deno.lock"
    packages = {GATEWAY: package(GATEWAY)}
    direct = "npm:gateway@" + pin
    requested = "npm:gateway@" + request_key
    specifiers = {direct: "2.0.0"}
    if separate:
        specifiers[requested] = "2.0.0"
    write(lock, {"version": "5", "specifiers": specifiers, "npm": packages})
    meta = write(tmp_path / "build.json", approval(lock, packages, [direct]))
    entry = deno_build.Selection(lock, meta, tmp_path / "out").bindings[None]
    assert (requested in entry) is not separate
    if not separate:
        assert entry[requested] == entry[direct]
    assert not entry.keys() & {"npm:gateway@^2.1", "npm:gateway@^0", "npm:gateway", "gateway", "npm:gateway@*"}
