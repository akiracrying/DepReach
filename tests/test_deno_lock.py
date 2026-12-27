"""Static lock controls for approved Deno npm graphs and withheld origins."""
import hashlib
import json

import pytest

from scripts import deno_lock
from scripts.polyglot import _Inventory, _ROOT
from tests.deno_fixtures import CODEC, GATEWAY, PURL, ROOT, integrity, package


def _lock(*deps):
    return {"version": "5", "specifiers": {ROOT: "2.0.0"}, "npm": {
        GATEWAY: package(GATEWAY, *deps), CODEC: package(CODEC)}}


def _select(lock, *, roots=(ROOT,), exclude=()):
    inv = _Inventory("deno", include_dev=True)
    data = json.dumps(lock)
    options = {}
    if roots is not None:
        options = {"packages": [{"id": name, "integrity": item.get("integrity")}
                                for name, item in lock["npm"].items() if name not in exclude],
                   "roots": list(roots)}
    counts = deno_lock.read_deno(inv, data, **options)
    return inv.export(data.encode()), counts


def _properties(item):
    return {entry["name"].removeprefix("depreach:"): entry["value"] for entry in item["properties"]}


def _links(bom):
    return {dep["ref"]: dep["dependsOn"] for dep in bom["dependencies"]}


@pytest.mark.parametrize("a,b", [("", "@*"), ("@1", "@1.x"), ("@^1.0", "@1.x.x"),
                                 ("@1.2.*", "@~1.2.0"), ("@^1.2", "@^1.2.0")])
@pytest.mark.parametrize("both", [True, False])
def test_equivalent_specifiers_cannot_select_conflicting_direct_instances(a, b, both):
    lock = _lock()
    lock["npm"]["codec@1.2.4"] = package("codec@1.2.4")
    first, second = "npm:codec" + a, "npm:codec" + b
    lock["specifiers"] = {first: "1.2.3", second: "1.2.4"}
    with pytest.raises(ValueError):
        _select(lock, roots=[first, second] if both else [first],
                exclude=() if both else ("codec@1.2.4",))


def test_unapproved_equivalent_key_cannot_supply_an_incompatible_pin():
    lock = _lock()
    lock["specifiers"] = {"npm:codec@1": "1.2.3", "npm:codec@1.x": "2.0.0"}
    with pytest.raises(ValueError):
        _select(lock, roots=["npm:codec@1"])


def test_disjoint_specifiers_can_select_distinct_direct_instances():
    lock = _lock()
    lock["npm"]["codec@2.0.0"] = package("codec@2.0.0")
    lock["specifiers"] = {"npm:codec@1": "1.2.3", "npm:codec@2": "2.0.0"}
    _, counts = _select(lock, roots=lock["specifiers"])
    assert counts["roots"] == 2


def test_only_selected_roots_and_exact_instances_supply_paths():
    lock = _lock("alias@npm:" + CODEC, "extra@npm:" + CODEC)
    lock["specifiers"]["npm:codec@1"] = "1.2.3"
    bom, counts = _select(lock)
    codec, gateway = bom["components"]
    assert codec["purl"] == PURL and _properties(codec)["root"] == "false"
    assert counts["edges"] == counts["roots"] == 1 and counts["aliases"] == 2
    assert _links(bom) == {_ROOT: [gateway["bom-ref"]], gateway["bom-ref"]: [codec["bom-ref"]]}
    assert _properties(gateway) == {
        "deno_id": hashlib.sha256(GATEWAY.encode()).hexdigest(),
        "root": "true", "integrity": integrity(GATEWAY), "peer": "false",
        "aliases": '[["alias","depreach:deno:1"],["extra","depreach:deno:1"]]'}
    assert bom["depreach"]["completeness"] == "partial"
    assert bom["depreach"]["installed_tree_verified"] is False
    assert bom["depreach"]["source_artifacts_verified"] is False


@pytest.mark.parametrize("suffix", ["_private@1.2.3", "_private@1.2.3__peer@2.0.0_other@1.0.0",
                                    "_@scope+private@1.0.0", "_a_private_peer@2.0.0"])
def test_scoped_name_peer_instances_and_aliases_do_not_disclose_unselected_peers(suffix):
    child = "@scope/codec@1.2.3"
    other = child + suffix
    lock = _lock("@app/legacy@npm:" + other)
    del lock["npm"][CODEC]
    lock["npm"][child] = package(child)
    lock["npm"][other] = package(child)
    lock["npm"]["other@2.0.0"] = package("other@2.0.0", child)
    lock["specifiers"]["npm:other@^2"] = "2.0.0"
    bom, counts = _select(lock, roots=[ROOT, "npm:other@^2"])
    assert counts["peers"] == counts["aliases"] == 1
    assert counts["approved"] == 4 and counts["roots"] == counts["edges"] == 2
    assert "private" not in json.dumps(bom)
    members = {c["bom-ref"]: c for c in bom["components"]}
    links = _links(bom)
    peers = []
    for ref in links[_ROOT]:
        parent = members[ref]
        target, = links[ref]
        props = _properties(members[target])
        peers.append(target)
        assert members[target]["purl"] == "pkg:npm/%40scope/codec@1.2.3"
        if parent["name"] == "gateway":
            assert props["peer"] == "true" and props["deno_id"] == hashlib.sha256(other.encode()).hexdigest()
            assert json.loads(_properties(parent)["aliases"]) == [["@app/legacy", target]]
        else:
            assert props["peer"] == "false" and props["deno_id"] == hashlib.sha256(child.encode()).hexdigest()
    assert len(set(peers)) == 2


@pytest.mark.parametrize("suffix", ["_", "__peer@1.0.0", "_peer@", "_peer@1.0.0_", "_@scope/peer@1.0.0",
                                    "_peer@1.0.0___a@1.0.0", "_peer@1.0.0__b", "_peer@latest", "_file:path"])
def test_malformed_peer_suffix_cannot_authorize_a_public_coordinate(suffix):
    lock = _lock()
    lock["npm"][CODEC + suffix] = lock["npm"].pop(CODEC)
    with pytest.raises(ValueError):
        _select(lock)


def test_order_independent_of_lock_and_approval_serialization():
    lock = _lock("codec", "alias@npm:codec@1.2.3")
    before, counts = _select(lock)
    lock["npm"] = dict(reversed(lock["npm"].items()))
    lock["npm"][GATEWAY]["dependencies"].reverse()
    after, current = _select(lock)
    assert before.pop("depreach")["input_sha256"] != after.pop("depreach")["input_sha256"]
    assert before == after and counts == current and counts["edges"] == counts["aliases"] == 1


@pytest.mark.parametrize("variant", ["codec@1.2.4", CODEC + "_peer@1.0.0"])
@pytest.mark.parametrize("approve_variant", [True, False])
def test_ambiguous_bare_name_never_picks_arbitrary_copy(variant, approve_variant):
    lock = _lock("codec")
    lock["npm"][variant] = package(variant.split("_")[0])
    bom, counts = _select(lock, exclude=() if approve_variant else (variant,))
    assert counts["missing"] == 1 and counts["edges"] == 0
    assert "deno_dependency_unresolved" in bom["depreach"]["reasons"] and set(_links(bom)) == {_ROOT}
    lock["npm"][GATEWAY]["dependencies"] = [CODEC]
    bom, counts = _select(lock, exclude=() if approve_variant else (variant,))
    assert counts["missing"] == 0 and counts["edges"] == 1


@pytest.mark.parametrize("dep", ["absent", "absent@1.2.3", "alias@npm:absent@1.2.3", "codec@1.2.4",
                                 "@scope/alias@npm:codec@1.2.4", "codec@1.2.3_missed@3.0.0"])
def test_missing_required_target_never_falls_back_to_nearby_name(dep):
    bom, counts = _select(_lock(dep))
    assert counts["approved"] == 2 and counts["edges"] == counts["aliases"] == 0 and counts["missing"] == 1
    assert set(_links(bom)) == {_ROOT} and dep not in json.dumps(bom)


def test_anonymous_mode_keeps_only_counts_and_explicit_gaps():
    lock = _lock("codec")
    lock.update(jsr={"@private/codec@1.2.3": {"integrity": "private"}},
                remote={"https://private/module.ts": "secret"},
                redirects={"https://old": "https://private"},
                workspace={"members": {"private": {"dependencies": ["npm:codec@*"]}},
                           "links": {"private": {}}, "packageJson": {"overrides": {"codec": "1.0.0"}}})
    lock["npm"][GATEWAY].update(os=["linux"], cpu=["arm64"], optionalDependencies=["private"],
                                optionalPeers=["peer"], scripts=True, deprecated=False, bin=True)
    bom, counts = _select(lock, roots=None)
    assert counts == dict(npm=2, approved=0, roots=0, edges=0, aliases=0, peers=0, jsr=1, remote=1, redirects=1,
                          missing=0, optional=2, workspace=1, links=1, overrides=1, platform=1)
    assert bom["components"] == bom["dependencies"] == []
    assert bom["depreach"]["completeness"] == "unknown"
    assert set(bom["depreach"]["reasons"]) == {"no_versioned_components", *deno_lock.REASONS} - {
        "deno_peer_context_opaque", "deno_dependency_unresolved", "deno_roots_unknown"}
    for private in ("codec", "gateway", "private", "https:", "secret"):
        assert private not in json.dumps(bom)


def test_excluded_registries_and_optional_peers_are_never_required_npm_edges():
    lock = _lock()
    lock.update(jsr={"@private/codec@1.2.3": {"integrity": "private"}},
                remote={"https://private": "digest"}, redirects={"https://old": "https://private"})
    lock["npm"][GATEWAY].update(optionalDependencies=["codec"], optionalPeers=["peer"])
    lock["npm"]["private@1.0.0"] = {"tarball": "https://private"}
    bom, counts = _select(lock, exclude=["private@1.0.0"])
    assert counts["npm"] == 3 and counts["approved"] == 2 and counts["optional"] == 2
    assert counts["missing"] == counts["edges"] == 0 and set(_links(bom)) == {_ROOT}
    assert "private" not in json.dumps(bom) and "https:" not in json.dumps(bom)
    assert "deno_optional_unmodeled" in bom["depreach"]["reasons"]


@pytest.mark.parametrize("workspace", [{"links": {"private": {}}}, {"patches": {"private": {}}},
                                       {"npmOverrides": {"codec": "1.2.3"}},
                                       {"packageJson": {"overrides": {"codec": "1.2.3"}}}])
def test_externally_rewritten_edges_cannot_be_approved(workspace):
    with pytest.raises(ValueError):
        _select(dict(_lock(), workspace=workspace))


@pytest.mark.parametrize("spec", ["npm:@scope/gateway@^2.0.0", "npm:@scope/gateway", "npm:@scope/gateway@*",
                                  "npm:@scope/gateway@>=2 <3", "npm:@scope/gateway@2.0.0"])
def test_scoped_root_requests_select_exact_peer_instance(spec):
    full = "2.0.0_peer@2.0.0"
    name = "@scope/gateway@" + full
    data = {"version": "5", "specifiers": {spec: full}, "npm": {name: package(name)}}
    bom, counts = _select(data, roots=[spec])
    assert counts["roots"] == counts["peers"] == 1
    assert _links(bom)[_ROOT] == [bom["components"][0]["bom-ref"]]


@pytest.mark.parametrize("spec", ["npm:gateway@^3", "npm:gateway@1.2.0", "npm:gateway@latest",
                                  "npm:gateway@npm:other@^2", "npm:gateway@", "jsr:gateway@^2", "gateway"])
def test_contradictory_root_is_not_a_direct_edge(spec):
    lock = _lock()
    lock["specifiers"] = {spec: "2.0.0"}
    with pytest.raises(ValueError):
        _select(lock, roots=[spec])


@pytest.mark.parametrize("value", [None, "", False, 4, "1.2", "1.2.3.4", "1.2.3-beta.01", "v1.2.3",
                                   "9007199254740992.0.0", "1.2.3-rc/", "1.02.03", "1.2.3_test"])
def test_unapproved_coordinate_cannot_be_projected(value):
    with pytest.raises(ValueError):
        deno_lock.package("codec", value)


@pytest.mark.parametrize("value", [None, "", False, "@scope/", "a/b", "b@codec", "a" * 215, "CODEC", ".name",
                                   "@scope/..", "name#frag", "a\\b", "npm:alias", "a\nb"])
def test_unsafe_registry_names(value):
    assert not deno_lock.valid_name(value)
    with pytest.raises(ValueError):
        deno_lock.package(value, "1.0.0")


@pytest.mark.parametrize("value", [None, "", False, "sha512-AAAA", "sha1-" + "A" * 91, "sha512-" + "A" * 88,
                                   "sha512-" + "A" * 85 + "B==", "sha512-" + "!" * 88, "sha512-" + "é" * 88])
def test_integrity_requires_canonical_sha512(value):
    assert not deno_lock.valid_integrity(value)
    lock = _lock()
    lock["npm"][CODEC]["integrity"] = value
    with pytest.raises(ValueError):
        _select(lock)


@pytest.mark.parametrize("deps", [[GATEWAY], ["codec", CODEC], ["codec", "codec@npm:" + CODEC],
                                  ["alias@npm:"], ["alias@npm:codec"], ["alias@npm:" + CODEC] * 2])
def test_duplicate_ambiguous_or_self_references(deps):
    with pytest.raises(ValueError):
        _select(_lock(*deps))


@pytest.mark.parametrize("exclude_duplicate", [True, False])
@pytest.mark.parametrize("conflict", [{"integrity": integrity("wrong")}, {"tarball": "https://private"}])
def test_approved_release_cannot_acquire_a_second_origin(exclude_duplicate, conflict):
    lock = _lock()
    alternate = CODEC + "_peer@1.0.0"
    lock["npm"][alternate] = dict(package(CODEC), **conflict)
    with pytest.raises(ValueError):
        _select(lock, exclude=[alternate] if exclude_duplicate else [])


@pytest.mark.parametrize("key", ["optionalDependencies", "optionalPeers"])
def test_required_key_cannot_also_be_optional(key):
    lock = _lock("codec")
    lock["npm"][GATEWAY][key] = ["codec"]
    with pytest.raises(ValueError):
        _select(lock)


def test_reject_cycle_across_two_packages():
    lock = _lock("codec")
    lock["npm"][CODEC]["dependencies"] = ["gateway"]
    with pytest.raises(ValueError):
        _select(lock)


@pytest.mark.parametrize("bad", ['{"version":"5","version":"5"}', '{"version":"5","npm":{"a":1,"a":2}}',
                                  '{"version":"5","remote":{"name":NaN}}', '{"version":"5","npm":Infinity}',
                                  "[" * 1100 + "]" * 1100, "null", "[]", "false", '{"version":5}', '{"version":"4"}',
                                  '{"version":"5","extra":{}}', '{"version":"5","npm":{"codec":{}}}',
                                  '{"version":"5","npm":{"a@1":{"scripts":"true"}}}',
                                  '{"version":"5","npm":{"a@1":{"peerDependencies":[]}}}',
                                  '{"version":"5","npm":{"a@1":{"dependencies":[null]}}}'])
def test_reject_ambiguous_or_unbounded_input(bad):
    with pytest.raises(ValueError):
        deno_lock.read_deno(_Inventory("deno", True), bad)


def test_count_limits_apply_across_excluded_packages_too():
    with pytest.raises(ValueError):
        _select({"version": "5", "npm": {f"p{i}@1.0.0": {} for i in range(10_001)}}, roots=None)
    lock = _lock("codec")
    lock["npm"][CODEC]["optionalPeers"] = ["optional"] * 50_000
    with pytest.raises(ValueError):
        _select(lock, roots=None)
