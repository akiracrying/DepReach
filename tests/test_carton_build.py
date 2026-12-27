"""Exercise CPAN distribution approval, module resolution and saved graph consistency."""
import hashlib
import json

import pytest

from scripts import carton_build, polyglot, snapshot_graph


_HEADER = "# carton snapshot format: version 1.0\nDISTRIBUTIONS\n"
_GATEWAY = """  Project-Gateway-0.8
    pathname: A/AN/ANN/Project-Gateway-0.8.tar.gz
    provides:
      Gateway 3.2
      Gateway::Base 1.0
    requirements:
      Decode::Bytes >= 2.003, < 3
      Decode::Text 0
      Gateway::Base == 1
"""
_CODEC = """  Data-Codec-1.02
    pathname: B/BO/BOB/Data-Codec-1.02.tar.gz
    provides:
      Decode::Bytes v2.3.0
      Decode::Text undef
    requirements:
      perl 5.010001
"""
_PRIVATE = """  Private-Codec-3.0
    pathname: local/Private-Codec-3.0.tar.gz
    provides:
      Hidden::API 9.0
    requirements:
      Secret::Other 0
"""
_APP = {"purl": "pkg:cpan/Project-Gateway@0.8?author=ANN",
        "pathname": "A/AN/ANN/Project-Gateway-0.8.tar.gz"}
_TARGET = {"purl": "pkg:cpan/Data-Codec@1.02?author=BOB",
           "pathname": "B/BO/BOB/Data-Codec-1.02.tar.gz"}
_ROOT = {"module": "Gateway", "requirement": ">= 3"}
_REGISTRY = "https://www.cpan.org/"


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def _make(root, data=_GATEWAY + _CODEC, packages=(_APP, _TARGET), roots=(_ROOT,)):
    inventory = root / "inventory"
    inventory.mkdir(exist_ok=True)
    lock = inventory / "cpanfile.snapshot"
    receipt = root / "approval.json"
    lock.write_bytes((_HEADER + data).encode())
    _write(receipt, {"schema": 1, "snapshot_sha256": _digest(lock), "registry": _REGISTRY,
                     "packages": packages, "roots": roots})
    return lock, receipt, root / "out"


def _saved(paths, *, raw=False, include_dev=True):
    path, receipt, _ = paths
    if raw:
        bom = polyglot.read_lock(path, include_dev=include_dev)
        metadata, build = bom.pop("depreach"), None
    else:
        selection = carton_build.Selection(*paths)
        bom, metadata, _, _ = selection.scan()
        build = selection.build
        assert build == {"schema": 1, "registry": _REGISTRY, "snapshot_sha256": _digest(path),
                         "build_sha256": _digest(receipt)}
    assert metadata["evidence"] == "lockfile" and metadata["input_sha256"] == _digest(path)
    assert metadata["installed_tree_verified"] is metadata["source_artifacts_verified"] is False
    saved = {k: metadata[k] for k in ("input_sha256", "carton_counts", "carton_graph_sha256",
                                     "provider", "completeness")}
    saved.update(instances=len(bom["components"]), manifest="perl/" + path.name if raw else path.name,
                 manifest_sha256=None, update="not_requested", inventory_reasons=metadata["reasons"])
    if build:
        saved["carton_build"] = build
    carton_build.validate_saved(saved, bom, include_dev)
    return saved, bom


@pytest.mark.parametrize("include_dev", [True, False])
def test_raw_snapshot_counts_do_not_assert_registry_origin(tmp_path, include_dev):
    paths = _make(tmp_path, _GATEWAY + _CODEC + _PRIVATE)
    saved, bom = _saved(paths, raw=True, include_dev=include_dev)
    assert not bom["components"] and not bom["dependencies"]
    assert saved["carton_counts"] == dict(distributions=3, approved=0, provided=5, requirements=5,
                                           roots=0, edges=0, missing=0)
    assert saved["completeness"] == "unknown" and "carton_registry_unapproved" in saved["inventory_reasons"]
    assert ("dev_scope_not_distinguishable" in saved["inventory_reasons"]) == (not include_dev)
    for name in ("Gateway", "Data-Codec", "ANN", "Private-Codec", "Hidden::API"):
        assert name not in json.dumps([saved, bom])


def test_module_constraints_aliases_and_self_reference(tmp_path):
    paths = _make(tmp_path)
    saved, bom = _saved(paths)
    assert saved["carton_counts"] == dict(distributions=2, approved=2, provided=4, requirements=4,
                                           roots=1, edges=1, missing=1)
    assert saved["completeness"] == "partial"
    assert saved["inventory_reasons"] == ["carton_dependency_unresolved", "carton_installation_unverified"]
    target, app = bom["components"]
    assert carton_build.package(target).to_string() == _TARGET["purl"] and target["version"] == "1.02"
    assert carton_build.details(app) == {
        "pathname_sha256": hashlib.sha256(_APP["pathname"].encode()).hexdigest(),
        "root": True, "root_modules": ["Gateway"], "provided": 2}
    assert carton_build.links(app) == {target["bom-ref"]: ["Decode::Bytes", "Decode::Text"]}
    assert not carton_build.links(target)
    graph = carton_build.Selection(*paths).scan()[2]
    route = graph.path(target["bom-ref"])
    assert route["status"] == "resolved"
    assert [step["purl"] for step in route["steps"]] == [_APP["purl"], _TARGET["purl"]]
    assert [step["carton_modules"] for step in route["steps"]] == [["Gateway"], ["Decode::Bytes", "Decode::Text"]]


def test_two_root_modules_can_share_one_distribution(tmp_path):
    roots = [_ROOT, {"module": "Gateway::Base", "requirement": "== 1.000"}]
    saved, bom = _saved(_make(tmp_path, roots=roots))
    assert saved["carton_counts"]["roots"] == 1
    assert carton_build.details(bom["components"][1])["root_modules"] == ["Gateway", "Gateway::Base"]


def test_snapshot_alone_does_not_determine_roots(tmp_path):
    paths = _make(tmp_path, roots=[])
    saved, bom = _saved(paths)
    assert "carton_roots_unknown" in saved["inventory_reasons"]
    graph = carton_build.Selection(*paths).scan()[2]
    route = graph.path(bom["components"][0]["bom-ref"])
    assert route["status"] == "unknown" and not route["steps"]
    assert [row["purl"] for row in route["locked_parents"]] == [_APP["purl"]]


@pytest.mark.parametrize("rest", ["", _CODEC, _CODEC.replace("B/BO/BOB/", "local/")])
def test_missing_or_unapproved_module_is_never_an_edge(tmp_path, rest):
    data = _GATEWAY + rest
    saved, bom = _saved(_make(tmp_path, data, [_APP]))
    assert saved["carton_counts"]["missing"] == 2 and not saved["carton_counts"]["edges"]
    assert "carton_dependency_unresolved" in saved["inventory_reasons"]
    assert ("carton_unapproved_distribution" in saved["inventory_reasons"]) == bool(rest)
    assert len(bom["components"]) == 1 and not carton_build.links(bom["components"][0])
    for name in ("Decode::", "Data-Codec", "BOB"):
        assert name not in json.dumps([saved, bom])


def test_excluded_owner_cannot_bridge_two_approved_distributions(tmp_path):
    data = (_GATEWAY.replace("      Decode::Bytes >= 2.003, < 3\n      Decode::Text 0", "      Hidden::API 0")
            + _PRIVATE.replace("Secret::Other", "Decode::Bytes") + _CODEC)
    paths = _make(tmp_path, data)
    saved, bom = _saved(paths)
    assert not saved["carton_counts"]["edges"] and saved["carton_counts"]["missing"] == 2
    for name in ("Hidden::", "Private-Codec"):
        assert name not in json.dumps([saved, bom])
    route = carton_build.Selection(*paths).scan()[2].path(bom["components"][0]["bom-ref"])
    assert route["status"] == "unknown" and "locked_parents" not in route


@pytest.mark.parametrize("dist", ["Decode::Bytes", "Gateway", "Gateway::Base"])
def test_ambiguous_provider_including_excluded_distributions(tmp_path, dist):
    data = _GATEWAY + _CODEC + _PRIVATE.replace("Hidden::API", dist)
    with pytest.raises(ValueError):
        carton_build.Selection(*_make(tmp_path, data))


def test_ambiguous_approved_owners_cannot_be_chosen_by_version(tmp_path):
    duplicate = _PRIVATE.replace("local/", "C/CA/CARL/").replace("Hidden::API", "Decode::Bytes")
    other = {"purl": "pkg:cpan/Private-Codec@3.0?author=CARL",
             "pathname": "C/CA/CARL/Private-Codec-3.0.tar.gz"}
    # Only one provider satisfies the module constraint. That does not prove which is loaded.
    with pytest.raises(ValueError):
        carton_build.Selection(*_make(tmp_path, _GATEWAY + _CODEC + duplicate, [_APP, _TARGET, other]))


def test_same_distribution_name_different_versions_and_authors(tmp_path):
    other = _CODEC.replace("1.02", "1.2").replace("B/BO/BOB", "A/AN/ANN").replace("Decode::", "Other::")
    second = {"purl": "pkg:cpan/Data-Codec@1.2?author=ANN", "pathname": "A/AN/ANN/Data-Codec-1.2.tar.gz"}
    paths = _make(tmp_path, _GATEWAY + _CODEC + other, [_APP, second, _TARGET])
    _, bom = _saved(paths)
    first, newer, _ = bom["components"]
    graph = carton_build.Selection(*paths).scan()[2]
    assert first["purl"] == _TARGET["purl"] and newer["purl"] == second["purl"]
    assert graph.path(first["bom-ref"])["status"] == "resolved"
    assert graph.path(newer["bom-ref"])["status"] == "unknown"


@pytest.mark.parametrize("data", [
    _GATEWAY.replace(">= 2.003, < 3", "== 1.02") + _CODEC,
    _GATEWAY.replace("Decode::Text 0", "Decode::Text >= 1") + _CODEC,
    _GATEWAY.replace("Gateway::Base == 1", "Gateway::Base >= 2") + _CODEC,
    _GATEWAY + _CODEC.replace("perl 5.010001", "Gateway 0"),
    _GATEWAY + _CODEC.replace("B/BO/BOB/", "local/"),
    _GATEWAY + _CODEC.replace("B/BO/BOB/", "A/AN/ANN/"),
])
def test_invalid_module_constraint_cycle_or_changed_origin(tmp_path, data):
    with pytest.raises(ValueError):
        carton_build.Selection(*_make(tmp_path, data))


@pytest.mark.parametrize("suffix", [".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".zip"])
def test_saved_archive_hash_must_match_an_allowed_author_path(tmp_path, suffix):
    data = _GATEWAY + _CODEC.replace(".tar.gz", suffix)
    path = _TARGET["pathname"].replace(".tar.gz", suffix)
    _, bom = _saved(_make(tmp_path, data, [_APP, dict(_TARGET, pathname=path)]))
    assert carton_build.details(bom["components"][0])["pathname_sha256"] == hashlib.sha256(path.encode()).hexdigest()


@pytest.mark.parametrize("mutate", [
    lambda a: a.update(schema=True),
    lambda a: a.update(snapshot_sha256="0" * 64),
    lambda a: a.update(registry="https://mirror.invalid/"),
    lambda a: a.update(extra=False),
    lambda a: a.pop("roots"),
    lambda a: a.update(roots={}),
    lambda a: a.update(roots=[_ROOT, _ROOT]),
    lambda a: a.update(roots=[{"module": "Gateway", "requirement": "== 0.8"}]),
    lambda a: a.update(roots=[{"module": "Decode::Text", "requirement": "1"}]),
    lambda a: a.update(roots=[{"module": "Secret::Other", "requirement": "0"}]),
    lambda a: a.update(roots=[{"module": "perl", "requirement": "5"}]),
    lambda a: a.update(roots=[{"module": "Gateway", "requirement": 0}]),
    lambda a: a.update(roots=[{"module": "Gateway", "requirement": "0", "extra": 0}]),
    lambda a: a.update(packages=[]),
    lambda a: a.update(packages=[_APP, _APP]),
    lambda a: a.update(packages=[_TARGET]),
    lambda a: a.update(packages=[dict(_APP, pathname=_TARGET["pathname"])]),
    lambda a: a.update(packages=[dict(_APP, purl=_APP["purl"].replace("ANN", "BOB"))]),
    lambda a: a.update(packages=[dict(_APP, purl="pkg:cpan/Project-Gateway@0.8")]),
    lambda a: a.update(packages=[dict(_APP, purl="pkg:cocoapods/Project-Gateway@0.8")]),
    lambda a: a.update(packages=[dict(_APP, extra=True)]),
])
def test_contradictory_receipt(tmp_path, mutate):
    paths = _make(tmp_path)
    receipt = json.loads(paths[1].read_text())
    mutate(receipt)
    _write(paths[1], receipt)
    with pytest.raises(ValueError):
        carton_build.Selection(*paths)


@pytest.mark.parametrize("file", [0, 1])
def test_approval_and_snapshot_identity_checked_at_scan_time(tmp_path, file):
    paths = _make(tmp_path)
    selection = carton_build.Selection(*paths)
    paths[file].write_bytes(paths[file].read_bytes() + b"\n")
    with pytest.raises(ValueError):
        selection.scan()


def test_bounded_metadata(tmp_path, monkeypatch):
    paths = _make(tmp_path)
    saved, bom = _saved(paths)
    size = sum(len(item["properties"][1]["value"]) for item in bom["components"])
    monkeypatch.setattr(carton_build, "_MAX_METADATA", size - 1)
    with pytest.raises(ValueError):
        carton_build.Selection(*paths)
    with pytest.raises(ValueError):
        carton_build.validate_saved(saved, bom, True)


def test_approval_scope_and_saved_graph_digest(tmp_path):
    paths = _make(tmp_path)
    saved, bom = _saved(paths)
    with pytest.raises(ValueError):
        carton_build.validate_saved(saved, bom, False)
    saved["carton_graph_sha256"] = "0" * 64
    with pytest.raises(ValueError):
        carton_build.validate_saved(saved, bom, True)
    lock, receipt, _ = paths
    raw = lock.read_bytes()
    approval = json.loads(receipt.read_text()), _digest(receipt)
    with pytest.raises(ValueError):
        carton_build.project(polyglot._Inventory("carton", False), raw.decode(), raw, approval=approval)


def _reseal(saved, bom):
    saved["carton_graph_sha256"] = snapshot_graph.digest(
        bom, saved["input_sha256"], saved["carton_counts"], saved["inventory_reasons"], saved.get("carton_build"))


@pytest.mark.parametrize("mutate", [
    lambda s: s.update(provider="purl"),
    lambda s: s.update(instances=True),
    lambda s: s.update(manifest="inner/cpanfile.snapshot"),
    lambda s: s.update(manifest_sha256="0" * 64),
    lambda s: s.update(completeness="complete"),
    lambda s: s.update(update="applied"),
    lambda s: s.update(inventory_reasons=[]),
    lambda s: s.pop("carton_build"),
    lambda s: s["carton_build"].update(schema=True),
    lambda s: s["carton_build"].update(snapshot_sha256="0" * 64),
    lambda s: s["carton_build"].update(registry="https://mirror.invalid/"),
    lambda s: s["carton_counts"].update(approved=1),
    lambda s: s["carton_counts"].update(distributions=1),
    lambda s: s["carton_counts"].update(roots=2),
    lambda s: s["carton_counts"].update(provided=5),
    lambda s: s["carton_counts"].update(requirements=3),
    lambda s: s["carton_counts"].update(missing=0),
    lambda s: s["carton_counts"].update(edges=True),
    lambda s: s["carton_counts"].update(extra=0),
])
def test_saved_scope_counts_and_approval_consistency(tmp_path, mutate):
    saved, bom = _saved(_make(tmp_path))
    mutate(saved)
    _reseal(saved, bom)
    with pytest.raises(ValueError):
        carton_build.validate_saved(saved, bom, True)


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(version=True),
    lambda b: b["components"].reverse(),
    lambda b: b["dependencies"].clear(),
    lambda b: b["components"][0].update(name="Decode::Bytes"),
    lambda b: b["components"][0].update(version="2.003"),
    lambda b: b["components"][0].update(group="BOB"),
    lambda b: b["components"][0].update(purl=_TARGET["purl"].replace("BOB", "ANN")),
    lambda b: b["components"][0]["properties"][0].update(value="a" * 64),
    lambda b: b["components"][0]["properties"].reverse(),
    lambda b: b["components"][0]["properties"][1].update(value="[]"),
    lambda b: b["components"][0].update(extra=True),
])
def test_saved_identities_and_paths(tmp_path, mutate):
    saved, bom = _saved(_make(tmp_path))
    mutate(bom)
    _reseal(saved, bom)
    with pytest.raises(ValueError):
        carton_build.validate_saved(saved, bom, True)


@pytest.mark.parametrize("mutate", [
    lambda child, app: child["provides"].update({"Decode::Bytes": "1.02"}),
    lambda child, app: child["provides"].pop("Decode::Text"),
    lambda child, app: child["provides"].update({"Decode::Text": "invalid"}),
    lambda child, app: child["provides"].update({"Gateway": "3.2"}),
    lambda child, app: app["roots"].update(Gateway="== 0.8"),
    lambda child, app: app["roots"].update(Unknown="0"),
    lambda child, app: app["requires"]["Decode::Bytes"].__setitem__(0, "depreach:carton:2"),
    lambda child, app: app["requires"]["Decode::Text"].__setitem__(1, ">= 1"),
    lambda child, app: app["requires"].update({"Decode::Text": ["depreach:carton:1"]}),
    lambda child, app: app.update(missing=True),
    lambda child, app: app.update(extra=None),
])
def test_saved_module_ownership_and_version_constraints(tmp_path, mutate):
    saved, bom = _saved(_make(tmp_path))
    props = [row["properties"][1] for row in bom["components"]]
    child, app = [json.loads(p["value"]) for p in props]
    mutate(child, app)
    for prop, data in zip(props, [child, app]):
        prop["value"] = json.dumps(data, sort_keys=True, separators=(",", ":"))
    _reseal(saved, bom)
    with pytest.raises(ValueError):
        carton_build.validate_saved(saved, bom, True)
