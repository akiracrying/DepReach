"""Verify public Mix selections against authored lock literals and opaque manifest bytes."""
import hashlib
import json

import pytest

from scripts import hex_lock, mix_build, polyglot
from tests.test_ci import write
from tests.test_hex_lock import _INNER, _OUTER, _dep, _lock, _pin


_GATEWAY = _pin("local_gateway", deps=_dep("local_codec"))
_CODEC = _pin("local_codec", ":public_codec", "1.0.0")
_EDGE = ("local_gateway", "local_codec")


def _package(app="local_codec", name="public_codec", version="1.0.0", outer=_OUTER):
    return {"app": app, "name": name, "version": version, "outer_sha256": outer}


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _inputs(root, *pins, roots=("local_gateway",), edges=(_EDGE,)):
    source = root / "source"
    source.mkdir(parents=True)
    lock, manifest = source / "mix.lock", source / "mix.exs"
    lock.write_bytes(_lock(*(pins or (_GATEWAY, _CODEC))).encode("utf-8-sig"))
    manifest.write_bytes(b'raise "Never run the manifest"\r\n\xff')
    return lock, {
        "schema": 1, "environment": "prod", "lock_sha256": _sha(lock), "manifest_sha256": _sha(manifest),
        "public_packages": [_package(), _package("local_gateway", "gateway", "2.0.0")],
        "roots": list(roots), "edges": [{"from": parent, "to": child} for parent, child in edges],
    }


def _select(lock, approval):
    root = lock.parent.parent
    return mix_build.Selection(lock, write(root / "build.json", approval), root / "out")


def _project(selection):
    return {
        "provider": "hex", "manifest": "mix.lock", "update": "not_requested", "mix_build": selection.build,
        "input_sha256": selection.inventory["input_sha256"], "manifest_sha256": selection.inventory["manifest_sha256"],
        "inventory_reasons": selection.inventory["reasons"], "completeness": "partial",
        "instances": len(selection.bom["components"]),
        "packages": sorted({row["purl"] for row in selection.bom["components"]}),
    }


def test_lock_order_and_instances_survive_aliases_versions_shortcuts_and_partial_selection(tmp_path):
    clone = _pin("local_clone", '"public_codec"', "1.0.0", outer=_OUTER.upper())
    old = _pin("local_old", ":public_codec", "0.9.0", outer="d" * 64)
    private = _pin("private", ":public_codec", "1.0.0", repo="hexpm:private", outer="e" * 64)
    lock, approval = _inputs(tmp_path, _CODEC, private, _GATEWAY, clone, old,
                             roots=("local_gateway", "local_clone", "local_old", "local_codec"))
    approval["public_packages"].extend([_package("local_old", version="0.9.0", outer="d" * 64),
                                        _package("local_clone")])
    selection = _select(lock, approval)
    bom, inventory, paths, data = selection.scan()
    assert data is None and inventory["provider"] == "hex" and inventory["evidence"] == "lockfile"
    assert inventory["completeness"] == "partial" and not inventory["installed_tree_verified"]
    assert inventory["reasons"] == ["hex_requirements_unverified", "mix_coverage_unverified", "mix_unapproved_pins"]
    assert selection.build == {
        "schema": 1, "environment": "prod", "lock_sha256": _sha(lock),
        "manifest_sha256": _sha(lock.with_name("mix.exs")),
        "build_sha256": _sha(tmp_path / "build.json"), "selection_sha256": mix_build._digest(bom, selection.build),
        "selected": 4, "pins": 5, "roots": 4, "edges": 1,
    }
    refs = [row["bom-ref"] for row in bom["components"]]
    assert selection.aliases == dict(zip(["local_codec", "local_gateway", "local_clone", "local_old"], refs))
    assert [row["purl"] for row in bom["components"]] == [
        "pkg:hex/public_codec@1.0.0", "pkg:hex/gateway@2.0.0",
        "pkg:hex/public_codec@1.0.0", "pkg:hex/public_codec@0.9.0",
    ]
    assert paths.path(refs[0])["steps"][0]["alternate_parents"] == [refs[1]]
    assert paths.path(refs[2])["steps"][0]["alternate_parents"] == []
    assert paths.path(refs[2])["outer_sha256"] == _OUTER
    assert paths.path(refs[3])["outer_sha256"] == "d" * 64
    project = _project(selection)
    assert all(value not in json.dumps([bom, inventory, project]) for value in ("private", "local_", _INNER))
    mix_build.validate_saved(project, bom)


@pytest.mark.parametrize("dependency", [
    _dep("missing"), _dep("local_codec", ":wrong"), _dep("local_codec", opts='repo: "hexpm", optional: true'),
    _dep("local_codec", opts='repo: "private", optional: false'),
    _dep("local_codec", opts='repo: "hexpm", optional: false, override: true'),
    _dep("local_codec", opts="optional: false"),
])
def test_unmodeled_dependency_cannot_be_approved_as_an_edge(tmp_path, dependency):
    lock, approval = _inputs(tmp_path, _pin("local_gateway", deps=dependency), _CODEC,
                             roots=("local_gateway", "local_codec"))
    with pytest.raises(ValueError):
        _select(lock, approval)
    approval["edges"] = []
    selection = _select(lock, approval)
    assert selection.bom["dependencies"] == [{"ref": polyglot._ROOT, "dependsOn": ["depreach:hex:1", "depreach:hex:2"]}]
    assert selection.inventory["reasons"] == ["hex_requirements_unverified", "mix_coverage_unverified"]


def test_no_retargeting_an_unselected_alias_to_the_same_release(tmp_path):
    lock, approval = _inputs(tmp_path, _GATEWAY, _CODEC, _CODEC.replace("local_codec", "alternate"),
                             roots=("local_gateway", "alternate"), edges=(("local_gateway", "alternate"),))
    approval["public_packages"][0]["app"] = "alternate"
    with pytest.raises(ValueError):
        _select(lock, approval)
    approval["edges"].clear()
    selection = _select(lock, approval)
    assert selection.build["pins"] == 3 and selection.build["edges"] == 0
    assert "mix_unapproved_pins" in selection.inventory["reasons"]


@pytest.mark.parametrize("field,value", [
    ("schema", True), ("schema", 1.0), ("schema", 2), ("environment", "dev"), ("environment", "Prod"),
    ("lock_sha256", _OUTER), ("manifest_sha256", _INNER), ("extra", True),
    ("public_packages", []), ("public_packages", [None]), ("public_packages", {}),
    ("public_packages", [_package()] * 2),
    ("roots", []), ("roots", "local_gateway"), ("roots", ["local_codec"]), ("roots", ["local_gateway", []]),
    ("roots", ["local_gateway"] * 2), ("roots", ["local_gateway", "wrong"]), ("edges", None), ("edges", []),
    ("edges", [{"from": "local_gateway", "to": []}]), ("edges", [{"from": "local_gateway", "to": "local_codec"}] * 2),
    ("edges", [{"from": "local_codec", "to": "local_gateway"}]),
    ("edges", [{"from": "local_gateway", "to": "local_codec", "extra": True}]),
])
def test_exact_production_selection_required(tmp_path, field, value):
    lock, approval = _inputs(tmp_path)
    approval[field] = value
    with pytest.raises(ValueError):
        _select(lock, approval)


@pytest.mark.parametrize("field,value", [
    ("app", "public_codec"), ("app", None), ("app", []), ("name", "local_codec"), ("version", "1.0.1"),
    ("outer_sha256", _INNER), ("outer_sha256", _OUTER.upper()), ("inner_sha256", _INNER),
])
def test_approval_is_specific_to_application_package_version_and_archive(tmp_path, field, value):
    lock, approval = _inputs(tmp_path)
    approval["public_packages"][0][field] = value
    with pytest.raises(ValueError):
        _select(lock, approval)


@pytest.mark.parametrize("pin", [
    _CODEC.replace('"hexpm"', '"hexpm:org"'), _CODEC.replace('"hexpm"', ':hexpm'),
    _CODEC.replace(_INNER, "bad"), _CODEC.replace(_OUTER, "bad"), _CODEC.replace(f', "{_OUTER}"', ""),
    '"local_codec": {:git, "https://private.invalid", "rev", []}',
])
def test_source_and_both_hashes_required(tmp_path, pin):
    with pytest.raises(ValueError):
        _select(*_inputs(tmp_path, _GATEWAY, pin))


@pytest.mark.parametrize("digest", [_INNER, _OUTER])
@pytest.mark.parametrize("approved", [True, False])
def test_same_release_cannot_supply_conflicting_content(tmp_path, digest, approved):
    other = _CODEC.replace("local_codec", "other").replace(digest, "d" * 64)
    lock, approval = _inputs(tmp_path, _GATEWAY, _CODEC, other)
    if approved:
        approval["public_packages"].append(_package("other", outer="d" * 64 if digest == _OUTER else _OUTER))
        approval["roots"].append("other")
    with pytest.raises(ValueError):
        _select(lock, approval)


@pytest.mark.parametrize("target,name", [("local_codec", ":public_codec"), ("local_gateway", ":gateway")])
def test_even_an_explicitly_rooted_cycle_fails(tmp_path, target, name):
    codec = _pin("local_codec", ":public_codec", "1.0.0", deps=_dep(target, name))
    with pytest.raises(ValueError):
        _select(*_inputs(tmp_path, _GATEWAY, codec, edges=(_EDGE, ("local_codec", target))))


def test_edge_bound_counts_roots_and_unselected_lock_declarations(tmp_path, monkeypatch):
    monkeypatch.setattr(hex_lock, "_MAX_EDGES", 2)
    lock, approval = _inputs(tmp_path)
    assert _select(lock, approval).build["edges"] == 1
    approval["roots"].append("local_codec")
    with pytest.raises(ValueError):
        _select(lock, approval)
    other = _pin("unselected", deps=_dep("a") + ", " + _dep("b"))
    with pytest.raises(ValueError):
        _select(*_inputs(tmp_path / "more", _GATEWAY, _CODEC, other))


def test_path_depth_limit_keeps_the_approved_instance_but_withholds_the_route(tmp_path):
    pairs = [(f"a{i}", f"a{i+1}") for i in range(64)]
    pins = [_pin(parent, f":p{i}", deps=_dep(child, f":p{i+1}")) for i, (parent, child) in enumerate(pairs)]
    lock, approval = _inputs(tmp_path, *pins, _pin("a64", ":p64"), roots=("a0",), edges=pairs)
    approval["public_packages"] = [_package(f"a{i}", f"p{i}", "2.0.0") for i in range(65)]
    selection = _select(lock, approval)
    bom, _, paths, _ = selection.scan()
    assert len(bom["components"]) == 65
    assert len(paths.path(selection.aliases["a63"])["steps"]) == 64
    withheld = paths.path(selection.aliases["a64"])
    assert withheld["status"] == "unknown" and withheld["steps"] == []
    assert withheld["outer_sha256"] == _OUTER and withheld["reasons"] == ["path_depth_limit"]
    mix_build.validate_saved(_project(selection), bom)


@pytest.mark.parametrize("path", ["source/mix.exs", "source/mix.lock", "build.json"])
def test_changed_input_invalidates_selection(tmp_path, path):
    selection = _select(*_inputs(tmp_path))
    with (tmp_path / path).open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(ValueError):
        selection.scan()


@pytest.mark.parametrize("field,value", [
    ("schema", True), ("environment", "test"), ("lock_sha256", _OUTER), ("manifest_sha256", _OUTER),
    ("build_sha256", "bad"), ("roots", True), ("edges", 2), ("pins", 10_001), ("selected", 1),
])
def test_rehashed_saved_selection_still_checks_shape_and_graph(tmp_path, field, value):
    selection = _select(*_inputs(tmp_path))
    project = _project(selection)
    selection.build[field] = value
    selection.build["selection_sha256"] = mix_build._digest(selection.bom, selection.build)
    with pytest.raises(ValueError):
        mix_build.validate_saved(project, selection.bom)
