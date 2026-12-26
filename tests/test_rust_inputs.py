"""Content-addressed Rust review fixtures with two versions and three dependency kinds."""
import hashlib
import json

import pytest

from scripts import cargo_graph, rust_inputs
from scripts.build_calls import Inputs
from tests.test_cargo_graph import _fixture


_OLD = "pkg:cargo/codec@1.0.0"
_NEW = "pkg:cargo/codec@2.0.0"
_LIB = "pkg:cargo/wrapper@1.0.0"
_TOOL = "pkg:cargo/tool@1.0.0"
_LEAF = b"pub fn decode() {}"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _source(directory, data):
    sha = _sha(data)
    (directory / (sha + ".rs")).write_bytes(data)
    return sha


@pytest.fixture
def bundle(tmp_path):
    root = tmp_path / "lock"
    root.mkdir()
    sources = tmp_path / "sources"
    sources.mkdir()
    build = cargo_graph.select(*_fixture(root))
    build["build_sha256"] = _sha(b"approved Cargo build")
    leaf = _source(sources, _LEAF)
    doc = {
        "schema": 1, "build_sha256": build["build_sha256"],
        "crates": [
            {"purl": "root", "sha256": _source(sources, b"fn main() { wrapper::call(); }"), "features": []},
            {"purl": _OLD, "sha256": leaf, "features": ["decode-v1", "α"]},
            {"purl": _NEW, "sha256": leaf, "features": []},
            {"purl": _LIB, "sha256": _source(sources, b"pub fn call() { legacy_codec::decode(); }"),
             "features": []},
        ],
        "targets": [{"purl": _OLD, "advisory": "TEST-OLD", "function": "decode"}],
    }
    return Inputs(root, tmp_path / "out"), build, tmp_path / "review.json", sources, doc


def _load(inputs, build, review, sources, doc):
    review.write_bytes(json.dumps(doc).encode())
    return rust_inputs.load(inputs, build, review, sources)


def test_normal_routes_keep_renames_versions_and_individual_feature_sets(bundle):
    inputs, _, review, _, doc = bundle
    doc["targets"] += [{"purl": _OLD, "advisory": "TEST-OLD", "function": "nested::δ"},
                       {"purl": _NEW, "advisory": "TEST-OLD", "function": "decode"}]
    crates, targets, digest = _load(*bundle)
    assert digest == _sha(review.read_bytes())
    assert set(crates) == {"root", _LIB, _OLD, _NEW}
    assert crates["root"]["aliases"] == {"wrapper": _LIB, "codec": _NEW}
    assert crates[_LIB]["aliases"] == {"legacy_codec": _OLD}
    assert crates[_OLD] == {"aliases": {}, "features": frozenset(["decode-v1", "α"]), "source": _LEAF}
    assert crates[_NEW] == {"aliases": {}, "features": frozenset(), "source": _LEAF}
    assert targets == {(_OLD, "TEST-OLD"): ["decode", "nested::δ"], (_NEW, "TEST-OLD"): ["decode"]}
    assert len(inputs.states) == 4  # One review, three distinct sources.


@pytest.mark.parametrize("case", [
    "no_edge", "bad_ref", "wrong_version", "same_alias", "mixed_kind", "mixed_alias",
    "mixed_with_other_route", "duplicate_purl", "duplicate_ref", "missing_normal",
])
def test_never_infer_a_normal_route_from_flat_or_ambiguous_evidence(bundle, case):
    _, graph, *_ = bundle
    edges = graph["edges"]
    legacy = next(edge for edge in edges if edge["alias"] == "legacy_codec")
    wrapper = next(edge for edge in edges if edge["alias"] == "wrapper")
    if case == "no_edge":
        edges.remove(legacy)
    elif case == "bad_ref":
        legacy["to"] = "missing"
    elif case == "wrong_version":
        legacy["to"] = next(edge["to"] for edge in edges if edge["alias"] == "codec"
                            and edge["from"] == wrapper["from"])
    elif case == "same_alias":
        edges.append(dict(legacy, alias="codec", **{"from": wrapper["from"]}))
    elif case == "mixed_kind":
        edges.append(dict(wrapper, target=None, kind="dev"))
    elif case == "mixed_alias":
        edges.append(dict(wrapper, target="cfg(windows)", alias="other_name"))
    elif case == "mixed_with_other_route":
        # A normal path via wrapper does not prove a direct conditional dependency.
        direct = dict(legacy, **{"from": wrapper["from"]})
        edges.extend([dict(direct, kind="dev"), dict(direct, target="cfg(windows)")])
    elif case in {"duplicate_purl", "duplicate_ref"}:
        field = case.removeprefix("duplicate_")
        graph["packages"][1][field] = graph["packages"][0][field]
    elif case == "missing_normal":
        graph["packages"][1]["scopes"] = ["dev", "build"]
    with pytest.raises(ValueError):
        _load(*bundle)


@pytest.mark.parametrize("case", [
    "schema", "receipt", "extra", "crate_extra", "target_extra", "duplicate_crate", "missing_crate",
    "wrong_version", "build_tool", "no_target", "duplicate_target", "feature", "duplicate_feature",
    "missing_feature_set", "unsafe_sha", "uppercase_sha", "sha_type", "advisory",
])
def test_strict_external_review_contract(bundle, case):
    *_, doc = bundle
    crates, target = doc["crates"], doc["targets"][0]
    if case == "schema":
        doc["schema"] = True
    elif case == "receipt":
        doc["build_sha256"] = _sha(b"different build")
    elif case == "extra":
        doc["extra"] = "extra"
    elif case == "crate_extra":
        crates[0]["path"] = "src/main.rs"
    elif case == "target_extra":
        target["status"] = "reachable"
    elif case == "duplicate_crate":
        crates[-1] = crates[0]
    elif case == "missing_crate":
        crates.pop()
    elif case == "wrong_version":
        crates[2]["purl"] = "pkg:cargo/codec@2.1.0"
    elif case == "build_tool":
        crates.append(dict(crates[0], purl=_TOOL))
    elif case == "no_target":
        doc["targets"] = []
    elif case == "duplicate_target":
        doc["targets"].append(target)
    elif case == "feature":
        crates[2]["features"] = ["decode-v1"]
    elif case == "duplicate_feature":
        crates[1]["features"] = ["α", "α"]
    elif case == "missing_feature_set":
        del crates[0]["features"]
    elif case == "unsafe_sha":
        crates[0]["sha256"] = "../outside"
    elif case == "uppercase_sha":
        crates[0]["sha256"] = crates[0]["sha256"].upper()
    elif case == "sha_type":
        crates[0]["sha256"] = []
    elif case == "advisory":
        target["advisory"] = "invalid advisory"
    with pytest.raises(ValueError):
        _load(*bundle)


@pytest.mark.parametrize("field,value", [
    ("purl", "root"), ("purl", _TOOL), ("purl", "pkg:cargo/codec@0.9.9"), ("purl", []),
    ("function", "bad()"), ("function", "::x"), ("function", "foo::"), ("function", "mod::a b"),
    ("function", "crate::f"), ("function", "x/y"), ("function", "_"), ("function", None),
])
def test_targets_require_reviewed_normal_library_and_qualified_symbol(bundle, field, value):
    bundle[-1]["targets"][0][field] = value
    with pytest.raises(ValueError):
        _load(*bundle)


@pytest.mark.parametrize("case", ["digest", "changed", "hardlink", "internal", "duplicates", "invalid_utf8", "nul"])
def test_only_read_exact_external_regular_snapshots(bundle, case):
    inputs, build, review, sources, doc = bundle
    path = sources / (_sha(_LEAF) + ".rs")
    if case == "digest":
        path.write_bytes(b"pub fn other() {}")
    elif case == "changed":
        _load(*bundle)
        path.write_bytes(b"pub fn other() {}")
        with pytest.raises(ValueError):
            inputs.confirm()
        return
    elif case == "hardlink":
        try:
            (sources / "link.rs").hardlink_to(path)
        except OSError:
            pytest.skip("File system has no hard link support")
    elif case == "internal":
        review = review.parent / "lock" / review.name
    elif case == "duplicates":
        review.write_bytes(b'{"schema":1,' + json.dumps(doc).encode()[1:])
        with pytest.raises(ValueError):
            rust_inputs.load(inputs, build, review, sources)
        return
    else:
        doc["crates"][0]["sha256"] = _source(sources, b"\xff" if case == "invalid_utf8" else b"\x00")
    with pytest.raises(ValueError):
        _load(inputs, build, review, sources, doc)


@pytest.mark.parametrize("limit", ["_MAX_CRATES", "_MAX_FILE", "_MAX_TOTAL", "_MAX_TARGETS"])
def test_repeated_source_is_charged_per_crate(bundle, monkeypatch, limit):
    crates = bundle[-1]["crates"]
    bytes_once = sum(path.stat().st_size for path in bundle[3].glob("*.rs"))
    monkeypatch.setattr(rust_inputs, limit, {
        "_MAX_CRATES": len(crates) - 1, "_MAX_FILE": 8, "_MAX_TOTAL": bytes_once, "_MAX_TARGETS": 0,
    }[limit])
    with pytest.raises(ValueError):
        _load(*bundle)
