"""Use authored plain opam selections. No package manager or switch is required."""
import json

import pytest

from scripts import opam_switch, polyglot


_HEADER = 'opam-version: "2.0"\n'
_SWITCH = """# exported selections
opam-version: "2.1"
compiler: "ocaml-base-compiler.5.2.0"
roots: [ "Gateway.2.1" "private-app.7" ]
installed: [
  "private-app.7" "codec.1.0~rc1+build-2"
  # Names in comments never become installed versions.
  "Gateway.2.1" "ocaml-base-compiler.5.2.0"
]
pinned: ["private-app.7"]
"""
_ROOT = "depreach:root"
_GATEWAY = "Gateway.2.1"
_CODEC = "codec.1.0~rc1+build-2"
_COMPILER = "ocaml-base-compiler.5.2.0"
_EDGE = {"from": _GATEWAY, "to": _CODEC}
_BASE = {"opam_installation_unverified", "opam_parentage_incomplete"}


def _package(identity, digit="a"):
    name, version = identity.split(".", 1)
    return {"name": name, "version": version, "opam_sha256": digit * 64}


def _scan(text, packages=None, edges=None):
    inv = polyglot._Inventory("opam", include_dev=True)
    original = json.dumps([packages, edges])
    counts = opam_switch.read_opam(inv, text, packages=packages, edges=edges)
    assert original == json.dumps([packages, edges])
    assert counts["approved"] == len(inv.components)
    assert counts["installed"] == counts["approved"] + counts["other"]
    assert counts["approved_roots"] + counts["edges"] == sum(map(len, inv.edges.values()))
    assert _BASE <= inv.reasons <= opam_switch.REASONS
    result = inv.export(text.encode())
    assert result["depreach"]["completeness"] == ("partial" if packages else "unknown")
    assert "private" not in json.dumps(result)
    return result, counts


def test_unapproved_switch_is_counts_only():
    bom, counts = _scan(_SWITCH)
    assert counts == {"installed": 4, "approved": 0, "other": 4, "roots": 2, "approved_roots": 0,
                      "pinned": 1, "compiler": 1, "approved_compiler": 0, "edges": 0}
    assert not bom["components"] and not bom["dependencies"]
    assert not any(name in json.dumps(bom) for name in ("Gateway", "codec", "ocaml-base-compiler"))
    assert set(bom["depreach"]["reasons"]) == opam_switch.REASONS | {"no_versioned_components"}


@pytest.mark.parametrize("line_ending", ["\n", "\r\n"])
def test_selected_packages_preserve_exact_versions_and_explicit_edges(line_ending):
    packages = [_package(_COMPILER), _package(_CODEC, "b"), _package(_GATEWAY, "3")]
    bom, counts = _scan(_SWITCH.replace("\n", line_ending), packages, [_EDGE])
    assert counts == {"installed": 4, "approved": 3, "other": 1, "roots": 2, "approved_roots": 1,
                      "pinned": 1, "compiler": 1, "approved_compiler": 1, "edges": 1}
    gateway, codec, compiler = bom["components"]
    assert gateway["purl"] == "pkg:opam/Gateway@2.1"
    assert codec["purl"] == "pkg:opam/codec@1.0~rc1%2Bbuild-2"
    assert compiler["purl"] == "pkg:opam/ocaml-base-compiler@5.2.0"
    assert gateway["properties"] == [
        {"name": "depreach:opam_sha256", "value": "3" * 64},
        {"name": "depreach:switch_root", "value": "true"},
        {"name": "depreach:compiler", "value": "false"},
    ]
    assert [p["value"] for p in compiler["properties"]] == ["a" * 64, "false", "true"]
    assert [p["value"] for p in codec["properties"]] == ["b" * 64, "false", "false"]
    assert bom["dependencies"] == [{"ref": "depreach:opam:1", "dependsOn": ["depreach:opam:2"]},
                                   {"ref": _ROOT, "dependsOn": ["depreach:opam:1"]}]
    assert set(bom["depreach"]["reasons"]) == _BASE | {
        "opam_unverified_package", "opam_pinned_package", "opam_missing_root"}
    assert _scan(_SWITCH.replace("\n", line_ending), packages[::-1], [_EDGE]) == (bom, counts)


@pytest.mark.parametrize("edges", [None, []])
def test_switch_membership_does_not_establish_a_parent(edges):
    bom, counts = _scan(_SWITCH, [_package(_CODEC), _package(_GATEWAY)], edges)
    assert counts["edges"] == 0 and counts["approved_roots"] == 1
    assert bom["dependencies"] == [{"ref": _ROOT, "dependsOn": ["depreach:opam:1"]}]
    assert "opam_unverified_compiler" in bom["depreach"]["reasons"]


def test_approved_parent_can_be_disconnected_from_the_switch_roots():
    text = _HEADER + f'installed: ["{_GATEWAY}" "{_CODEC}"]'
    bom, counts = _scan(text, [_package(_CODEC), _package(_GATEWAY)], [_EDGE])
    assert counts["edges"] == 1 and counts["approved_roots"] == 0
    assert bom["dependencies"] == [{"ref": "depreach:opam:1", "dependsOn": ["depreach:opam:2"]}]
    assert set(bom["depreach"]["reasons"]) == _BASE


@pytest.mark.parametrize("declared", ["tool.1", "tool.2", "tool.02", "absent.2"])
def test_only_exact_installed_roots_and_compilers_are_promoted(declared):
    text = _HEADER + f'installed:"tool.2" compiler:["{declared}"] roots:"{declared}"'
    bom, counts = _scan(text, [_package("tool.2")])
    matched = declared == "tool.2"
    assert counts["approved_compiler"] == counts["approved_roots"] == int(matched)
    assert bool(bom["dependencies"]) == matched
    assert [p["value"] for p in bom["components"][0]["properties"]][1:] == [str(matched).lower()] * 2
    for reason in ("opam_missing_root", "opam_unverified_compiler"):
        assert (reason in bom["depreach"]["reasons"]) != matched


@pytest.mark.parametrize("suffix", ["", "installed:[]", "# no active packages\nroots:[] compiler:[]",
                                    'pinned: ["private.4"]'])
def test_empty_selection_remains_unknown(suffix):
    bom, counts = _scan(_HEADER + suffix)
    assert not counts["installed"] and not bom["components"]
    assert "opam_unverified_package" not in bom["depreach"]["reasons"]


@pytest.mark.parametrize("text", [
    None, b"", "", "# only comments", "installed:[]", 'installed:[] opam-version:"2.0"',
    'opam-version:"1.2"', 'opam-version:"2.2"', 'opam-version:["2.0"]',
    _HEADER + _HEADER, _HEADER + "installed", _HEADER + "installed:", _HEADER + "installed [ ]",
    _HEADER + 'compiler:"missing.2"', _HEADER + 'roots:"missing.2"',
    _HEADER + "installed:[", _HEADER + "installed:]", _HEADER + 'installed:["bad.2"',
    _HEADER + 'installed:"bad.2" "bad.3"', _HEADER + 'installed:["bad.2", "other.1"]',
    _HEADER + 'installed:[["bad.2"]]', _HEADER + 'installed: [bad.2]', _HEADER + 'installed:"bad"',
    _HEADER + 'installed:"bad."', _HEADER + 'installed:"123.2"', _HEADER + 'installed:".2"',
    _HEADER + 'installed:"bad.2\\n"', _HEADER + 'installed:"bad.2#suffix"',
    _HEADER + 'installed:"bad.2\x00"', _HEADER + 'installed:"bad.2/abs"',
    _HEADER + 'installed:"bad.é"', _HEADER + 'installed:"bad.' + "1" * 257 + '"',
    _HEADER + 'installed:"' + "a" * 101 + '.2"', _HEADER + 'installed:["a.1" "A.2"]',
    _HEADER + 'installed:["a.1"] roots:"A.1"', _HEADER + 'installed:["a.1"] pinned:"A.2"',
    _HEADER + 'installed:[] (* alternative comment *)', _HEADER + '# hidden\rpinned:"a.1"',
    _SWITCH + 'package "private-app" {version: "7"}', _SWITCH + "extra-files: []",
    _SWITCH + "unrecognized: []", _HEADER + 'pinned:["private.2" {url: "https://private.invalid"}]',
])
def test_unsupported_syntax_and_conflicting_selections_are_rejected(text):
    with pytest.raises(ValueError) as error:
        _scan(text)
    assert "private" not in str(error.value)


@pytest.mark.parametrize("field", ["installed", "compiler", "roots", "pinned"])
@pytest.mark.parametrize("contents", ['["a.1" "a.1"]', '["a.1" "a.2"]', '[] {0}:[]'])
def test_only_one_exact_version_per_name_and_group(field, contents):
    text = _HEADER + ("" if field == "installed" else "installed:[] ") + field + ":" + contents.format(field)
    with pytest.raises(ValueError):
        _scan(text)


@pytest.mark.parametrize("pin", ["tool.1", "tool.2", "tool.dev", "tool.01"])
def test_pin_overrides_all_versions_of_an_installed_name(pin):
    text = _HEADER + f'installed:["tool.1" "base.2"] pinned:"{pin}"'
    with pytest.raises(ValueError):
        _scan(text, [_package("tool.1")])
    bom, counts = _scan(text, [_package("base.2")])
    assert counts["other"] == counts["pinned"] == 1 and "tool" not in json.dumps(bom)


@pytest.mark.parametrize("packages", [
    [], {}, [None], [1], [_package(_GATEWAY)] * 2, [_package(_GATEWAY.lower())],
    [_package("Gateway.02.1")], [_package("private-app.7")], [_package("absent.3")],
    [dict(_package(_CODEC), opam_sha256="a" * 63)], [_package(_CODEC, "A")],
    [dict(_package(_CODEC), opam_sha256=True)], [dict(_package(_CODEC), version=False)],
    [dict(_package(_CODEC), name={})], [dict(_package(_CODEC), url="https://private.invalid")],
    [{"name": "Gateway", "version": "2.1"}],
])
def test_invalid_approvals_do_not_publish_any_packages(packages):
    inv = polyglot._Inventory("opam", include_dev=True)
    with pytest.raises(ValueError):
        opam_switch.read_opam(inv, _SWITCH, packages=packages)
    assert not inv.components and not inv.edges


@pytest.mark.parametrize("edges", [
    {}, True, [None], [[]], [_EDGE, _EDGE], [_EDGE, {"from": _CODEC, "to": _GATEWAY}],
    [{"from": _CODEC, "to": _CODEC}], [{"from": _CODEC}], [dict(_EDGE, override=True)],
    [dict(_EDGE, to=_COMPILER)], [dict(_EDGE, to="private-app.7")], [dict(_EDGE, to="codec.1")],
    [dict(_EDGE, to=True)], [dict(_EDGE, to=[])], [{"from": _GATEWAY.lower(), "to": _CODEC}],
])
def test_invalid_edges_cannot_bridge_missing_or_unapproved_packages(edges):
    inv = polyglot._Inventory("opam", include_dev=True)
    with pytest.raises(ValueError):
        opam_switch.read_opam(inv, _SWITCH, packages=[_package(_GATEWAY), _package(_CODEC)], edges=edges)
    assert not inv.components and not inv.edges


def test_edges_alone_do_not_constitute_approval():
    with pytest.raises(ValueError):
        _scan(_SWITCH, edges=[_EDGE])


def test_selection_and_edge_limits_apply_before_projection():
    entries = " ".join(f'"a{i}.1"' for i in range(10_000))
    _, counts = _scan(_HEADER + f"installed: [{entries}]")
    assert counts["installed"] == 10_000
    with pytest.raises(ValueError):
        _scan(_HEADER + f'installed: [{entries} "overflow.1"]')
    with pytest.raises(ValueError):
        _scan(_SWITCH, [_package(_GATEWAY), _package(_CODEC)], [_EDGE] * 50_001)
