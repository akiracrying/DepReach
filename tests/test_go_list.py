"""Synthetic package lists only. The parser needs neither files nor a Go toolchain."""
import json

import pytest

from scripts import go_list


_MAIN = "example.org/application"
_LIB = "example.org/library"
_PURL = "pkg:golang/example.org/library@v1.2.3"
_PRIVATE = "private-local-metadata"


def _record(path=_LIB, owner=_LIB, version="v1.2.3", **changes):
    return {"ImportPath": path, "Module": {"Path": owner, "Version": version}, "DepOnly": True, **changes}


def _local(path=_MAIN, **changes):
    return {"ImportPath": path, "Module": {"Path": _MAIN, "Main": True}, **changes}


def _parse(*records):
    return go_list.parse(json.dumps(records))


def _reject(text):
    with pytest.raises(ValueError, match="^invalid_go_list$"):
        go_list.parse(text)


@pytest.mark.parametrize("layout", ["array", "stream", "concatenated"])
def test_stream_and_array_keep_project_packages_separate_from_module_identities(layout):
    helper, first, second = _MAIN + "/internal/helper", _LIB + "/one", _LIB + "/two"
    records = [
        {"ImportPath": "fmt", "Standard": True, "DepOnly": True, "Dir": f"/src/{_PRIVATE}"},
        _record(second, Name="decoder", Imports=[], TestImports=["private-test"], XTestImports=["private-test"]),
        _record(first, Imports=[second], GoFiles=[_PRIVATE], Doc=_PRIVATE, Dir="C:/" + _PRIVATE),
        _local(helper, Imports=[first], DepOnly=True),
        _local(Name="main", Imports=["fmt", helper], Deps=["fmt", helper, first, second, _PRIVATE]),
    ]
    text = json.dumps(records, indent=2)
    if layout != "array":
        sep = "\r\n\t" if layout == "stream" else ""
        text = sep.join(json.dumps(row, indent=2) for row in reversed(records))
    result = go_list.parse(" \r\n" + text + "\t ")
    assert result == {
        "packages": {first: _PURL, second: _PURL},
        "local": {_MAIN, helper}, "standard": {"fmt"}, "roots": {_MAIN},
        "imports": {_MAIN: [helper, "fmt"], helper: [first], first: [second], second: [], "fmt": []},
        "reasons": set(),
    }
    assert _PRIVATE not in repr(result)


def test_selected_fields_may_explicitly_include_nil_slices_maps_and_pointers():
    zero = {"Imports": None, "Module": None, "DepOnly": False, "Standard": False, "Error": None,
            "DepsErrors": None, "Incomplete": False, "ForTest": "", "ImportMap": None}
    result = _parse({**zero, **_local(Imports=[_LIB])}, {**zero, **_record(Imports=["unsafe"])},
                    {**zero, "ImportPath": "unsafe", "Standard": True, "DepOnly": True})
    assert result["packages"] == {_LIB: _PURL} and result["roots"] == {_MAIN}
    assert result["standard"] == {"unsafe"} and not result["reasons"]
    assert result["imports"] == {_MAIN: [_LIB], _LIB: ["unsafe"], "unsafe": []}


def test_all_requested_local_packages_are_roots_but_no_external_or_standard_packages_are():
    extra = _MAIN + "/cmd"
    result = _parse(_local(), _local(extra, DepOnly=False), _local(_MAIN + "/dep", DepOnly=True),
                    _record(DepOnly=False), {"ImportPath": "strings", "Standard": True})
    assert result["roots"] == {_MAIN, extra}
    assert result["local"] == {_MAIN, extra, _MAIN + "/dep"} and not result["reasons"]


def test_no_search_or_resolution_when_a_target_is_missing():
    result = _parse(_local(Imports=[_LIB + "/absent"]), _record())
    assert result["packages"] == {_LIB: _PURL} and result["imports"][_MAIN] == [_LIB + "/absent"]
    assert not result["reasons"]  # The graph projection handles missing targets and orphans.


def test_vendored_standard_path_is_already_expanded_and_never_duplicated():
    original = "example.org/codec"
    expanded = "vendor/" + original
    result = _parse({"ImportPath": "stdhelper", "Standard": True,
                     "ImportMap": {original: expanded}, "Imports": [expanded]},
                    {"ImportPath": expanded, "Standard": True})
    assert result["standard"] == {"stdhelper", expanded}
    assert result["imports"] == {"stdhelper": [expanded], expanded: []}
    assert not result["reasons"]


@pytest.mark.parametrize("mapping", [
    {_LIB: "vendor/" + _LIB}, {_LIB: "/private/absolute"}, {_LIB: []}, "private-map", [],
])
def test_map_cannot_redirect_unconfirmed_imports(mapping):
    result = _parse(_local(Imports=[_LIB], ImportMap=mapping))
    assert result["imports"][_MAIN] == []
    assert result["reasons"] == {"go_list_import_map_invalid"}


def test_map_alone_and_transitive_or_test_lists_cannot_add_edges():
    result = _parse(_local(Deps=[_LIB], TestImports=[_LIB], XTestImports=[_LIB],
                           ImportMap={"alias": _LIB}))
    assert result["imports"] == {_MAIN: []} and result["reasons"] == {"go_list_import_map_invalid"}


@pytest.mark.parametrize("module,version", [
    (_LIB, "v0.0.0"), (_LIB, "v1.0.1-rc.7"), (_LIB + "/v2", "v2.3.4"),
    (_LIB + "/v12", "v12.0.0-beta.1"), ("gopkg.in/test.v0", "v0.2.0"),
    ("gopkg.in/org/project.v1", "v1.3.2"), ("gopkg.in/project.v3", "v3.0.0"),
    ("gopkg.in/project.v2-unstable", "v2.0.0"),
    (_LIB, "v2.3.4+incompatible"), (_LIB, "v0.0.0-20250101020304-abcdef123456"),
    (_LIB, "v1.2.4-0.20250101020304-abcdef123456"),
    (_LIB, "v1.2.3-pre.0.20250101020304-abcdef123456"),
    (_LIB + "/v2", "v2.0.0-20250101020304-abcdef123456"),
    (_LIB, "v2.0.1-0.20250101020304-abcdef123456+incompatible"),
    ("example.org/UpperCase", "v1.0.0"),
])
def test_external_version_and_case_are_preserved(module, version):
    path = module + "/internal/sub"
    result = _parse(_record(path, module, version))
    assert result["packages"] == {path: f"pkg:golang/{module}@{version.replace('+', '%2B')}"}
    assert result["imports"] == {path: []} and not result["reasons"]


@pytest.mark.parametrize("version", [
    "1.2.3", "v1", "v1.0", "v1.02.3", "v01.2.3", "v1.2.03", "v1.2.3-00", "v1.2.3-a..b",
    "v1.2.3+private", "v1.2.3+incompatible", "v1.2.3-rc.01", "v1.2.3\n", "v2.0.0", "v3.4.5-rc.1",
    "main", "latest", "deadbeef", ">=v1.2.3", "v0.0.0-20251301000000-abcdef123456",
    "v0.0.0-20250229000000-abcdef123456", "v0.0.0-20250101000000-private",
    "v0.0.0-20250101000000-abcdef12345z", "v1.2.3-" + "a" * 256, "", None, 1, [], {},
])
def test_invalid_or_noncanonical_release_does_not_create_a_component(version):
    result = _parse(_record(version=version, Imports=["other.org/pkg"]))
    assert not result["packages"] and not result["imports"]
    assert result["reasons"] == {"go_list_version_unknown"}


@pytest.mark.parametrize("module,version", [
    (_LIB + "/v0", "v0.1.0"), (_LIB + "/v1", "v1.0.0"), (_LIB + "/v02", "v2.0.0"),
    (_LIB + "/v2", "v1.0.0"), (_LIB + "/v2", "v3.0.0"), (_LIB + "/v2", "v2.1.0+incompatible"),
    ("gopkg.in/name", "v1.0.0"), ("gopkg.in/name.v1", "v2.0.0"), ("gopkg.in/name.v2", "v1.3.0"),
])
def test_module_major_must_match_its_suffix(module, version):
    result = _parse(_record(module, module, version))
    assert result["reasons"] == {"go_list_version_unknown"} and not result["packages"]


@pytest.mark.parametrize("path", [_LIB + "2/sub", _LIB + "-extra", "other.org/library", "example.org"])
def test_module_prefix_must_end_at_a_path_boundary(path):
    result = _parse(_record(path))
    assert not result["packages"] and result["reasons"] == {"go_list_module_mismatch"}


@pytest.mark.parametrize("path", [
    "", "/private/home", "private@url", "https://private.example/module", "../private", "a/../b", "a//b",
    "private\\folder", "./private", "a/\x00", "private?token", "a/" * 65 + "b", "a" * 1025, None, [], {},
])
def test_invalid_paths_never_escape_in_diagnostics_or_become_imports(path):
    result = _parse(_local(Imports=[path, _LIB]), _record(path))
    assert result["imports"] == {_MAIN: [_LIB]} and not result["packages"]
    assert result["reasons"] == {"go_list_import_path_invalid", "go_list_imports_invalid"}
    assert "private" not in repr(result)


@pytest.mark.parametrize("module", [None, "private", [], {}, {"Path": "../private"},
                                    {"Path": _LIB, "Main": "false"}])
def test_unidentified_module_never_becomes_a_local_root(module):
    result = _parse(_record(Module=module, DepOnly=False))
    assert result["reasons"] == {"go_list_module_unknown"}
    assert not result["packages"] and not result["roots"]


@pytest.mark.parametrize("replacement", [
    {"Path": "../" + _PRIVATE}, {"Path": "other.org/private", "Version": "v1.3.0"}, {}, False,
])
def test_replacement_blocks_all_subpackages_of_one_module_in_either_order(replacement):
    affected = _record(Module={"Path": _LIB, "Version": "v1.2.3", "Replace": replacement})
    sibling = _record(_LIB + "/second")
    result = _parse(affected, sibling)
    assert result == _parse(sibling, affected)
    assert result["reasons"] == {"go_list_replacement"} and not result["packages"]
    assert not result["imports"] and "private" not in repr(result)


def test_mixed_versions_and_conflicting_main_module_identity_are_never_combined():
    primary = _record(_LIB + "/a")
    for secondary in (_record(_LIB + "/b", version="v1.2.4"),
                      _record(_LIB + "/b", Module={"Path": _LIB, "Main": True})):
        result = _parse(primary, secondary)
        assert result == _parse(secondary, primary)
        assert result["reasons"] == {"go_list_module_conflict"}
        assert not result["packages"] and not result["local"] and not result["imports"]


def test_error_on_one_package_does_not_hide_replacement_of_its_sibling():
    failed = _record(Error={"Err": _PRIVATE},
                     Module={"Path": _LIB, "Version": "v1.2.3", "Replace": {"Path": "../local"}})
    result = _parse(_record(_LIB + "/other"), failed)
    assert not result["packages"] and not result["imports"]
    assert result["reasons"] == {"go_list_package_error", "go_list_replacement"}
    assert _PRIVATE not in repr(result)


def test_duplicate_package_records_cannot_merge_different_dependencies():
    result = _parse(_local(Imports=[_LIB]), _record(Imports=["first"]), _record(Imports=["second"]))
    assert result["reasons"] == {"go_list_duplicate_package"}
    assert not result["packages"] and result["imports"] == {_MAIN: [_LIB]}


def test_duplicate_import_does_not_create_duplicate_edge_and_self_import_is_ignored():
    result = _parse(_local(Imports=[_LIB, _LIB, _MAIN]))
    assert result["imports"] == {_MAIN: [_LIB]}
    assert result["reasons"] == {"go_list_duplicate_import", "go_list_imports_invalid"}


@pytest.mark.parametrize("error", [{"Err": _PRIVATE, "Pos": "/home/" + _PRIVATE}, {}, False, "private"])
def test_erroneous_rows_are_skipped_without_copying_error_or_file_content(error):
    for damaged in (_record(Error=error), _record(Module={"Path": _LIB, "Version": "v1.2.3", "Error": error})):
        result = _parse(damaged)
        assert not result["packages"] and not result["imports"]
        assert result["reasons"] == {"go_list_package_error"} and "private" not in repr(result)


@pytest.mark.parametrize("failure", [{"Incomplete": True}, {"DepsErrors": [{"Err": _PRIVATE}]}])
def test_other_dependencies_can_be_missing_without_erasing_positive_evidence(failure):
    result = _parse(_record(Imports=["fmt"], **failure))
    assert result["packages"] == {_LIB: _PURL} and result["imports"] == {_LIB: ["fmt"]}
    assert result["reasons"] == {"go_list_package_incomplete"} and _PRIVATE not in repr(result)


@pytest.mark.parametrize("row,reason", [
    (_record(Standard=True), "go_list_package_invalid"),
    (_record(Module=None, Standard=True), "go_list_package_invalid"),
    (_record(DepOnly="yes"), "go_list_package_invalid"),
    (_record(Incomplete=1), "go_list_package_invalid"),
    (_record(_LIB + ".test"), "go_list_test_package"),
    (_record(_LIB + " [private.test]", ForTest="private"), "go_list_test_package"),
    (_local(_MAIN + "/vendor/other.org/leaf"), "go_list_module_unknown"),
])
def test_ambiguous_test_vendored_and_badly_typed_rows(row, reason):
    result = _parse(row)
    assert result["reasons"] == {reason} and not result["imports"]


@pytest.mark.parametrize("bad", [
    None, b"{}", "", " \r\n", "[]", "[{},]", "{},{}", "[]{}", "[{},[]]", "true", "42",
    "[{}]{}", "\ufeff{}", "{", '{}{"private":', '{"a":NaN}', '{"a":Infinity}', '{"a":1e9999}',
    '{"ImportPath":"x","ImportPath":"y"}', '{"x":{"private":1,"private":2}}', '{"a":"\ud800"}',
])
def test_reject_malformed_or_ambiguous_documents(bad):
    _reject(bad)


def test_stream_of_objects_with_no_package_identity_is_incomplete():
    result = go_list.parse("{} {}")
    assert result["reasons"] == {"go_list_import_path_invalid"} and not result["imports"]


@pytest.mark.parametrize("name", ["_MAX_PACKAGES", "_MAX_PER_PACKAGE", "_MAX_EDGES"])
def test_bounded_records_and_import_maps_in_both_input_layouts(monkeypatch, name):
    items = [_local(Imports=["foo"], ImportMap={"bar": "foo"}), _record()]
    monkeypatch.setattr(go_list, name, 1)
    _reject(json.dumps(items))
    _reject("\n".join(map(json.dumps, items)))


def test_input_limit_counts_utf8_bytes(monkeypatch):
    text = json.dumps(_local(Doc="пример 🌳"), ensure_ascii=False)
    monkeypatch.setattr(go_list, "_MAX_BYTES", len(text.encode("utf-8")))
    assert go_list.parse(text)["roots"] == {_MAIN}
    _reject(text + " ")


def test_no_io_processes_or_network_even_if_dir_or_source_names_are_present(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The parser must read only the supplied string")

    text = json.dumps([_record(Dir="/private", GoFiles=["private.go"], Doc=_PRIVATE)])
    with monkeypatch.context() as environment:
        for operation in ("builtins.open", "io.open", "os.open", "os.system", "subprocess.Popen", "socket.getaddrinfo"):
            environment.setattr(operation, forbidden)
        assert go_list.parse(text)["packages"] == {_LIB: _PURL}
