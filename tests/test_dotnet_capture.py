"""Bind metadata-only IL to reviewed NuGet runtime assets without launching an SDK."""
from copy import deepcopy
import hashlib
import json

import pytest

from scripts import dotnet_capture, nuget_assets
from tests.test_ci_resolved_exports import _CLR_LEAF, _CLR_PARENT


_PARENT = "Sample.Gateway/2.0.0"
_LEAF = "Sample.Codec/1.2.3"
_TFM = "net8.0"
_TOKEN = 0x06000001


def _digest(obj):
    return hashlib.sha256(json.dumps(obj).encode()).hexdigest()


def _seal(assets, il, review):
    il["input_sha256"] = _digest(assets)
    review["il_sha256"] = _digest(il)
    return {"input_sha256": il["input_sha256"], "il_sha256": review["il_sha256"]}


def _fixture():
    assets = {
        "version": 3, "targets": {_TFM: {}}, "libraries": {},
        "project": {"frameworks": {_TFM: {"dependencies": {
            "sample.gateway": {"target": "Package", "version": "[2.0.0, )"}}}}},
    }
    assemblies, libraries = [], []
    for index, (package, purl, owner, name, args) in enumerate((
        ("App", None, "Demo.Program", "Main", "String[]"),
        (_PARENT, _CLR_PARENT, "Lib.Gateway", "Forward", ""),
        (_LEAF, _CLR_LEAF, "Lib.Codec", "Encode", "Int32"),
    )):
        simple = package.split("/")[0]
        identity = f"{simple}, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"
        method = {"owner": owner, "name": name, "signature": f"static Void({args})"}
        if index:
            path = f"lib/{_TFM}/{simple}.dll"
            assets["targets"][_TFM][package] = {"type": "package", "runtime": {path: {}}}
            assets["libraries"][package] = {"type": "package", "files": [path]}
            libraries.append({"purl": purl, "asset": path, "sha256": _digest(identity)})
            caller = assemblies[-1]["methods"][0]
            caller["calls"].append({"assembly": identity, "offset": index - 1, "opcode": "call", **method})
        assemblies.append({"id": identity, "sha256": _digest(identity),
                           "mvid": f"f1ff99e1-7b09-444c-b940-c3a7df537a8{index}",
                           "entry": _TOKEN if not index else None,
                           "methods": [{"token": _TOKEN, **method, "calls": [], "gaps": []}]})
    assets["targets"][_TFM][_PARENT]["dependencies"] = {"sample.codec": "1.2.3"}
    il = {"schema_version": 1, "format": "depreach.dotnet.il", "target": _TFM, "assemblies": assemblies}
    review = {"schema_version": 1, "format": "depreach.dotnet.review", "target": _TFM,
              "entry_sha256": assemblies[0]["sha256"], "libraries": libraries,
              "targets": [{"purl": _CLR_LEAF, "advisory": "TEST-CLR", "sha256": assemblies[-1]["sha256"],
                           "owner": "Lib.Codec", "name": "Encode", "signature": "static Void(Int32)"}]}
    _seal(assets, il, review)
    return assets, il, review


def _validate(assets, il, review):
    return dotnet_capture.validate(assets, il, review, **_seal(assets, il, review))


def test_validate_one_target():
    assets, il, review = _fixture()
    result = _validate(assets, il, review)
    app, bridge, codec = il["assemblies"]
    assert result["entry"] == (app["id"], "Demo.Program", "Main", "static Void(String[])")
    assert result["refs"] == {
        bridge["id"]: nuget_assets.component_ref(_TFM, "Sample.Gateway", "2.0.0"),
        codec["id"]: nuget_assets.component_ref(_TFM, "Sample.Codec", "1.2.3")}
    assert len(result["methods"]) == 3 and result["assemblies"][app["id"]] == app
    assert result["methods"][result["entry"]]["calls"][0]["assembly"] == bridge["id"]
    assert result["target"] == _TFM and result["targets"] == review["targets"]


def _rejected(*args):
    with pytest.raises(ValueError, match="^invalid_dotnet_capture$"):
        _validate(*args)


@pytest.mark.parametrize("target", ["net8.0/linux-x64", "net9.0", "net10.0/win-x64"])
def test_sibling_instances_do_not_share_metadata(target):
    assets, il, review = _fixture()
    frame, _, rid = target.partition("/")
    assets["targets"][target] = deepcopy(assets["targets"][_TFM])
    assets["project"]["frameworks"][frame] = deepcopy(assets["project"]["frameworks"][_TFM])
    old = _validate(assets, il, review)
    path = f"lib/{frame}/Sample.Codec.dll"
    if rid:
        path = f"runtimes/{rid}/" + path
    assets["targets"][target][_LEAF]["runtime"] = {path: {}}
    assets["libraries"][_LEAF]["files"].append(path)
    il["target"] = review["target"] = target
    _rejected(assets, il, review)
    review["libraries"][1]["asset"] = path
    current = _validate(assets, il, review)
    assert set(old["refs"].values()).isdisjoint(current["refs"].values())
    assert current["target"] == target
    del assets["targets"][target][_LEAF]
    _rejected(assets, il, review)


@pytest.mark.parametrize("changed", ["input", "il", "entry", "library", "target"])
def test_digest_is_checked_at_every_boundary(changed):
    assets, il, review = _fixture()
    digests = _seal(assets, il, review)
    other = "0" * 64
    if changed in ("input", "il"):
        digests[changed + "_sha256"] = other
    elif changed == "entry":
        review["entry_sha256"] = other
    elif changed == "library":
        review["libraries"][1]["sha256"] = other
    else:
        review["targets"][0]["sha256"] = other
    with pytest.raises(ValueError, match="^invalid_dotnet_capture$"):
        dotnet_capture.validate(assets, il, review, **digests)


@pytest.mark.parametrize("path", [
    "ref/net8.0/Sample.Codec.dll", "lib/net8.0/Other.dll", "runtime/net8.0/Sample.Codec.dll",
    "lib/net8.0/SAMPLE.Codec.dll", "lib/net8.0/../Sample.Codec.dll", "runtimes/win-x64/lib/net8.0/Sample.Codec.dll",
    "lib/net8.0/private/Sample.Codec.dll", "lib/net8.0/_._", "/lib/net8.0/Sample.Codec.dll",
    r"lib\net8.0\Sample.Codec.dll", "../lib/net8.0/Sample.Codec.dll", "lib/net8.0/Sample.Codec.dll:stream",
])
def test_an_approved_filename_cannot_replace_the_selected_runtime_identity(path):
    assets, il, review = _fixture()
    assets["targets"][_TFM][_LEAF]["runtime"] = {path: {}}
    assets["libraries"][_LEAF]["files"] = [path]
    review["libraries"][1]["asset"] = path
    _rejected(assets, il, review)


@pytest.mark.parametrize("case", [
    "compile_only", "files_missing", "runtime_dup", "files_dup", "absent_route", "wrong_version", "ambiguous",
    "wrong_rid", "case_target", "failed_restore", "review_version", "review_target", "framework_not_supported",
])
def test_restore_must_be_complete_and_consistent(case):
    assets, il, review = _fixture()
    selected = assets["targets"][_TFM]
    row = selected[_LEAF]
    files = assets["libraries"][_LEAF]["files"]
    if case == "compile_only":
        row["compile"] = row.pop("runtime")
    elif case == "files_missing":
        files.clear()
    elif case == "runtime_dup":
        row["runtime"]["lib/netstandard2.0/Sample.Codec.dll"] = {}
    elif case == "files_dup":
        files.append(files[0].lower())
    elif case == "absent_route":
        selected[_PARENT]["dependencies"].clear()
    elif case == "wrong_version":
        selected[_PARENT]["dependencies"]["sample.codec"] = "[1.2.4]"
    elif case == "ambiguous":
        selected["Sample.Codec/1.2.4"] = deepcopy(row)
        assets["libraries"]["Sample.Codec/1.2.4"] = deepcopy(assets["libraries"][_LEAF])
    elif case == "wrong_rid":
        il["target"] = review["target"] = "net8.0/linux-arm64"
    elif case == "case_target":
        il["target"] = "NET8.0"
    elif case == "failed_restore":
        assets["logs"] = [{"level": "Error"}]
    elif case == "review_version":
        review["libraries"][1]["purl"] = "pkg:nuget/Sample.Codec@1.2.4"
    elif case == "review_target":
        review["target"] = "net9.0"
    elif case == "framework_not_supported":
        key = "net7.0"
        il["target"] = review["target"] = key
        assets["targets"][key] = assets["targets"].pop(_TFM)
        assets["project"]["frameworks"][key] = assets["project"]["frameworks"].pop(_TFM)
    else:
        pytest.fail(case)
    _rejected(assets, il, review)


@pytest.mark.parametrize("change", [
    {"id": "App"}, {"id": "App, Version=1.0.65536.0, Culture=neutral, PublicKeyToken=null"},
    {"id": "App, Version=1.0.0.0, Culture=neutral, PublicKeyToken=f"}, {"mvid": "x"},
    {"mvid": "00000000-0000-0000-0000-000000000000"}, {"sha256": "x" * 64}, {"methods": []},
    {"entry": True}, {"entry": "100663297"}, {"entry": _TOKEN + 1}, {"entry": None}, {"path": "private"},
])
def test_invalid_assembly_headers(change):
    assets, il, review = _fixture()
    il["assemblies"][0].update(change)
    _rejected(assets, il, review)


@pytest.mark.parametrize("change", [
    {"token": True}, {"token": 0x06000000}, {"token": 0x01000001}, {"token": -1},
    {"name": "<Main>$"}, {"owner": "Lib..Client"}, {"owner": "Lib.Program\x601"},
    {"signature": "instance Void(String[])"}, {"signature": "static Void(Int32)"},
    {"signature": "static Void(Void)"}, {"signature": "static Void(Object[][])"}, {"gaps": None},
    {"calls": {}}, {"calls": [None]}, {"calls": [{"offset": 1}]}, {"gaps": ["missing_body"]},
    {"gaps": ["reflection", "reflection"]}, {"gaps": ["untrusted"]}, {"annotation": "private"},
])
def test_invalid_entry_method(change):
    assets, il, review = _fixture()
    il["assemblies"][0]["methods"][0].update(change)
    _rejected(assets, il, review)


@pytest.mark.parametrize("change", [
    {"offset": True}, {"offset": 1.5}, {"offset": -1}, {"offset": 2**31}, {"owner": "Other"},
    {"opcode": "newobj"}, {"opcode": "calli"}, {"name": ".cctor"}, {"signature": "static Void(Int32)"},
    {"opcode": "callvirt"}, {"override": True},
    {"assembly": "Sample.Gateway, Version=2.0.0.0, Culture=neutral, PublicKeyToken=null"},
])
def test_invalid_call_must_not_contribute_edges(change):
    assets, il, review = _fixture()
    il["assemblies"][0]["methods"][0]["calls"][0].update(change)
    _rejected(assets, il, review)


@pytest.mark.parametrize("change", [
    {"owner": "Other"}, {"signature": "static Void(String)"}, {"purl": _CLR_PARENT},
    {"name": "encode"}, {"advisory": "private"}, {"private": True},
])
def test_target_binding_is_exact(change):
    assets, il, review = _fixture()
    review["targets"][0].update(change)
    _rejected(assets, il, review)


@pytest.mark.parametrize("case", [
    "assembly_conflict", "bind_executable", "missing_assembly", "duplicate_method", "same_token",
    "extra_capture", "extra_review", "duplicate_target", "duplicate_library", "duplicate_id",
    "duplicate_digest", "duplicate_mvid", "same_offset", "other_assembly",
])
def test_ambiguous_or_malformed_captures_are_rejected(case):
    assets, il, review = _fixture()
    app, bridge, codec = il["assemblies"]
    main = app["methods"][0]
    if case == "assembly_conflict":
        codec["id"] = codec["id"].replace("Codec", "Gateway").replace("1.0", "1.1")
    elif case == "bind_executable":
        review["libraries"][1]["sha256"] = app["sha256"]
    elif case == "missing_assembly":
        il["assemblies"].pop()
    elif case == "duplicate_method":
        codec["methods"].append(dict(codec["methods"][0], token=_TOKEN + 1))
    elif case == "same_token":
        codec["methods"].append(dict(codec["methods"][0], signature="static Void(String)"))
    elif case == "extra_capture":
        il["private"] = True
    elif case == "extra_review":
        review["private"] = True
    elif case == "duplicate_target":
        review["targets"].append(review["targets"][0])
    elif case == "duplicate_library":
        review["libraries"][0] = review["libraries"][1]
    elif case == "duplicate_id":
        codec["id"] = bridge["id"]
    elif case == "duplicate_digest":
        codec["sha256"] = bridge["sha256"]
    elif case == "duplicate_mvid":
        codec["mvid"] = bridge["mvid"]
    elif case == "same_offset":
        main["calls"].append(main["calls"][0])
    elif case == "other_assembly":
        review["targets"][0]["sha256"] = bridge["sha256"]
    else:
        pytest.fail(case)
    _rejected(assets, il, review)


def test_installed_overloads_and_consistent_gaps_remain_distinct():
    assets, il, review = _fixture()
    main = il["assemblies"][0]["methods"][0]
    main["gaps"] = ["reflection", "virtual_dispatch"]
    leaf = il["assemblies"][2]
    leaf["methods"].append(dict(leaf["methods"][0], signature="static Void(String)", token=_TOKEN + 1))
    review["targets"].append(dict(review["targets"][0], signature="static Void(String)"))
    graph = _validate(assets, il, review)
    assert graph["methods"][graph["entry"]]["gaps"] == main["gaps"]
    assert graph["methods"][leaf["id"], "Lib.Codec", "Encode", "static Void(String)"]["token"] == _TOKEN + 1
    assert len(graph["targets"]) == 2


def test_assembly_version_is_checked_independently_of_the_package_version():
    assets, il, review = _fixture()
    path = review["libraries"][1]["asset"]
    runtime = assets["targets"][_TFM][_LEAF]["runtime"]
    runtime[path] = {"assemblyVersion": "1.0.0.0", "fileVersion": "1.4.0.0"}
    _validate(assets, il, review)
    for version in ("1.2.3", "2.0.0.0", None):
        runtime[path]["assemblyVersion"] = version
        _rejected(assets, il, review)
    runtime[path] = {"assemblyVersion": "1.0.0.0", "AssemblyVersion": "2.0.0.0"}
    _rejected(assets, il, review)


def test_ambiguous_runtime_assembly_across_packages_is_rejected():
    assets, il, review = _fixture()
    path = "lib/netstandard2.0/sample.codec.dll"
    assets["targets"][_TFM][_PARENT]["runtime"][path] = {}
    assets["libraries"][_PARENT]["files"].append(path)
    _rejected(assets, il, review)


def test_one_package_can_supply_distinct_assemblies_with_equal_method_tokens():
    assets, il, review = _fixture()
    codec = il["assemblies"][-1]
    helper = deepcopy(codec)
    helper.update(id=codec["id"].replace("Codec", "Helper"), mvid="73820ef4-300c-403f-b748-538684591e42",
                  sha256="d" * 64)
    il["assemblies"].append(helper)
    path = "lib/net8.0/Sample.Helper.dll"
    assets["targets"][_TFM][_LEAF]["runtime"][path] = {}
    assets["libraries"][_LEAF]["files"].append(path)
    review["libraries"].append({"purl": _CLR_LEAF, "asset": path, "sha256": helper["sha256"]})
    review["targets"].append(dict(review["targets"][0], sha256=helper["sha256"]))
    graph = _validate(assets, il, review)
    assert graph["refs"][codec["id"]] == graph["refs"][helper["id"]]
    for assembly in (codec, helper):
        key = assembly["id"], "Lib.Codec", "Encode", "static Void(Int32)"
        assert graph["methods"][key] is assembly["methods"][0]
