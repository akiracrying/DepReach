"""Use the Visual Basic compiler's real entry token without executing the application."""
import pytest

from scripts import ci, shadow_candidates
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _route
from tests.test_dotnet_calls_native import _BRIDGE, _LEAF, _capture, _digest, _prepare, _sdk, pytestmark
from tests.test_fleet import offline


_PROJECT = """
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>{framework}</TargetFramework>
    <OutputType>Exe</OutputType>
    <RootNamespace>Demo</RootNamespace>
    <StartupObject>Demo.Entry</StartupObject>
    <MyType>Empty</MyType>
    <OptionStrict>On</OptionStrict>
  </PropertyGroup>
  <ItemGroup><PackageReference Include="Sample.Bridge" Version="[2.0.0]" /></ItemGroup>
</Project>
"""
_APP = """
Public Module Decoy
    Public Sub Main(arguments As String())
        Global.[Lib].Codec.Encode("unused-overload")
    End Sub
End Module
Public Module Entry
    Public Sub {name}(arguments As String())
        Forward()
    End Sub
    Private Sub Forward()
        {call}
    End Sub
End Module
"""
_STATIC = "Global.[Lib].Bridge.Forward()"
_INTERFACE = """
        Dim destination As Global.[Lib].ISink = New Global.[Lib].Codec()
        destination.Accept(9)
"""
_APPS = {"canonical": ("Main", _STATIC), "mixed": ("mAiN", _STATIC), "dispatch": ("mAiN", _INTERFACE)}


@pytest.fixture(scope="module")
def vb_captures(tmp_path_factory):
    root = tmp_path_factory.mktemp("trusted-vb")
    invoke, build, framework, tool = _sdk(root)
    results = {}
    for folder, (name, call) in _APPS.items():
        source = root / folder
        source.mkdir()
        project = source / "App.vbproj"
        project.write_text(_PROJECT.format(framework=framework), encoding="utf-8")
        (source / "Program.vb").write_text(_APP.format(name=name, call=call), encoding="utf-8")
        build(project)
        results[folder] = _capture(root, tool, invoke, framework, folder).stdout
    return root, framework, results


def _review(captures, dest, folder, name="Encode", signature="static Void(Int32)"):
    args, catalog = _prepare(captures, dest, folder, name, signature)
    il = read(dest / "capture.json")
    entry_name = _APPS[folder][0]
    assert il["schema_version"] == (1 if entry_name == "Main" else 2)
    app = il["assemblies"][0]
    chosen, = [method for method in app["methods"] if method["token"] == app["entry"]]
    decoy, = [method for method in app["methods"] if method["owner"] == "Demo.Decoy"]
    assert decoy["token"] != chosen["token"] and decoy["name"] == "Main"
    assert any(edge["name"] == "Encode" and edge["signature"] == "static Void(String)"
               for edge in decoy["calls"])
    entry = {"owner": "Demo.Entry", "name": entry_name, "token": app["entry"], "signature": "static Void(String[])"}
    assert all(chosen[key] == value for key, value in entry.items())
    if il["schema_version"] == 2:
        catalog.update(schema_version=2, entry=entry)
        write(dest / "review.json", catalog)
    return args, catalog, entry, decoy


@pytest.mark.parametrize("folder", ["canonical", "mixed"])
@pytest.mark.parametrize("argument", ["Int32", "String"])
def test_vb_startup_object_selects_only_one_overload(vb_captures, tmp_path, folder, argument):
    args, catalog, entry, _ = _review(vb_captures, tmp_path, folder, signature=f"static Void({argument})")
    assert ci.main(args) == 1
    out = tmp_path / "report"
    project, = read(out / "summary.json")["projects"]
    stats = project["dotnet_calls"]
    assert stats["scope"] == f'dotnet_entry_static_v{catalog["schema_version"]}'
    assert all(stats["entry"][key] == value for key, value in entry.items())
    assert stats["entry"]["sha256"] == catalog["entry_sha256"]
    assert stats["il_sha256"] == catalog["il_sha256"] and stats["review_sha256"] == _digest(tmp_path / "review.json")
    finding, = read(out / "findings.json")
    route, = _route(out, finding, _BRIDGE, _LEAF)
    proof = finding["dotnet_call_evidence"]
    assert proof["target"] == route["target"] == catalog["target"] and proof["runtime_proven"] is False
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["dotnet_call_evidence"] == proof
    risk, = read(out / project["artifacts"] / "open-risks.json")
    assert risk["status"] == "open" and risk["purl"] == _LEAF
    assert b"unused-overload" not in (out / "index.html").read_bytes()
    code, records, omitted = shadow_candidates.collect(out, 1)
    assert code == 1
    if argument == "String":
        assert proof["status"] == "no_path_found" and proof["is_reachable"] is False
        assert not proof["witnesses"] and not records and omitted == {"unconfirmed_target": 1}
        return
    assert proof["status"] == "reachable" and proof["is_reachable"] is True
    witness, = proof["witnesses"]
    assert witness["component_ref"] == route["component_ref"]
    bridge, codec = catalog["libraries"]
    steps = witness["steps"]
    assert [(s["owner"], s["name"], s["signature"], s["sha256"]) for s in steps] == [
        ("Demo.Entry", entry["name"], entry["signature"], catalog["entry_sha256"]),
        ("Demo.Entry", "Forward", "static Void()", catalog["entry_sha256"]),
        ("Lib.Bridge", "Forward", "static Void()", bridge["sha256"]),
        ("Lib.Codec", "Encode", "static Void(Int32)", codec["sha256"]),
    ]
    assert steps[0]["token"] == entry["token"]
    assert [s["opcode"] for s in steps] == ["call", "call", "call", None]
    assert [s["offset"] for s in steps] == [0, 0, 1, None]
    record, = records
    assert not omitted and record["features"]["language"] == "dotnet"
    assert record["features"]["depth"] == len(steps) and record["features"]["test_status"] == "absent"


def test_vb_interface_call_cannot_prove_the_concrete_method(vb_captures, tmp_path):
    args, _, _, _ = _review(vb_captures, tmp_path, "dispatch", "Accept", "instance Void(Int32)")
    assert ci.main(args) == 1
    out = tmp_path / "report"
    finding, = read(out / "findings.json")
    _route(out, finding, _BRIDGE, _LEAF)
    proof = finding["dotnet_call_evidence"]
    assert proof["status"] == "unknown" and proof["is_reachable"] is None
    assert "interface_dispatch" in proof["reasons"] and not proof["witnesses"]
    assert shadow_candidates.collect(out, 1) == (1, [], {"unconfirmed_target": 1})


@pytest.mark.parametrize("change", ["name_case", "alternate_startup", "capture_token", "legacy_review"])
def test_vb_rejects_mismatched_entry_approval(vb_captures, tmp_path, change):
    args, catalog, entry, decoy = _review(vb_captures, tmp_path, "mixed")
    if change == "name_case":
        entry["name"] = "main"
    elif change == "alternate_startup":
        catalog["entry"] = {key: decoy[key] for key in entry}
    elif change == "capture_token":
        path = tmp_path / "capture.json"
        il = read(path)
        il["assemblies"][0]["entry"] = decoy["token"]
        write(path, il)
        catalog["il_sha256"] = _digest(path)
    else:
        catalog["schema_version"] = 1
        del catalog["entry"]
    write(tmp_path / "review.json", catalog)
    assert ci.main(args) == 4
    assert read(tmp_path / "report/summary.json")["errors"]
