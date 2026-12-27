"""Verify F# entry metadata on compiled fixtures without executing the application."""
import pytest

from scripts import ci
from tests import test_dotnet_calls_native as base
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _route
from tests.test_fleet import offline


pytestmark = base.pytestmark
_SOURCE = """module Demo.Program

let Main (_: string array) =
    Lib.Codec.Encode("unused overload")
    0

let forward () = Lib.Bridge.Forward()

[<EntryPoint>]
let {entry} (_: string array) =
    {body}
    0
"""


def _app(root, build, framework, entry, body):
    folder = root / entry
    folder.mkdir()
    (folder / "Program.fs").write_text(_SOURCE.format(entry=entry, body=body), encoding="utf-8")
    project = folder / "App.fsproj"
    project.write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
        f'<TargetFramework>{framework}</TargetFramework><Optimize>false</Optimize>'
        '<OutputType>Exe</OutputType></PropertyGroup>'
        '<ItemGroup><Compile Include="Program.fs" />'
        '<PackageReference Include="Sample.Bridge" Version="[2.0.0]" /></ItemGroup></Project>', encoding="utf-8")
    build(project)


@pytest.fixture(scope="module")
def fsharp(tmp_path_factory):
    root = tmp_path_factory.mktemp("trusted-fsharp")
    invoke, build, framework, tool = base._sdk(root)
    results = {}
    for entry, body in (("main", "forward ()"), ("\u037ax", "forward ()"),
                        ("start", "(Lib.Codec() :> Lib.ISink).Accept(19)")):
        _app(root, build, framework, entry, body)
        results[entry] = base._capture(root, tool, invoke, framework, entry).stdout
    return root, framework, results


def _prepare(fsharp, dest, entry="main", name="Encode", signature="static Void(Int32)"):
    argv, review = base._prepare(fsharp, dest, entry, name, signature)
    doc = read(dest / "capture.json")
    assert doc["schema_version"] == 2
    app, = [a for a in doc["assemblies"] if a["entry"] is not None]
    assert app["sha256"] == review["entry_sha256"]
    selected, = [m for m in app["methods"] if m["name"] == entry]
    other, = [m for m in app["methods"] if m["name"] == "Main"]
    assert other["token"] != app["entry"] == selected["token"]
    review.update(schema_version=2, entry={"name": entry, "owner": "Demo.Program",
                                           "signature": "static Int32(String[])", "token": app["entry"]})
    write(dest / "review.json", review)
    return argv, review, other


@pytest.mark.parametrize("entry,name,signature,status", [
    ("main", "Encode", "static Void(Int32)", "reachable"),
    ("\u037ax", "Encode", "static Void(Int32)", "reachable"),
    ("main", "Encode", "static Void(String)", "no_path_found"),
    ("start", "Accept", "instance Void(Int32)", "unknown"),
], ids=["helper", "unicode_entry", "unused_overload", "interface_dispatch"])
def test_fsharp_entry_selects_only_the_designated_method(fsharp, tmp_path, offline, entry, name, signature, status):
    argv, approval, other = _prepare(fsharp, tmp_path, entry, name, signature)
    assert ci.main(argv) == 1
    out = tmp_path / "report"
    project, = read(out / "summary.json")["projects"]
    assert any(p.startswith("pkg:nuget/FSharp.Core@") for p in project["packages"])
    stats = project["dotnet_calls"]
    assert stats["scope"] == "dotnet_entry_static_v2"
    assert all(stats["entry"][k] == v for k, v in approval["entry"].items())
    assert stats["entry"]["sha256"] == approval["entry_sha256"]
    assert stats["assemblies"] == 3
    finding, = read(out / "findings.json")
    route, = _route(out, finding, base._BRIDGE, base._LEAF)
    proof = finding["dotnet_call_evidence"]
    assert proof["target"] == route["target"] == approval["target"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "no_path_found": False, "unknown": None}[status]
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["dotnet_call_evidence"] == proof
    if status == "reachable":
        witness, = proof["witnesses"]
        assert witness["component_ref"] == route["component_ref"]
        assert witness["advisory"] == "TEST-CLR"
        bridge, codec = approval["libraries"]
        assert [(s["owner"], s["name"], s["signature"], s["sha256"]) for s in witness["steps"]] == [
            ("Demo.Program", entry, "static Int32(String[])", approval["entry_sha256"]),
            ("Demo.Program", "forward", "static Void()", approval["entry_sha256"]),
            ("Lib.Bridge", "Forward", "static Void()", bridge["sha256"]),
            ("Lib.Codec", name, signature, codec["sha256"]),
        ]
        assert witness["steps"][0]["token"] == approval["entry"]["token"]
    else:
        assert not proof["witnesses"]
        if status == "unknown":
            assert "interface_dispatch" in proof["reasons"]
        else:
            assert not proof["reasons"]
            # The other overload exists and has a caller in the same module.
            assert any(c["name"] == name and c["signature"] == signature for c in other["calls"])


@pytest.mark.parametrize("case", ["missing", "capitalized", "other_token", "other_method", "legacy"])
def test_fsharp_review_cannot_substitute_an_entry(fsharp, tmp_path, offline, case):
    argv, review, other = _prepare(fsharp, tmp_path)
    if case == "missing":
        del review["entry"]
    elif case == "capitalized":
        review["entry"]["name"] = "Main"
    elif case == "other_token":
        review["entry"]["token"] = other["token"]
    elif case == "other_method":
        review["entry"] = {key: other[key] for key in review["entry"]}
    else:
        review["schema_version"] = 1
        del review["entry"]
    write(tmp_path / "review.json", review)
    assert ci.main(argv) == 4
    out = tmp_path / "report"
    assert read(out / "summary.json")["errors"]
    for path in out.rglob("findings.json"):
        assert not any(row.get("dotnet_call_evidence", {}).get("witnesses") for row in read(path))
