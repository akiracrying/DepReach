"""Compile authored .NET projects against a private feed and inspect IL without running the projects."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import zipfile

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_ci_resolved_exports import _advisories, _route
from tests.test_fleet import offline


_DOTNET = Path(os.environ.get("DEPREACH_DOTNET_SMOKE_BINARY", ""))
pytestmark = pytest.mark.skipif(not _DOTNET.is_absolute(), reason="requires an explicitly provisioned dotnet SDK")
_TOOLS = Path(__file__).resolve().parents[1] / "scripts"
_LEAF = "pkg:nuget/Sample.Codec@1.2.3"
_BRIDGE = "pkg:nuget/Sample.Bridge@2.0.0"
_CODEC = """
namespace Lib {
    public interface ISink { void Accept(int value); }
    public class Codec : ISink {
        public static void Encode(int value) {}
        public static void Encode(string value) {}
        public void Accept(int value) {}
        public virtual void Send(string value) {}
        public static void Ping() {}
    }
    public class Boot {
        public static readonly int Flag;
        static Boot() { Codec.Ping(); }
    }
}
"""
_APP = """
namespace Demo {
    public class Program {
        public static void Main(string[] args) {
            Lib.Bridge.Forward();
            new Lib.Codec().Accept(11);
        }
    }
}
"""
_DYNAMIC = """
namespace Demo {
    public class Program {
        public static void Main(string[] args) {
            Lib.ISink sink = new Lib.Codec();
            sink.Accept(3);
            new Lib.Codec().Send("private-value");
            typeof(Lib.Codec).GetMethod("Ping").Invoke(null, null);
        }
    }
}
"""
_INIT = "namespace Demo { public class Program { public static int Main() => Lib.Boot.Flag; } }"


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tools(root):
    home, feed = root / "home", root / "feed"
    home.mkdir()
    feed.mkdir()
    env = {
        "HOME": str(home), "USERPROFILE": str(home), "APPDATA": str(home), "LOCALAPPDATA": str(home),
        "TMPDIR": str(home), "TMP": str(home), "TEMP": str(home), "PATH": str(_DOTNET.parent),
        "DOTNET_CLI_HOME": str(home), "DOTNET_NOLOGO": "1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE": "true",
        "NUGET_PACKAGES": str(root / "packages"), "LANG": "C.UTF-8", "DOTNET_ADD_GLOBAL_TOOLS_TO_PATH": "0",
        **{name: os.environ[name] for name in ("SystemRoot", "SystemDrive", "ProgramFiles",
                                              "ProgramFiles(x86)", "ProgramData") if name in os.environ},
    }

    def invoke(*args, check=True):
        run = subprocess.run([_DOTNET, *args], cwd=root, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        if check:
            assert run.returncode == 0, (run.stdout + run.stderr).decode(errors="replace")
        return run

    versions = re.findall(r"^((?:8|9|10)\.\d+\.\d+) ", invoke("--list-sdks").stdout.decode(), re.M)
    assert versions, "Expected a preinstalled .NET 8, 9 or 10 SDK"
    version = min(versions, key=lambda v: tuple(map(int, v.split("."))))
    framework = "net" + version.split(".")[0] + ".0"
    write(root / "global.json", {"sdk": {"version": version, "rollForward": "disable"}})
    (root / "NuGet.Config").write_bytes(b"<configuration><packageSources><clear /></packageSources></configuration>")

    def build(project):
        output = project.parent / "out"
        invoke("build", project, "-c", "Release", "-o", output, "--source", feed, "--disable-build-servers",
               "-p:UseSharedCompilation=false", "-p:NuGetAudit=false", "-p:UseAppHost=false",
               f"-p:RestoreConfigFile={root / 'NuGet.Config'}", f"-p:TargetFramework={framework}")
        return output

    return invoke, build, framework


def _compile(root, build, framework, *, libraries_only=False):
    def project(folder, name, version, source, *, dependency=None, executable=False):
        directory = root / folder
        directory.mkdir()
        (directory / "Source.cs").write_text(source, encoding="utf-8")
        path = directory / f"{name}.csproj"
        reference = (f'<ItemGroup><PackageReference Include="{dependency[0]}" Version="[{dependency[1]}]" />'
                     '</ItemGroup>') if dependency else ""
        path.write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            f'<TargetFramework>{framework}</TargetFramework><Version>{version}</Version>'
            f'<OutputType>{"Exe" if executable else "Library"}</OutputType>'
            f'</PropertyGroup>{reference}</Project>', encoding="utf-8")
        return build(path)

    def package(name, version, source, dependency=None):
        output = project(name, name, version, source, dependency=dependency)
        requires = (f'<dependencies><dependency id="{dependency[0]}" version="[{dependency[1]}]" />'
                    '</dependencies>') if dependency else ""
        with zipfile.ZipFile(root / "feed" / f"{name}.{version}.nupkg", "x") as archive:
            archive.writestr(f"{name}.nuspec",
                             '<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
                             f'<metadata><id>{name}</id><version>{version}</version><authors>Fixture</authors>'
                             f'<description>Offline test</description>{requires}</metadata></package>')
            archive.write(output / f"{name}.dll", f"lib/{framework}/{name}.dll")

    package("Sample.Codec", "1.2.3", _CODEC)
    package("Sample.Bridge", "2.0.0", "namespace Lib { public class Bridge { "
            "public static void Forward() { Codec.Encode(7); } } }", ("Sample.Codec", "1.2.3"))
    if libraries_only:
        return
    for name, source in (("Main", _APP), ("Dynamic", _DYNAMIC), ("Init", _INIT)):
        project(name, "App", "1.0.0", source, dependency=("Sample.Bridge", "2.0.0"), executable=True)
    project("Changed", "Sample.Codec", "1.2.4", _CODEC)


def _capture(root, tool, invoke, framework, name, *, replacement=False, assets=None, check=True):
    output = root / name / "out"
    return invoke(tool, assets or root / name / "obj/project.assets.json", framework, output / "App.dll",
                  output / "Sample.Bridge.dll",
                  (root / "Changed/out" if replacement else output) / "Sample.Codec.dll", check=check)


def _sdk(root, *, libraries_only=True):
    """Build the same two offline NuGet packages and IL reader for each managed language."""
    invoke, build, framework = _tools(root)
    _compile(root, build, framework, libraries_only=libraries_only)
    trusted = root / "trusted"
    trusted.mkdir()
    shutil.copyfile(_TOOLS / "il_capture.cs", trusted / "il_capture.cs")
    shutil.copyfile(_TOOLS / "il_capture.csproj.in", trusted / "il_capture.csproj")
    tool = build(trusted / "il_capture.csproj") / "il_capture.dll"
    return invoke, build, framework, tool


@pytest.fixture(scope="module")
def captures(tmp_path_factory):
    root = tmp_path_factory.mktemp("trusted-dotnet")
    invoke, _, framework, tool = _sdk(root, libraries_only=False)
    results = {name: _capture(root, tool, invoke, framework, name).stdout for name in ("Main", "Dynamic", "Init")}
    wrong = "net9.0" if framework == "net8.0" else "net8.0"
    assets = read(root / "Main/obj/project.assets.json")
    assets["targets"][wrong] = assets["targets"].pop(framework)
    export = write(root / "different-assets.json", assets)
    results["Mismatch"] = _capture(root, tool, invoke, wrong, "Main", assets=export, check=False)
    results["Changed"] = _capture(root, tool, invoke, framework, "Main", replacement=True, check=False)
    return root, framework, results


def _prepare(captures, dest, entry="Main", name="Encode", signature="static Void(Int32)"):
    root, framework, results = captures
    inventory = dest / "inventory"
    inventory.mkdir()
    assets = inventory / "project.assets.json"
    shutil.copyfile(root / entry / "obj/project.assets.json", assets)
    il = dest / "capture.json"
    il.write_bytes(results[entry])
    output = root / entry / "out"
    libraries = [{"purl": purl, "asset": f"lib/{framework}/{dll}", "sha256": _digest(output / dll)}
                 for purl, dll in [(_BRIDGE, "Sample.Bridge.dll"), (_LEAF, "Sample.Codec.dll")]]
    approval = {
        "format": "depreach.dotnet.review", "schema_version": 1, "target": framework,
        "il_sha256": _digest(il), "entry_sha256": _digest(output / "App.dll"), "libraries": libraries,
        "targets": [{"purl": _LEAF, "advisory": "TEST-CLR", "sha256": libraries[1]["sha256"],
                     "owner": "Lib.Codec", "name": name, "signature": signature}],
    }
    review = write(dest / "review.json", approval)
    db = write(dest / "osv.json", _advisories())
    return [str(inventory), "--offline", "--advisories", str(db), "--dotnet-il", str(il),
            "--dotnet-reviewed-targets", str(review), "--fail-on", "any", "-o", str(dest / "report")], approval


@pytest.mark.parametrize("entry,name,signature,status,reason", [
    ("Main", "Encode", "static Void(Int32)", "reachable", None),
    ("Main", "Encode", "static Void(String)", "no_path_found", None),
    ("Main", "Accept", "instance Void(Int32)", "reachable", None),
    ("Dynamic", "Accept", "instance Void(Int32)", "unknown", "interface_dispatch"),
    ("Dynamic", "Send", "instance Void(String)", "unknown", "virtual_dispatch"),
    ("Dynamic", "Ping", "static Void()", "unknown", "reflection"),
    ("Init", "Ping", "static Void()", "unknown", "class_initialization"),
], ids=["transitive", "other_overload", "concrete", "interface", "virtual", "reflection", "field_initializer"])
def test_selected_il_calls(captures, tmp_path, monkeypatch, offline, entry, name, signature, status, reason):
    argv, review = _prepare(captures, tmp_path, entry, name, signature)
    monkeypatch.setattr("os.system", lambda *args: pytest.fail("The scanner must not invoke a build or a target"))
    code = ci.main(argv)
    report = tmp_path / "report"
    summary = read(report / "summary.json")
    assert code == summary["exit_code"] == 1, summary["errors"]
    project, = summary["projects"]
    assert project["dotnet_calls"]["target"] == review["target"]
    finding, = read(report / "findings.json")
    path, = _route(report, finding, _BRIDGE, _LEAF)
    risk, = read(report / project["artifacts"] / "open-risks.json")
    assert risk["status"] == "open"
    proof = finding["dotnet_call_evidence"]
    assert proof["status"] == status and proof["runtime_proven"] is False
    assert proof["is_reachable"] is {"reachable": True, "unknown": None, "no_path_found": False}[status]
    assert proof["target"] == path["target"] == review["target"]
    if reason:
        assert reason in proof["reasons"]
    if status == "reachable":
        witness, = proof["witnesses"]
        assert witness["component_ref"] == path["component_ref"] and witness["advisory"] == "TEST-CLR"
        assert witness["target"] == path["target"]
        bridge, codec = review["libraries"]
        chain = [("Demo.Program", "Main", "static Void(String[])", review["entry_sha256"])]
        if name == "Encode":
            chain.append(("Lib.Bridge", "Forward", "static Void()", bridge["sha256"]))
        chain.append(("Lib.Codec", name, signature, codec["sha256"]))
        steps = witness["steps"]
        assert [(s["owner"], s["name"], s["signature"], s["sha256"]) for s in steps] == chain
        by_hash = {a["sha256"]: a for a in read(tmp_path / "capture.json")["assemblies"]}
        for i, step in enumerate(steps):
            assembly = by_hash[step["sha256"]]
            assert step["mvid"] == assembly["mvid"]
            declaration, = [m for m in assembly["methods"] if m["token"] == step["token"]]
            assert all(declaration[k] == step[k] for k in ("owner", "name", "signature"))
            if i + 1 < len(steps):
                call, = [c for c in declaration["calls"] if c["offset"] == step["offset"]]
                assert step["opcode"] == call["opcode"] and call["opcode"] in ("call", "callvirt")
                assert all(call[k] == steps[i + 1][k] for k in ("owner", "name", "signature"))
        assert steps[-1]["opcode"] is None
        assert steps[-1]["offset"] is None and all(type(s["offset"]) is int and s["offset"] >= 0 for s in steps[:-1])
        if name == "Encode":
            assert [s["offset"] for s in steps] == [0, 1, None]
    else:
        assert not proof["witnesses"]
    result, = read(report / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["dotnet_call_evidence"] == proof
    for file in report.rglob("*"):
        if file.is_file():
            contents = file.read_bytes()
            assert b"private-value" not in contents and str(captures[0]).encode() not in contents


def test_entry_assembly_must_match_the_selected_framework(captures):
    wrong = captures[2]["Mismatch"]
    assert wrong.returncode != 0 and not wrong.stdout


def test_substituted_dependency_cannot_satisfy_an_older_reference(captures):
    changed = captures[2]["Changed"]
    if changed.returncode:
        assert not changed.stdout
        return
    source, = [a for a in json.loads(changed.stdout)["assemblies"] if a["id"].startswith("Sample.Bridge,")]
    method, = [m for m in source["methods"] if m["name"] == "Forward"]
    assert not method["calls"] and "unresolved_call" in method["gaps"]


@pytest.mark.parametrize("case", ["dll", "target", "capture", "inventory", "compile_only", "wrong_version"])
def test_invalid_approval_never_exports_a_path(captures, tmp_path, offline, case):
    argv, approval = _prepare(captures, tmp_path)
    asset = tmp_path / "inventory/project.assets.json"
    il = tmp_path / "capture.json"
    if case == "dll":
        approval["libraries"][1]["sha256"] = _digest(captures[0] / "Changed/out/Sample.Codec.dll")
    elif case == "target":
        approval["target"] += "/linux-x64"
    elif case == "capture":
        il.write_bytes(captures[2]["Dynamic"])
    elif case == "inventory":
        asset.write_bytes(asset.read_bytes() + b" ")
    else:
        export = read(asset)
        row = export["targets"][approval["target"]]["Sample.Codec/1.2.3"]
        if case == "compile_only":
            del row["runtime"]
        else:
            row["runtime"][approval["libraries"][1]["asset"]]["assemblyVersion"] = "9.9.9.9"
        write(asset, export)
        doc = read(il)
        doc["input_sha256"] = _digest(asset)
        write(il, doc)
        approval["il_sha256"] = _digest(il)
    write(tmp_path / "review.json", approval)
    assert ci.main(argv) == 4
    report = tmp_path / "report"
    assert read(report / "summary.json")["errors"]
    for file in report.rglob("findings.json"):
        assert not any(row.get("dotnet_call_evidence", {}).get("witnesses") for row in read(file))
