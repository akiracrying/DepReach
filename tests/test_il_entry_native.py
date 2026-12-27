"""Use authored, never executed executables to check managed entry selection."""
import json

import pytest

from scripts import ci
from tests.test_ci import read
from tests.test_dotnet_calls_native import _capture, _prepare, _sdk, pytestmark
from tests.test_fleet import offline


_REJECT = {
    "Method": "class Entry { [CompilerGenerated] static void Main() {} }",
    "Type": "[CompilerGenerated] class Entry { static void Main() {} }",
    "Wrapper": ("class Entry { static async System.Threading.Tasks.Task Main() {"
                " await System.Threading.Tasks.Task.Yield(); } }"),
}
_ENTRIES = {
    "Call": "static void Main() => Lib.Bridge.Forward();",
    "Unused": "static void Main() {}",
    "Initializer": "static void Main() {} [ModuleInitializer] internal static void Init() => Lib.Bridge.Forward();",
}


@pytest.fixture(scope="module")
def entries(tmp_path_factory):
    root = tmp_path_factory.mktemp("il-entry")
    invoke, build, framework, tool = _sdk(root)
    results = {}
    sources = _REJECT | {name: "class Entry { " + body + " }" for name, body in _ENTRIES.items()}
    for name, source in sources.items():
        project = root / name
        project.mkdir()
        (project / "Entry.cs").write_text(
            "using System.Runtime.CompilerServices; namespace Demo; "
            "class Other { public static void Main() => Lib.Bridge.Forward(); } " + source,
            encoding="utf-8")
        path = project / "App.csproj"
        path.write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            f'<TargetFramework>{framework}</TargetFramework><OutputType>Exe</OutputType>'
            '<StartupObject>Demo.Entry</StartupObject></PropertyGroup>'
            '<ItemGroup><PackageReference Include="Sample.Bridge" Version="[2.0.0]" /></ItemGroup>'
            '</Project>', encoding="utf-8")
        build(path)
        results[name] = _capture(root, tool, invoke, framework, name, check=False)
    return root, framework, results


@pytest.mark.parametrize("name", _REJECT)
def test_unsupported_entry_never_falls_back_to_another_main(entries, name):
    result = entries[2][name]
    assert result.returncode == 1 and not result.stdout
    assert b"Cannot bind the selected .NET target" in result.stderr


@pytest.mark.parametrize("name,expected", [
    ("Call", "reachable"), ("Unused", "no_path_found"), ("Initializer", "unknown"),
])
def test_only_the_pe_entry_is_a_root(entries, tmp_path, name, expected):
    root, framework, results = entries
    result = results[name]
    assert result.returncode == 0, result.stderr
    il = json.loads(result.stdout)
    assert il["schema_version"] == 1
    app = il["assemblies"][0]
    methods = {m["owner"]: m for m in app["methods"] if m["name"] == "Main"}
    assert methods["Demo.Entry"]["token"] == app["entry"] != methods["Demo.Other"]["token"]
    assert methods["Demo.Other"]["calls"][0]["name"] == "Forward"
    args, _ = _prepare((root, framework, {name: result.stdout}), tmp_path, entry=name)
    assert ci.main(args) == 1
    finding, = read(tmp_path / "report/findings.json")
    proof = finding["dotnet_call_evidence"]
    assert proof["status"] == expected and not proof["runtime_proven"]
    if expected == "reachable":
        witness, = proof["witnesses"]
        assert [step["owner"] for step in witness["steps"]] == ["Demo.Entry", "Lib.Bridge", "Lib.Codec"]
    else:
        assert not proof["witnesses"]
        assert proof["is_reachable"] is (None if expected == "unknown" else False)
        assert ("class_initialization" in proof["reasons"]) == (expected == "unknown")
