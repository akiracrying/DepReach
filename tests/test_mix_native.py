"""Use native Mix for path dependency selection and synthetic public Hex pins for scanning."""
from hashlib import sha256

import pytest

from scripts import ci
from tests import test_hex_native as hex_native
from tests.test_ci import read, write
from tests.test_ci_mobile import record
from tests.test_fleet import offline


pytestmark = hex_native.pytestmark
_CODEC = "pkg:hex/public_codec@1.2.3"

# Only these authored path projects go to Mix. No Hex installation, downloads or builds.
_PROJECTS = {
    "sample": ("1.0.0", '[{:local_gateway, path: "local_gateway"}, {:local_bridge, path: "local_bridge"}, '
                        '{:local_debug, path: "local_debug", only: :dev}]'),
    "local_gateway": ("2.0.0", '[{:local_codec, path: "../local_codec"}, '
                               '{:local_extra, path: "../local_extra", optional: true}]'),
    "local_bridge": ("2.1.0", '[{:local_codec, path: "../local_codec"}]'),
    "local_codec": ("1.2.3", "[]"),
    "local_debug": ("4.0.0", "[]"),
    "local_extra": ("3.0.0", "[]"),
}
_PROJECT = """defmodule {module}.MixProject do
  use Mix.Project
  def project, do: [app: :{app}, version: "{version}", deps: {deps}]
end
"""

_ORACLE = """
Mix.start()
:prod = Mix.env()
Mix.Project.in_project(:sample, ".", fn _ ->
  for dep <- Mix.Dep.load_and_cache() do
    Mix.SCM.Path = dep.scm
    version = Mix.Dep.in_dependency(dep, fn _ -> Mix.Project.config()[:version] end)
    children = Enum.map_join(dep.deps, ",", & &1.app)
    IO.puts(Enum.join([dep.app, version, dep.top_level, children], "|"))
  end
end)

# Serialize a separate authored Hex lock with matching graph and extra pins.
codec = {:local_codec, "~> 1.0", [hex: :public_codec, repo: "hexpm", optional: false]}
extra = {:local_extra, "~> 3.0", [hex: :extra, repo: "hexpm", optional: true]}
pins = [
  {:local_gateway, :gateway, "2.0.0", [codec, extra], "hexpm", "ab"},
  {:local_bridge, :bridge, "2.1.0", [codec], "hexpm", "bc"},
  {:local_codec, :public_codec, "1.2.3", [], "hexpm", "cd"},
  {:local_debug, :debug_tool, "4.0.0", [], "hexpm", "de"},
  {:local_extra, :extra, "3.0.0", [], "hexpm", "ef"},
  {:local_private, :public_codec, "1.2.3", [], "hexpm:private", "12"}
]
IO.puts("%{")
for {app, name, version, deps, repo, pair} <- pins do
  pin = {:hex, name, version, String.duplicate("01", 32), [:mix], deps, repo, String.duplicate(pair, 32)}
  IO.puts("  " <> inspect(Atom.to_string(app)) <> ": " <> inspect(pin, limit: :infinity) <> ",")
end
IO.puts("}")
"""


@pytest.fixture(scope="module")
def native(tmp_path_factory):
    home = tmp_path_factory.mktemp("mix-path")
    for app, (version, deps) in _PROJECTS.items():
        folder = home if app == "sample" else home / app
        folder.mkdir(exist_ok=True)
        project = _PROJECT.format(module=app.title(), app=app, version=version, deps=deps)
        (folder / "mix.exs").write_text(project, encoding="utf-8")
    graph, start, pins = hex_native._elixir(home, _ORACLE).partition("%{\n")
    assert start
    rows = [line.split("|") for line in graph.splitlines()]
    assert sorted(rows) == [
        ["local_bridge", "2.1.0", "true", "local_codec"],
        ["local_codec", "1.2.3", "false", ""],
        ["local_gateway", "2.0.0", "true", "local_codec"],
    ]
    return rows, (start + pins).encode()


@pytest.fixture
def scan(native, tmp_path):
    # The scanner receives synthetic registry metadata. The shape, versions and
    # selected roots come from the independent local dependency convergence.
    rows, lock = native
    folder = tmp_path / "source"
    folder.mkdir()
    manifest = _PROJECT.format(module="Sample", app="sample", version="1.0.0", deps=(
        '[{:local_gateway, "2.0.0", hex: :gateway}, {:local_bridge, "2.1.0", hex: :bridge}, '
        '{:local_debug, "4.0.0", hex: :debug_tool, only: :dev}]')).encode()
    (folder / "mix.exs").write_bytes(manifest)
    (folder / "mix.lock").write_bytes(lock)
    approval = {"schema": 1, "environment": "prod", "lock_sha256": sha256(lock).hexdigest(),
                "manifest_sha256": sha256(manifest).hexdigest(), "public_packages": [], "roots": [], "edges": []}
    identities = {"local_gateway": ("gateway", "ab"), "local_bridge": ("bridge", "bc"),
                  "local_codec": ("public_codec", "cd")}
    for app, version, direct, child in rows:
        name, pair = identities[app]
        approval["public_packages"].append({"app": app, "name": name, "version": version, "outer_sha256": pair * 32})
        if direct == "true":
            approval["roots"].append(app)
        if child:
            approval["edges"].append({"from": app, "to": child})
    db = write(tmp_path / "osv.json", [
        record("Hex", "public_codec"), dict(record("Hex", "extra", "3.0.0"), id="TEST-Extra"),
        dict(record("Hex", "debug_tool", "4.0.0"), id="TEST-Debug"),
    ])
    report = tmp_path / "out"
    argv = [str(folder), "--offline", "--advisories", str(db), "--fail-on", "any", "-o", str(report)]
    return argv, write(tmp_path / "approval.json", approval), report


def test_mix_production_diamond_keeps_both_parents_and_skips_optional_and_dev(scan, offline):
    argv, receipt, out = scan
    assert ci.main([*argv, "--mix-build", str(receipt)]) == 1
    project, = read(out / "summary.json")["projects"]
    assert project["packages"] == ["pkg:hex/bridge@2.1.0", "pkg:hex/gateway@2.0.0", _CODEC]
    assert project["completeness"] == "partial" and project["versions_checked"] == 3
    build = project["mix_build"]
    assert (build["pins"], build["selected"], build["roots"], build["edges"]) == (6, 3, 2, 2)
    finding, = read(out / "findings.json")
    assert finding["purl"] == _CODEC and finding["reachability"]["status"] == "unsupported"
    assert finding["reachability"]["is_reachable"] is None
    path, = finding["dependency_paths"]
    assert path["status"] == "resolved" and path["outer_sha256"] == "cd" * 32
    parent, leaf = path["steps"]
    assert leaf["purl"] == _CODEC and leaf["from"] == parent["to"] and leaf["to"] == path["component_ref"]
    bom = read(out / project["artifacts"] / "sbom.json")
    names = {row["bom-ref"]: row["name"] for row in bom["components"]}
    alternate, = leaf["alternate_parents"]
    assert {names[alternate], names[parent["to"]]} == {"gateway", "bridge"}
    for file in out.rglob("*"):
        if file.is_file():
            contents = file.read_bytes()
            assert all(alias.encode() not in contents for alias in _PROJECTS if alias.startswith("local_"))


def test_mix_without_approval_keeps_lock_only_pins_and_unknown_roots(scan, offline):
    argv, _, out = scan
    assert ci.main(argv) == 1
    rows = read(out / "findings.json")
    assert {row["purl"] for row in rows} == {_CODEC, "pkg:hex/extra@3.0.0", "pkg:hex/debug_tool@4.0.0"}
    for row in rows:
        path, = row["dependency_paths"]
        assert path["status"] == "unknown" and path["steps"] == []


@pytest.mark.parametrize("damage", ["version", "hash", "private", "optional", "parent", "alias", "environment"])
def test_mix_conflicting_approvals_fail_before_findings(scan, damage, offline):
    argv, receipt, out = scan
    build = read(receipt)
    codec, = [pkg for pkg in build["public_packages"] if pkg["app"] == "local_codec"]
    if damage == "version":
        codec["version"] = "1.2.4"
    elif damage == "hash":
        codec["outer_sha256"] = "01" * 32
    elif damage == "private":
        codec.update(app="local_private", outer_sha256="12" * 32)
        build["edges"] = []
        build["roots"].append("local_private")
    elif damage == "optional":
        build["public_packages"].append({"app": "local_extra", "name": "extra", "version": "3.0.0",
                                         "outer_sha256": "ef" * 32})
        build["edges"].append({"from": "local_gateway", "to": "local_extra"})
    elif damage == "parent":
        build["edges"].pop()
    elif damage == "alias":
        build["edges"][0]["to"] = "public_codec"
    else:
        build["environment"] = "dev"
    write(receipt, build)
    assert ci.main([*argv, "--mix-build", str(receipt)]) == 4
    assert read(out / "summary.json")["errors"] and not (out / "findings.json").exists()
