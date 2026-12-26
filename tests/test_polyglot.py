"""Offline, authored lockfiles. No dependency manager, VDB or network is required."""
import hashlib
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from packageurl import PackageURL

from scripts import polyglot
from scripts.polyglot import read_lock, supports_lock


REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def read(tmp_path, name, data, **options):
    path = tmp_path / name
    raw = (data if isinstance(data, str) else json.dumps(data)).encode("utf-8")
    path.write_bytes(raw)
    bom = read_lock(path, **options)
    meta = bom["depreach"]
    assert meta["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert meta["installed_tree_verified"] is meta["source_artifacts_verified"] is False
    assert meta["completeness"] == ("partial" if bom["components"] else "unknown")
    assert meta["reasons"]
    assert bom["specVersion"] == "1.5" and bom["bomFormat"] == "CycloneDX"
    refs = {bom["metadata"]["component"]["bom-ref"]}
    for row in bom["components"]:
        assert row["bom-ref"] not in refs
        refs.add(row["bom-ref"])
        package = PackageURL.from_string(row["purl"])
        assert package.version == row["version"] and package.name == row["name"]
    for row in bom["dependencies"]:
        assert row["ref"] in refs and refs.issuperset(row["dependsOn"])
    return bom


def purls(bom):
    return [row["purl"] for row in bom["components"]]


def edges(bom):
    indexes = {bom["metadata"]["component"]["bom-ref"]: "root"}
    indexes.update({row["bom-ref"]: i for i, row in enumerate(bom["components"])})
    return {(indexes[row["ref"]], indexes[child]) for row in bom["dependencies"] for child in row["dependsOn"]}


def test_filenames(tmp_path):
    for name in (*polyglot.PROVIDERS, "library.cdx.json", "release.cyclonedx.json"):
        assert supports_lock(tmp_path / name)
    for name in ("go.sum", "Gemfile", "pom.xml", "composer.json", "random.json", "backup.cdx.json.bak"):
        assert not supports_lock(name)
        with pytest.raises(ValueError, match="Unsupported"):
            read_lock(tmp_path / name)


def test_cargo_multiple_versions_require_explicit_disambiguation(tmp_path):
    bom = read(tmp_path, "Cargo.lock", f"""
version = 4
[[package]]
name = "app"
version = "1.0.0"
dependencies = ["http", "codec 1.0.0 ({REGISTRY})", "missing"]
[[package]]
name = "http"
version = "0.2.0"
source = "{REGISTRY}"
dependencies = ["codec 2.0.0"]
[[package]]
name = "codec"
version = "1.0.0"
source = "{REGISTRY}"
[[package]]
name = "codec"
version = "2.0.0"
source = "{REGISTRY}"
dependencies = ["codec"]
""")
    assert bom["depreach"]["provider"] == "cargo"
    assert purls(bom) == ["pkg:cargo/http@0.2.0", "pkg:cargo/codec@1.0.0", "pkg:cargo/codec@2.0.0"]
    assert edges(bom) == {("root", 0), ("root", 1), (0, 2)}
    assert {"missing_dependency", "ambiguous_dependency"}.issubset(bom["depreach"]["reasons"])


def test_cargo_workspace_and_git_are_not_crates_io(tmp_path):
    bom = read(tmp_path, "Cargo.lock", f"""
version = 3
package = [
  {{name = "lib", version = "1.2.3", source = "{REGISTRY}", dependencies = ["other"]}},
  {{name = "other", version = "1.0.0", source = "git+https://secret.invalid/lib"}},
  {{name = "app", version = "1.0.0", dependencies = ["lib"]}},
  {{name = "workspace", version = "1.0.0"}}
]
""")
    assert purls(bom) == ["pkg:cargo/lib@1.2.3"]
    assert "secret" not in json.dumps(bom)
    assert not edges(bom)
    assert {"unmodeled_dependency", "cargo_root_unknown"}.issubset(bom["depreach"]["reasons"])


@pytest.mark.parametrize("include_dev", [True, False])
def test_composer_scope_and_virtual_packages(tmp_path, include_dev):
    data = {"packages": [
        {"name": "vendor/app", "version": "v1.0.0",
         "require": {"php": "^8.2", "vendor/lib": "^2", "virtual/provider": "*"}},
        {"name": "vendor/lib", "version": "2.4.0"},
        {"name": "vendor/dev", "version": "dev-main"}],
        "packages-dev": [{"name": "vendor/test", "version": "2.0.0"}]}
    bom = read(tmp_path, "composer.lock", data, include_dev=include_dev)
    assert purls(bom) == (["pkg:composer/vendor/app@1.0.0", "pkg:composer/vendor/lib@2.4.0"]
                          + (["pkg:composer/vendor/test@2.0.0"] if include_dev else []))
    assert edges(bom) == {(0, 1)}
    assert {"missing_dependency", "composer_unpinned_version",
            "composer_platform_requirement_unmodeled"}.issubset(bom["depreach"]["reasons"])
    if include_dev:
        assert {"name": "depreach:scope", "value": "dev"} in bom["components"][2]["properties"]


def test_nuget_framework_graphs_do_not_cross(tmp_path):
    parent = {"type": "Direct", "requested": "[1.0.0,)", "resolved": "1.1.0",
              "dependencies": {"child": "2.0.0"}}
    data = {"version": 2, "dependencies": {
        "net8.0": {"Parent": parent, "Child": {"type": "Transitive", "resolved": "2.0.0"}},
        "net9.0": {"Parent": parent, "Child": {"type": "CentralTransitive", "resolved": "2.1.0"}},
        "net10.0": {"Parent": parent, "Local": {"type": "Project"}}}}
    bom = read(tmp_path, "packages.lock.json", data)
    assert purls(bom) == ["pkg:nuget/Parent@1.1.0", "pkg:nuget/Child@2.0.0", "pkg:nuget/Parent@1.1.0",
                          "pkg:nuget/Child@2.1.0", "pkg:nuget/Parent@1.1.0"]
    assert edges(bom) == {("root", 0), ("root", 2), ("root", 4), (0, 1), (2, 3)}
    assert {"missing_dependency", "nuget_unmodeled_project_or_package_type"}.issubset(bom["depreach"]["reasons"])
    assert {"name": "depreach:framework", "value": "net9.0"} in bom["components"][2]["properties"]


def test_go_require_only_no_installed_claim_or_local_replacement(tmp_path):
    (tmp_path / "go.sum").write_text("stale.example.org/lib v0.2.0 h1:fake\n")
    bom = read(tmp_path, "go.mod", """
module example.org/app
go 1.21
require example.org/mod v1.0.0
require (
    github.com/org/lib v0.0.0-20250101000000-123456abcdef // indirect
    example.org/old v2.0.0
    example.org/blocked v0.9.9
    example.org/fork v1.2.3
    example.org/branch latest
)
replace (
    example.org/old => ../private
    example.org/fork v1.2.3 => example.net/different v1.0.0
)
exclude example.org/blocked v0.9.9
""")
    assert purls(bom) == ["pkg:golang/example.org/mod@v1.0.0",
                          "pkg:golang/github.com/org/lib@v0.0.0-20250101000000-123456abcdef"]
    assert "private" not in json.dumps(bom)
    assert edges(bom) == {("root", 0)}
    assert bom["depreach"]["evidence"] == "declaration"
    assert {"go_indirect_paths_unknown", "go_exclusions_unresolved", "go_replacements_unresolved",
            "go_requirement_unmodeled"}.issubset(bom["depreach"]["reasons"])


def test_gradle_flat_list_is_not_a_direct_graph(tmp_path):
    bom = read(tmp_path, "gradle.lockfile", """# generated
org.demo:lib:1.0.0=compileClasspath,runtimeClasspath
org.demo:lib:1.1.0=testCompileClasspath
org.demo:unknown:1.+=runtimeClasspath
empty=annotationProcessor
""", include_dev=False)
    assert purls(bom) == ["pkg:maven/org.demo/lib@1.0.0", "pkg:maven/org.demo/lib@1.1.0"]
    assert not edges(bom)
    assert {"gradle_version_unmodeled", "dev_scope_not_distinguishable"}.issubset(bom["depreach"]["reasons"])


@pytest.mark.parametrize("line", [
    "empty=runtimeClasspath", "empty=compile,compile", "empty=compile,", "empty=\nempty=compile",
    "empty=setting=other",
])
def test_gradle_empty_configurations_must_be_disjoint_and_unique(tmp_path, line):
    module = "org.demo:lib:1.0=runtimeClasspath"
    for data in (f"{module}\n{line}", f"{line}\n{module}"):
        with pytest.raises(ValueError):
            read(tmp_path, "gradle.lockfile", data)
    assert purls(read(tmp_path, "gradle.lockfile", module + "\nempty=")) == ["pkg:maven/org.demo/lib@1.0"]


def test_bundler_explicit_edges_and_platform_ambiguity(tmp_path):
    bom = read(tmp_path, "Gemfile.lock", """GIT
  remote: https://secret.invalid/src
  specs:
    private (1.0)

GEM
  remote: https://rubygems.org/
  specs:
    web (2.0.0)
      util (>= 1.1)
      native
    util (1.2.1)
    native (1.0.0)
    native (1.0.0-x86_64-linux)

PLATFORMS
  ruby
  x86_64-linux

DEPENDENCIES
  web (~> 2.0)
  private!

BUNDLED WITH
   2.5.0
""")
    assert purls(bom) == ["pkg:gem/web@2.0.0", "pkg:gem/util@1.2.1", "pkg:gem/native@1.0.0"]
    assert "secret" not in json.dumps(bom)
    assert edges(bom) == {("root", 0), (0, 1)}
    assert {"bundler_non_registry_source", "ambiguous_dependency", "bundler_multiple_platforms",
            "bundler_platform_or_version_unmodeled"}.issubset(bom["depreach"]["reasons"])


def cdx(*components):
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "app", "bom-ref": "app"}},
            "components": list(components)}


def test_nested_cdx_preserves_instances_without_copying_foreign_metadata(tmp_path):
    data = cdx({"name": "lib", "version": "1.2.3", "purl": "pkg:npm/%40org/lib@1.2.3",
                "bom-ref": "a", "properties": [{"name": "token", "value": "secret"}],
                "components": [{"name": "@org/lib", "version": "1.2.3",
                                "purl": "pkg:npm/%40org/lib", "bom-ref": "b"}]},
               {"name": "Foo_Bar", "purl": "pkg:pypi/foo-bar@1.1", "bom-ref": "child"},
               {"name": "unknown", "bom-ref": "unknown"},
               {"name": "tool", "purl": "pkg:gem/tool@2.0.0?download_url=https://secret.invalid/x"})
    data["dependencies"] = [{"ref": "app", "dependsOn": ["a"]},
                            {"ref": "b", "dependsOn": ["child", "unknown", "absent"]}]
    bom = read(tmp_path, "image.cdx.json", data)
    assert purls(bom) == ["pkg:npm/%40org/lib@1.2.3", "pkg:pypi/foo-bar@1.1", "pkg:npm/%40org/lib@1.2.3"]
    assert "secret" not in json.dumps(bom)
    assert edges(bom) == {("root", 0), (2, 1)}
    assert {"unmodeled_dependency", "missing_dependency", "sbom_component_identity_unmodeled",
            "sbom_dependency_graph_incomplete"}.issubset(bom["depreach"]["reasons"])
    assert bom == read_lock(tmp_path / "image.cdx.json")


def test_empty_or_unidentified_inventory_is_unknown(tmp_path):
    for name, data in [("bom.json", cdx({"purl": "pkg:gem/lib"}, {"purl": "pkg:npm/foo@%5E1.0.0"},
                                       {"purl": "pkg:npm/foo@1.x"}, {"purl": "pkg:cargo/foo@1"},
                                       {"purl": "pkg:composer/vendor/package@dev-main"})),
                       ("Gemfile.lock", "GEM\n  remote: https://private.invalid/\n  remote: https://rubygems.org/\n"
                                        "  specs:\n    lib (1.0)\nDEPENDENCIES\n  lib"),
                       ("go.mod", "module example.org/app\n"),
                       ("composer.lock", {"packages": []})]:
        bom = read(tmp_path, name, data)
        assert not bom["components"] and not bom["dependencies"]
        assert bom["depreach"]["completeness"] == "unknown"
        assert "no_versioned_components" in bom["depreach"]["reasons"]


@pytest.mark.parametrize(("filename", "data"), [
    ("Cargo.lock", "version = 1\npackage = []"),
    ("Cargo.lock", 'version = 4\npackage = [{name="lib",version="*"}]'),
    ("go.mod", "module example.org/main\nrequire (\nexample.org/a v1.2.3"),
    ("go.mod", "module app\nrequire example.org/a v1.2.3\nrequire example.org/a v2.0.0"),
    ("go.mod", 'module app\nrequire example.org/a v1.2.3\nreplace "example.org/a" => ../local'),
    ("Gemfile.lock", "GEM\n"),
    ("gradle.lockfile", "org.demo:lib:1.0=compile\norg.demo:lib:2.0=compile\n"),
    ("composer.lock", '{"packages": [], "packages": []}'),
    ("composer.lock", '{"packages": [], "metadata": NaN}'),
    ("composer.lock", {"packages": [{"name": "one/two", "version": "1.0"},
                                    {"name": "one/two", "version": "2.0"}]}),
    ("packages.lock.json", {"version": 1, "dependencies": {
        "net8.0": {"Lib": {"type": "Direct", "requested": "[2.0,)"}}}}),
    ("packages.lock.json", {"version": 1, "dependencies": {
        "net8.0": {"Lib": {"type": "Direct", "resolved": "2.0"},
                   "lib": {"type": "Transitive", "resolved": "1.0"}}}}),
    ("bom.json", {"bomFormat": "SPDX"}),
    ("bom.json", cdx({"bom-ref": "app", "purl": "pkg:cargo/foo@1.0.0"})),
    ("sbom.json", cdx({"bom-ref": "a"}, {"bom-ref": "a"})),
    ("sbom.json", cdx({"purl": "pkg:gem/lib@1.2", "version": "3.4"})),
    ("sbom.json", cdx({"purl": "pkg:gem/lib@1.2", "name": "different"})),
    ("sbom.json", cdx({"purl": "pkg:gem/lib@1.2", "components": {}})),
])
def test_malformed_or_conflicting_input_raises(tmp_path, filename, data):
    with pytest.raises(ValueError):
        read(tmp_path, filename, data)


@pytest.mark.parametrize("linked", ["file", "parent"])
def test_linked_inputs_rejected_before_opening(tmp_path, monkeypatch, linked):
    path = tmp_path / "go.mod"
    original = Path.lstat

    def linked_stat(entry):
        if entry == (path if linked == "file" else tmp_path):
            return SimpleNamespace(st_mode=stat.S_IFLNK, st_size=0)
        return original(entry)

    monkeypatch.setattr(Path, "lstat", linked_stat)
    with pytest.raises(ValueError, match="linked"):
        read_lock(path)


def test_input_size_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(polyglot, "_LIMIT", 15)
    with pytest.raises(ValueError, match="16 MiB"):
        read(tmp_path, "go.mod", "module example.org/app")
