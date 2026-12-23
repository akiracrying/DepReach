"""Independent read-only lockfiles alongside a checked application."""
import json
import os
import stat
from pathlib import Path

import pytest

from scripts.ci_components import detect_components, select_components
from tests.test_ci_profile import _file, _python, forbid_side_effects


_CARGO = """version = 4
[[package]]
name = "app"
version = "1.0.0"
dependencies = ["demo"]
[[package]]
name = "demo"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
_BUNDLER = """GEM
  remote: https://rubygems.org/
  specs:
    demo (1.2.3)

PLATFORMS
  ruby

DEPENDENCIES
  demo
"""
_COMPOSER = {"packages": [{"name": "example/demo", "version": "1.2.3"}], "packages-dev": []}
_NUGET = {"version": 1, "dependencies": {"net8.0": {"Demo": {"type": "Direct", "resolved": "1.2.3"}}}}
_LOCKS = {
    "services/rust": ("Cargo.lock", _CARGO),
    "services/php": ("composer.lock", json.dumps(_COMPOSER)),
    "services/ruby": ("Gemfile.lock", _BUNDLER),
    "services/net": ("packages.lock.json", json.dumps(_NUGET)),
}
_COMPANIONS = {
    "services/rust/Cargo.toml": '[package]\nname = "app"\nversion = "1.0.0"\n[dependencies]\ndemo = "1.2.3"\n',
    "services/php/composer.json": '{"require":{"example/demo":"1.2.3"}}',
    "services/ruby/Gemfile": 'source "https://rubygems.org"\ngem "demo", "1.2.3"\n',
    "services/net/Demo.csproj": '<Project><ItemGroup><PackageReference Include="Demo" Version="1.2.3"/>'
                                '</ItemGroup></Project>',
}


def services(root, *, companions=True):
    """Create just the four scan services and return their expected scan map."""
    for service, (lock, data) in _LOCKS.items():
        _file(root / service, lock, data)
    if companions:
        for path, data in _COMPANIONS.items():
            _file(root, path, data)
    return {service: lock for service, (lock, _) in _LOCKS.items()}


@pytest.mark.parametrize("companions", [True, False])
def test_scans_require_an_independent_draft_profile(tmp_path, companions):
    scans = services(tmp_path, companions=companions)
    assert select_components(tmp_path) == ({}, {}, "unsupported_project")
    _python(tmp_path / "services/api")
    draft = {"services/api": "unittest"}
    assert select_components(tmp_path) == (draft, scans, "mixed_component_profiles")
    assert detect_components(tmp_path) == (draft, "mixed_component_profiles")


def test_transitive_registry_dependencies_and_explicit_cargo_versions(tmp_path):
    _python(tmp_path / "api")
    scans = services(tmp_path, companions=False)
    cargo = _CARGO.replace('["demo"]', '["demo 1.2.3", "demo 2.0.0"]')
    cargo += 'dependencies = ["demo 2.0.0"]\n' + _CARGO[_CARGO.rindex("[[package]]"):].replace("1.2.3", "2.0.0")
    _file(tmp_path, "services/rust/Cargo.lock", cargo)
    _file(tmp_path, "services/php/composer.lock", json.dumps({"packages": [
        {"name": "example/demo", "version": "1.2.3", "require": {"php": "^8.2", "example/dep": "1"}},
        {"name": "example/dep", "version": "1.0.0"}]}))
    _file(tmp_path, "services/ruby/Gemfile.lock",
          _BUNDLER.replace("    demo (1.2.3)", "    demo (1.2.3)\n      dep (>= 1)\n    dep (1.0.0)"))
    _file(tmp_path, "services/net/packages.lock.json", json.dumps({"version": 2, "dependencies": {"net8.0": {
        "Demo": {"type": "Direct", "resolved": "1.2.3", "dependencies": {"Dep": "[1.0.0, )"}},
        "dep": {"type": "Transitive", "resolved": "1.0.0"}}}}))
    assert select_components(tmp_path) == ({"api": "unittest"}, scans, "mixed_component_profiles")


@pytest.mark.parametrize("filename,body", [
    ("Cargo.lock", "invalid"),
    ("Cargo.lock", _CARGO.replace('["demo"]', '["absent"]')),
    ("Cargo.lock", _CARGO.replace('["demo"]', '[]')),
    ("Cargo.lock", _CARGO.replace('name = "app"', 'name = "app"\nsource = "sparse+https://index.crates.io/"')),
    ("Cargo.lock", _CARGO.replace("github.com", "private.invalid")),
    ("Cargo.lock", _CARGO + '[[package]]\nname = "other"\nversion = "1.0.0"\n'),
    ("composer.lock", '{"packages":[]}'),
    ("composer.lock", json.dumps({"packages": [{"name": "example/demo", "version": "dev-main"}]})),
    ("composer.lock", json.dumps({"packages": [
        {"name": "example/demo", "version": "1.2.3", "require": {"example/missing": "*"}}]})),
    ("Gemfile.lock", _BUNDLER.replace("rubygems.org", "private.invalid")),
    ("Gemfile.lock", _BUNDLER.replace("  demo\n", "")),
    ("Gemfile.lock", _BUNDLER.replace("  demo\n", "  demo\n  missing\n")),
    ("Gemfile.lock", _BUNDLER + "\nPATH\n  remote: ../api\n"),
    ("packages.lock.json", json.dumps(_NUGET).replace("Direct", "Transitive")),
    ("packages.lock.json", json.dumps({"version": 1, "dependencies": {"net8.0": {
        "Demo": {"type": "Direct", "resolved": "1.2.3", "dependencies": {"missing": "1.0.0"}}}}})),
    ("packages.lock.json", json.dumps({"version": 1, "dependencies": {"net8.0": {
        "Demo": {"type": "Direct", "resolved": "1.2.3"}, "Sibling": {"type": "Project"}}}})),
])
def test_uncertain_sources_or_graph_gaps_cancel_drafts(tmp_path, filename, body):
    _python(tmp_path / "api")
    _file(tmp_path / "service", filename, body)
    assert select_components(tmp_path) == ({}, {}, "unsupported_component")


@pytest.mark.parametrize("extra", [
    '[workspace]\nmembers = ["../api"]', 'package.workspace = ".."', 'package.version.workspace = true',
    'dependencies.demo.workspace = true', '[patch.crates-io]\ndemo = { path = "../api" }',
    '[target.wasm32-linux.dependencies]\ndemo = { registry = "private", version = "1" }',
    '[build-dependencies]\ndemo = { path = "../api" }',
    '[replace]\n"demo:1.2.3" = { path = "../api" }', '[invalid',
])
def test_rooted_lock_does_not_override_cargo_workspace_or_patch(tmp_path, extra):
    _python(tmp_path / "api")
    _file(tmp_path, "service/Cargo.lock", _CARGO)
    _file(tmp_path, "service/Cargo.toml", 'package.name = "app"\n' + extra)
    assert select_components(tmp_path) == ({}, {}, "unsupported_component")


@pytest.mark.parametrize("ext", [".csproj", ".fsproj", ".vbproj"])
def test_one_dotnet_companion_per_service_is_opaque(tmp_path, monkeypatch, ext):
    _python(tmp_path / "api")
    first = _file(tmp_path, "first/Example.App" + ext, "opaque")
    second = _file(tmp_path, "second/Example.App" + ext, "opaque")
    for folder in ("first", "second"):
        _file(tmp_path / folder, "packages.lock.json", json.dumps(_NUGET))
    original = Path.open

    def checked(path, *args, **kwargs):
        assert path not in (first, second)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", checked)
    assert select_components(tmp_path)[1] == {"first": "packages.lock.json", "second": "packages.lock.json"}
    _file(tmp_path, "first/Also.csproj", "opaque")
    assert select_components(tmp_path) == ({}, {}, "unsupported_project")


@pytest.mark.parametrize("extra", [
    "services/net/Project..App.fsproj", "services/net/Two Words.csproj", "services/net/Example.CSPROJ",
    "services/net/sub/App.csproj", "services/ruby/Demo.csproj", "services/php/gemfile",
    "services/net/Cargo.toml", "services/api/nested/Gemfile.lock", "services/ruby/Cargo.lock",
    "services/rust/COMPOSER.JSON", "services/.cargo/config.toml", ".bundle/config",
    "NuGet.Config", "services/Directory.Packages.props", "Directory.Build.targets",
])
def test_unsupported_sidecar_nested_project_or_shared_config(tmp_path, extra):
    _python(tmp_path / "services/api")
    services(tmp_path, companions=False)
    _file(tmp_path, extra, "opaque")
    assert select_components(tmp_path)[:2] == ({}, {})


@pytest.mark.parametrize("filename", list(_COMPANIONS) + ["services/rust/Cargo.lock"])
@pytest.mark.parametrize("link", ["symlink", "hardlink"])
def test_linked_inputs_cancel_every_draft(tmp_path, monkeypatch, filename, link):
    _python(tmp_path / "api")
    services(tmp_path)
    original = Path.lstat

    def linked(path):
        info = original(path)
        if path != tmp_path / filename:
            return info
        fields = list(info)
        if link == "symlink":
            fields[stat.ST_MODE] = stat.S_IFLNK
        else:
            fields[stat.ST_NLINK] = 2
        return os.stat_result(fields)

    monkeypatch.setattr(Path, "lstat", linked)
    assert select_components(tmp_path)[:2] == ({}, {})
