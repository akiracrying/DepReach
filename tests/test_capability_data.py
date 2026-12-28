"""Keep the development catalog aligned with CI discovery and review options."""
from pathlib import Path
import re

import pytest

from scripts import ci, discovery, polyglot
from scripts.capability_data import CAPABILITIES


_ROWS = {row["id"]: row for row in CAPABILITIES}
_INPUTS = {name: row for row in CAPABILITIES for name in row["inputs"]}


def test_catalog_is_complete_for_discoverable_inputs_and_local_guides():
    assert len(_ROWS) == len(CAPABILITIES)
    assert len(_INPUTS) == sum(len(row["inputs"]) for row in CAPABILITIES)
    assert set(polyglot.PROVIDERS) | discovery.PYTHON | discovery.NPM <= _INPUTS.keys()
    assert not ({"go.sum", "bun.lockb", "package.json", "Gemfile"} & _INPUTS.keys())
    for pattern, entry in _INPUTS.items():
        name = pattern.replace("*", "example")
        if entry["id"] == "github-actions":
            from scripts.actions_scan import manifest
            assert manifest(Path(name)) and not discovery._reader(name)
        else:
            assert discovery._reader(name), pattern
    root = Path(__file__).resolve().parents[1]
    for row in CAPABILITIES:
        assert re.fullmatch(r"[a-z0-9-]+", row["id"])
        assert all(row[field] for field in ("ecosystem", "inputs", "paths", "limits", "runtime"))
        assert row["guide"].startswith("docs/") and (root / row["guide"]).is_file()


def test_review_flags_refer_to_live_ci_options(capsys):
    with pytest.raises(SystemExit) as exc:
        ci.main(["--help"])
    assert exc.value.code == 0
    flags = set(re.findall(r"--[a-z][a-z-]+", capsys.readouterr().out))
    assert _ROWS["php"]["repair"]
    assert _ROWS["ruby"]["repair"]
    assert "Dart-only" in _ROWS["pub"]["repair"]
    assert "offline Yarn" in _ROWS["yarn"]["repair"]
    assert {"--gem-ruby", "--gem-releases", "--gem-archives"} <= flags
    assert {"--github-actions", "--actions-releases"} <= flags
    assert {"--composer-php", "--composer-phar", "--composer-releases", "--composer-archives"} <= flags
    assert {row["id"] for row in CAPABILITIES if row["calls"]} == {
        "python", "npm", "go", "jvm", "dotnet", "rust", "php", "ruby", "gradle", "pub", "swift", "rebar",
        "hex", "gleam", "deno", "luarocks", "renv", "julia", "cabal", "opam", "conan", "vcpkg",
    }
    for key, row in _ROWS.items():
        assert isinstance(row["review_flags"], list)
        assert set(row["review_flags"]) <= flags
        assert bool(row["review_flags"]) == bool(row["calls"])
        if row["calls"]:
            adapter = {"gradle": "jvm", "pub": "dart", "rebar": "erlang", "hex": "elixir", "renv": "r", "luarocks": "lua",
                       "conan": "cpp", "vcpkg": "cpp", "cabal": "haskell", "opam": "ocaml"}.get(key, key)
            assert f"--{adapter}-reviewed-targets" in row["review_flags"]
        else:
            assert row["extra"] is None
    assert set(_ROWS["rust"]["review_flags"]) == {
        "--cargo-metadata", "--cargo-build", "--rust-reviewed-targets", "--rust-sources",
    }


@pytest.mark.parametrize("export,declaration", [
    ("go-deps.json", "go.mod"),
    ("maven-deps.json", "pom.xml"),
    ("project.assets.json", "packages.lock.json"),
])
def test_build_export_is_not_an_editable_declaration(export, declaration):
    assert _INPUTS[export]["calls"] and _INPUTS[export]["repair"] is None
    assert _INPUTS[declaration]["repair"] and _INPUTS[declaration]["calls"] is None


def test_related_locks_do_not_inherit_the_wrong_adapter():
    assert set(_INPUTS["gradle.lockfile"]["review_flags"]) == {
        "--gradle-graph", "--gradle-build", "--jvm-jars", "--jvm-reviewed-targets",
    }
    assert set(_INPUTS["pubspec.lock"]["review_flags"]) == {
        "--pub-deps", "--pub-build", "--dart-calls", "--dart-sources", "--dart-reviewed-targets",
    }
    assert set(_INPUTS["Package.resolved"]["review_flags"]) == {
        "--swift-deps", "--swift-build", "--swift-sil", "--swift-reviewed-targets",
    }
    assert _INPUTS["rebar.lock"] is not _INPUTS["mix.lock"]
    assert "--mix-build" in _INPUTS["mix.lock"]["runtime"]
    assert set(_INPUTS["mix.lock"]["review_flags"]) == {
        "--mix-build", "--elixir-beams", "--elixir-reviewed-targets",
    }
    assert set(_INPUTS["rebar.lock"]["review_flags"]) == {
        "--rebar-build", "--erlang-beams", "--erlang-reviewed-targets",
    }
    assert "--rebar-build" in _INPUTS["rebar.lock"]["runtime"]
    assert "--renv-build" in _INPUTS["renv.lock"]["runtime"]
    assert set(_INPUTS["renv.lock"]["review_flags"]) == {
        "--renv-build", "--r-sources", "--r-calls", "--r-reviewed-targets",
    }
    assert "--julia-build" in _INPUTS["Manifest.toml"]["runtime"]
    gleam = _INPUTS["manifest.toml"]
    assert gleam["id"] == "gleam" and "--gleam-build" in gleam["runtime"]
    assert "main/0" in gleam["calls"] and gleam["repair"] is None
    assert set(gleam["review_flags"]) == {"--gleam-build", "--gleam-beams", "--gleam-reviewed-targets"}
    assert "--cabal-build" in _INPUTS["cabal-plan.json"]["runtime"]
    assert _INPUTS["cabal-plan.json"]["review_flags"] == [
        "--cabal-build", "--haskell-calls", "--haskell-reviewed-targets",
    ]
    wp = _INPUTS["wordpress-inventory.json"]
    assert wp["id"] == "wordpress" and "--wordpress-build" in wp["runtime"]
    assert wp["calls"] is wp["repair"] is None
    assert "--apk-build" in _INPUTS["apk-installed"]["runtime"]
    assert _INPUTS["apk-installed"]["id"] == "apk" and not _ROWS["apk"]["calls"]
    assert _ROWS["apk"]["repair"] is None
    assert "--dpkg-build" in _INPUTS["dpkg-status"]["runtime"]
    assert _INPUTS["dpkg-status"]["id"] == "dpkg" and not _ROWS["dpkg"]["calls"]
    assert _ROWS["dpkg"]["repair"] is None
    assert "--opam-build" in _INPUTS["opam-switch.export"]["runtime"]
    assert "--deno-build" in _INPUTS["deno.lock"]["runtime"]
    assert _INPUTS["deno.lock"]["id"] == "deno"
    deno = _INPUTS["deno.lock"]
    assert "ESM" in deno["calls"] and deno["extra"] == "node" and deno["repair"] is None
    assert deno["review_flags"] == ["--deno-build", "--deno-sources", "--deno-reviewed-targets"]
    entry = _INPUTS["purl-inventory.json"]
    assert entry["id"] == "purl" and "--purl-advisories" in entry["runtime"]
    assert entry["calls"] is entry["repair"] is None
    pod = _INPUTS["Podfile.lock"]
    assert pod["id"] == "cocoapods" and "--cocoapods-build" in pod["runtime"]
    assert pod["calls"] is pod["repair"] is None
    carton = _INPUTS["cpanfile.snapshot"]
    assert carton["id"] == "carton" and "--carton-build" in carton["runtime"]
    assert carton["calls"] is carton["repair"] is None
    shards = _INPUTS["shard.lock"]
    assert shards["id"] == "shards" and "--shards-build" in shards["runtime"]
    assert shards["calls"] is shards["repair"] is None
    zig = _INPUTS["build.zig.zon"]
    assert zig["id"] == "zig" and "--zig-build" in zig["runtime"] and "--zig-archives" in zig["runtime"]
    assert zig["calls"] is zig["repair"] is None
    rocks = _INPUTS["luarocks.lock"]
    assert rocks["id"] == "luarocks" and "--luarocks-build" in rocks["runtime"]
    assert rocks["calls"] and rocks["repair"] is None
    assert rocks["review_flags"] == ["--luarocks-build", "--purl-advisories", "--lua-sources", "--lua-reviewed-targets"]
    assert _INPUTS["opam-switch.export"]["review_flags"] == [
        "--opam-build", "--ocaml-calls", "--ocaml-reviewed-targets",
    ]
    assert _INPUTS["vcpkg.json"] is not _INPUTS["conan.lock"]
    assert "--vcpkg-status" in _INPUTS["vcpkg.json"]["runtime"]
    for name in ("bun.lock", "poetry.lock", "Pipfile.lock",
                 "packages.config", "sbom.json"):
        assert _INPUTS[name]["calls"] is None and _INPUTS[name]["repair"] is None
    for name in ("uv.lock", "pnpm-lock.yaml", "yarn.lock"):
        assert _INPUTS[name]["repair"] and _INPUTS[name]["calls"] is None
    assert _INPUTS["npm-shrinkwrap.json"] is _INPUTS["package-lock.json"]
    assert "JavaScript" in _ROWS["npm"]["calls"] and "TypeScript" in _ROWS["npm"]["limits"]
    for profile in ("jvm", "gradle"):
        assert all(language in _ROWS[profile]["calls"] for language in ("Groovy", "Clojure"))
