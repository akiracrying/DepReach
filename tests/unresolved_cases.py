"""Reproduce unknown call reviews using only the offline CI adapter fixtures."""
from functools import partial
from importlib.util import find_spec
from pathlib import Path

import pytest

from scripts import ci
from tests import test_ci_dotnet_calls as dotnet
from tests import test_ci_go_calls as go
from tests import test_ci_python_review as python
from tests import test_jvm_gradle as gradle
from tests.gleam_calls_example import prepare as gleam
from tests.haskell_fixtures import prepare as haskell
from tests.ocaml_fixtures import prepare as ocaml
from tests.test_ci import read, write
from tests.test_ci_cpp_calls import _prepare as cpp
from tests.test_ci_dart_calls import _prepare as dart
from tests.test_ci_elixir_calls import _prepare as elixir
from tests.test_ci_erlang_calls import _prepare as erlang
from tests.test_ci_julia_calls import _prepare as julia
from tests.test_ci_r_calls import _prepare as cran
from tests.test_ci_resolved_exports import _jar, _MAVEN
from tests.test_ci_swift_calls import _prepare as swift
from tests.test_fleet import offline
from tests.test_r_bioc_calls import _prepare as bioconductor


def _python(root, patch):
    source = python.project.__wrapped__(root, patch)
    (source / "app.py").write_bytes(b"from outer.api import forward\n\ndef main():\n    return 0\n")
    return python._args(source, root / "report")


def _node(root, patch, *, typed=False):
    from tests import test_ci_typescript as ts

    source = ts.project.__wrapped__(root, patch)
    if typed:
        (source / "main.cts").write_text(ts._REQUIRE + "\n" + ts._FORWARD, encoding="utf-8")
        return [*ts._args(source), *ts._PROFILE]
    # Keep a valid reviewed target but no matching approved archive.
    archive, = (root / "trusted-cache").glob("*.tgz")
    archive.rename(archive.with_suffix(".missing"))
    return ts._args(source, "main.cjs")


def _go(root):
    records, calls, review = go._fixture()
    calls["functions"][0].update(calls=[], gaps=["interface_dispatch"])
    return [*go._save(root, records, calls, review), "--fail-on", "any", "--require-complete"]


def _dotnet(root):
    assets, il, review = dotnet._fixture()
    il["assemblies"][0]["methods"][0].update(calls=[], gaps=["indirect_call"])
    return [*dotnet._prepare(root, assets, il, review), "--fail-on", "any", "--require-complete"]


def _maven(root):
    # Reuse the authored JAR bytes but bind the classpath to a Maven tree.
    args = gradle._prepare(root, mode="unresolved")
    source = root / "maven"
    gateway = _jar("gateway", "2.0.0", _jar("codec", "1.2.3", scope="runtime"))
    export = write(source / _MAVEN, _jar("app", "1.0.0", gateway, scope=""))
    catalog = Path(args[args.index("--jvm-reviewed-targets") + 1])
    review = read(catalog)
    del review["gradle_build_sha256"]
    review.update(schema_version=1, input_sha256=gradle._digest(export))
    write(catalog, review)
    return [str(source), *args[1:args.index("--gradle-graph")], *args[args.index("--jvm-jars"):]]


def _builders():
    cases = {
        "go": _go, "jvm": _maven, "gradle": partial(gradle._prepare, mode="unresolved"),
        "dotnet": _dotnet, "pub": partial(dart, mode="unresolved"), "swift": partial(swift, mode="unresolved"),
        "rebar": partial(erlang, mode="dynamic"), "hex": partial(elixir, case="dynamic"),
        "gleam": partial(gleam, case="shortcut"), "renv": partial(cran, mode="lazy"),
        "bioconductor": partial(bioconductor, mode="dispatch"), "julia": partial(julia, case="typed"),
        "cabal": partial(haskell, case="higher"), "opam": partial(ocaml, case="higher"),
        "conan": partial(cpp, case="indirect"), "vcpkg": partial(cpp, provider="vcpkg", case="skipped_parent"),
    }
    if find_spec("tree_sitter_rust"):
        from tests.test_ci_rust_calls import _args
        cases["rust"] = partial(_args, body=b"macro_rules! run { () => { legacy_codec::decode() }; }\n"
                                            b"pub fn call() { run!(); }")
    if find_spec("tree_sitter_php"):
        from tests.test_ci_php_calls import _prepare
        cases["php"] = partial(_prepare, body="include $location;")
    if find_spec("tree_sitter_ruby"):
        from tests.test_ci_ruby_calls import _args as ruby
        cases["ruby"] = partial(ruby, body="Codec.send(:decode)")
    return cases


def _deno(root):
    from tests.deno_calls_example import build
    return [*build(root, mode="dynamic").args, "--fail-on", "any", "-o", str(root / "out")]


def make_runs(root):
    """Return original CI report folders keyed by profile, including installed optional grammars."""
    root.mkdir(exist_ok=True, parents=True)
    runs = {}
    with pytest.MonkeyPatch.context() as patch:
        offline.__wrapped__(patch)
        builders = {"python": partial(_python, patch=patch)}
        if find_spec("tree_sitter_javascript"):
            builders["npm"] = partial(_node, patch=patch)
            if find_spec("tree_sitter_typescript"):
                builders["typescript"] = partial(_node, patch=patch, typed=True)
                builders["deno"] = _deno
        builders.update(_builders())
        for profile, prepare in builders.items():
            folder = root / profile
            folder.mkdir()
            args = prepare(folder)
            assert "--offline" in args
            code = ci.main(args)
            run = Path(args[args.index("-o") + 1])
            assert code in (0, 1, 3) and read(run / "summary.json")["exit_code"] == code, profile
            runs[profile] = run
    return runs
