"""First-party TypeScript under the explicit Node 24 stripping profile."""
import hashlib
import json

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from scripts.node_imports import audit_node_imports
from scripts.node_resolution import NodeResolver
from tests.test_node_entrypoints import names
from tests.test_node_imports import records
from tests.test_node_resolution import Fixture, write


_PROFILE = "node24-strip"


def _audit(fixture, entry, *, profile=_PROFILE, run="out"):
    inv = {"root": str(fixture.root), "project_name": "fixture-app", "instances": fixture.instances}
    sources = {"sources": fixture.sources, "complete": True}
    out = fixture.root.parent / run
    result = audit_node_imports(inv, sources, out, entry_files=[entry], typescript=profile)
    paths = json.loads((out / "symbols/entrypoints.json").read_text(encoding="utf-8"))
    assert paths["status"] == "unsupported" and paths["is_reachable"] is None
    assert paths["target_is_runtime_proven"] is False
    return result, paths


@pytest.mark.parametrize("filename,kind,profile", [
    ("main.mts", "commonjs", "esm"), ("main.cts", "module", "commonjs"),
    ("main.ts", "module", "esm"), ("main.ts", "commonjs", "commonjs"),
])
def test_profile_preserves_original_call_and_function_bytes(tmp_path, filename, kind, profile):
    f = Fixture(tmp_path / "app", {"type": kind})
    if profile == "esm":
        f.package("node_modules/dep", manifest={"type": "module"},
                  files={"index.js": "export function run(){}"})
        intro = "import {run} from 'dep';"
    else:
        f.package("node_modules/dep", files={"index.js": "function run(){} module.exports={run};"})
        intro = "const {run} = require('dep');"
    source = intro + "\n// π and 😀\nfunction boot(n: number): void { run(); }\nboot(1);"
    raw = source.encode()
    write(f.root / filename, source)
    result, paths = _audit(f, filename)
    assert names(paths) == [["boot"], ["boot", "run"]]
    assert result["typescript_profile"] == _PROFILE and result["typescript_modules"] == [filename]
    first, last = paths["paths"][-1]["steps"]
    digest = hashlib.sha256(raw).hexdigest()
    assert first["caller"]["module_source_sha256"] == last["caller"]["module_source_sha256"] == digest
    target = first["target"]
    body = raw[target["start_byte"]:target["end_byte"]]
    assert b"n: number" in body and target["source_sha256"] == hashlib.sha256(body).hexdigest()
    assert raw[last["start_byte"]:last["end_byte"]] == b"run()" and last["line"] == 3
    assert last["target"]["instance"] == "node_modules/dep"
    evidence, = [r for r in records(result) if r["importer_file"] == filename]
    assert evidence["typescript_profile"] == _PROFILE and "runtime_boundary" not in evidence
    assert evidence["importer_source_sha256"] == digest
    module, = [m for m in result["modules"] if m["relative_file"] == filename]
    assert module["binding_profile"] == profile


def test_typescript_opt_in_and_original_bytes_both_participate_in_fingerprint(tmp_path):
    f = Fixture(tmp_path / "app")
    entry = "main.cts"
    source = "function boot(n: number): void {} boot(1);"
    write(f.root / entry, source)
    default, rejected = _audit(f, entry, profile=None)
    assert "typescript_profile" not in default and "typescript_modules" not in default
    assert rejected["paths"] == [] and "compiler_or_typescript_runtime_profile_not_modeled" in rejected["reasons"]
    selected, paths = _audit(f, entry, run="selected")
    assert names(paths) == [["boot"]]
    assert selected["input_sha256"] != default["input_sha256"]
    assert selected["engine_source_sha256"] != default["engine_source_sha256"]
    repeat, _ = _audit(f, entry, run="repeat")
    assert repeat["input_sha256"] == selected["input_sha256"]
    write(f.root / entry, source.replace("number", "string"))
    changed, _ = _audit(f, entry, run="changed")
    assert changed["input_sha256"] != selected["input_sha256"]


@pytest.mark.parametrize("entry", ["main.tsx", "main.d.ts", "main.d.mts", "main.d.cts", "main.TS", "main.MTS"])
def test_never_project_declarations_jsx_or_noncanonical_extensions(tmp_path, entry):
    f = Fixture(tmp_path / "app", {"type": "module"})
    write(f.root / entry, "function invoke(): void {} invoke();")
    summary, paths = _audit(f, entry)
    assert not paths["resolved"] and not paths["paths"] and not summary["typescript_modules"]


@pytest.mark.parametrize("scope", ["{}", '{"type":"module","type":"commonjs"}', '{"type":"invalid"}'])
def test_nearest_package_scope_must_explicitly_choose_ts_format(tmp_path, scope):
    f = Fixture(tmp_path / "app", {"type": "commonjs"})
    write(f.root / "nested/package.json", scope)
    write(f.root / "nested/main.ts", "function invoke(): void {} invoke();")
    summary, paths = _audit(f, "nested/main.ts")
    assert not summary["typescript_modules"] and not paths["paths"]
    assert "typescript_explicit_package_type_required" in paths["reasons"]


@pytest.mark.parametrize("conflict", [
    "const x: number = 1; const x: string = 'text';",
    "function f(x: number) { const x: string = 'text'; }",
    "const await = 1;",
])
def test_invalid_runtime_bindings_block_an_otherwise_valid_call(tmp_path, conflict):
    f = Fixture(tmp_path / "app")
    write(f.root / "main.mts", conflict + " function run(): void {} run();")
    summary, paths = _audit(f, "main.mts")
    assert not summary["typescript_modules"] and not paths["paths"]
    expected = "typescript_projection_unsupported" if "await" in conflict else "typescript_binding_conflict"
    assert expected in paths["reasons"]


def test_windows_trailing_slash_never_assumes_a_runtime_format(tmp_path):
    f = Fixture(tmp_path / "app")
    write(f.root / "nested.mts", "export function run(): void {}")
    resolver = NodeResolver({"root": str(f.root), "instances": [], "selection": {"target_os": "win32"}},
                            {"sources": []}, typescript=_PROFILE)
    result = resolver.resolve("", "app.mjs", "./nested.mts/", mode="import")
    assert result["status"] == "unsupported" and result["reason"] == "requires_loader_format_check"


def test_js_importer_cannot_reach_a_rejected_typescript_projection(tmp_path):
    f = Fixture(tmp_path / "app")
    write(f.root / "entry.mjs", "import {run} from './impl.mts'; run();")
    write(f.root / "impl.mts", "enum State { ok } export function run(): void {}")
    summary, paths = _audit(f, "entry.mjs")
    assert not summary["typescript_modules"] and not paths["paths"]
    assert "target_runtime_profile_not_modeled" in paths["reasons"]
    impl, = [m for m in summary["modules"] if m["relative_file"] == "impl.mts"]
    assert impl["binding_profile"] == "unsupported"
    assert impl["binding_profile_reason"] == "typescript_projection_unsupported"


def test_first_party_ts_paths_keep_explicit_extensions_and_nested_package_scope(tmp_path):
    f = Fixture(tmp_path / "app", {"type": "commonjs"})
    write(f.root / "nested/package.json", {"type": "module"})
    write(f.root / "nested/impl.ts", "export function run(): void {}")
    write(f.root / "entry.mts", "import {run} from './nested/impl.ts'; run();")
    summary, paths = _audit(f, "entry.mts")
    assert summary["typescript_modules"] == ["entry.mts", "nested/impl.ts"]
    assert names(paths) == [["run"]]
    for specifier in ("./nested/impl", "./nested/impl.js"):
        write(f.root / "entry.mts", f"import {{run}} from '{specifier}'; run();")
        _, missing = _audit(f, "entry.mts", run=specifier.rsplit("/", 1)[-1])
        assert not missing["paths"]


def test_dependency_typescript_is_never_projected(tmp_path):
    f = Fixture(tmp_path / "app")
    f.package("node_modules/dep", manifest={"type": "module", "exports": "./index.mts"},
              files={"index.mts": "export function run(): void {}"})
    write(f.root / "entry.mts", "import {run} from 'dep'; run();")
    summary, paths = _audit(f, "entry.mts")
    assert summary["typescript_modules"] == ["entry.mts"] and not paths["paths"]
    assert "target_runtime_profile_not_modeled" in paths["reasons"]
    assert records(summary)[0]["module_lookup"]["module_format"] == "typescript_requires_runtime_profile"


def test_profile_rejects_reuse_of_application_as_a_dependency(tmp_path):
    f = Fixture(tmp_path / "app")
    dep = f.package("node_modules/dep")
    with pytest.raises(ValueError, match="Ambiguous TypeScript application root"):
        NodeResolver({"root": str(f.root), "instances": f.instances},
                     {"sources": [{**dep, "source": str(f.root)}]}, typescript=_PROFILE)


@pytest.mark.parametrize("profile", [True, "", "node22-strip", "tsconfig", "node24-transform"])
def test_unknown_profiles_never_fall_back(tmp_path, profile):
    f = Fixture(tmp_path / "app")
    with pytest.raises(ValueError, match="Unsupported TypeScript profile"):
        _audit(f, "app.cjs", profile=profile)
    assert not (tmp_path / "out").exists()
