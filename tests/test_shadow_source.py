"""Use the real offline source adapters, then challenge the saved path bindings."""
from copy import deepcopy

import pytest

from scripts import ci, shadow_source
from tests.test_ci import read
from tests.test_fleet import offline


_LANGUAGES = ("go", "php", "ruby", "rust")
pytestmark = pytest.mark.usefixtures("offline")


def _report(root, language):
    if language == "go":
        from tests.test_ci_go_calls import _save, _fixture, _advisory, _CODEC

        advisory = _advisory()
        advisory["affected"][0]["ecosystem_specific"] = {"imports": [{"path": _CODEC}]}
        args = _save(root, *_fixture(), advisory=advisory)
    elif language == "php":
        from tests.test_ci_php_calls import _prepare

        args = _prepare(root, advisory="CVE-2025-12345")
    elif language == "ruby":
        from tests.test_ci_ruby_calls import _args

        args = _args(root, advisory="CVE-2025-12345")
    else:
        from tests.test_ci_rust_calls import _args

        args = _args(root)
    assert ci.main([*args, "--fail-on", "any"]) == 1
    out = root / ("report" if language == "go" else "out")
    project, = read(out / "summary.json")["projects"]
    rows = read(out / "findings.json")
    bom = read(out / project["artifacts"] / "sbom.json")
    shadow_source.validate(language, project[language + "_calls"], rows, project=project, bom=bom)
    return project, rows, bom


@pytest.mark.parametrize("language", _LANGUAGES)
@pytest.mark.parametrize("damage", ["entry", "site", "target_site", "hash", "cycle", "duplicate", "stats", "visited"])
def test_all_recorded_steps_must_be_consistent(tmp_path, language, damage):
    project, rows, bom = _report(tmp_path, language)
    stats = project[language + "_calls"]
    witnesses, = [values for row in rows if (values := row[language + "_call_evidence"]["witnesses"])]
    steps = witnesses[0]["steps"]
    if damage == "entry":
        steps[0]["function" if language == "rust" else "symbol"] = "other"
    elif damage == "site":
        steps[1]["call_line"] = True
    elif damage == "target_site":
        steps[-1]["call_line"] = steps[-1]["line"]
    elif damage == "hash":
        steps[-1]["sha256"] = "f" * 63
    elif damage == "cycle":
        steps.insert(2, deepcopy(steps[1]))
    elif damage == "duplicate":
        witnesses.append(deepcopy(witnesses[0]))
    elif damage == "stats":
        stats["private"] = "unexpected"
    elif damage == "visited":
        stats["visited"] = len(steps) - 1
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        shadow_source.validate(language, stats, rows, project=project, bom=bom)


@pytest.mark.parametrize("damage", ["package", "private", "missing_path", "unimported", "build", "calls_hash",
                                    "skip_import", "return_to_local", "skip_external_edge"])
def test_go_import_identity_and_trusted_build(tmp_path, damage):
    project, rows, bom = _report(tmp_path, "go")
    stats = project["go_calls"]
    row, = rows
    path, = row["go_call_evidence"]["witnesses"]
    if damage == "package":
        path["steps"][-1]["package"] += "/sibling"
    elif damage == "private":
        path["steps"][-1]["symbol"] = "Writer.encode"
    elif damage == "missing_path":
        row["dependency_paths"] = []
    elif damage == "unimported":
        row["go_package_evidence"].update(complete=True, imported_refs=[])
    elif damage == "build":
        stats["build"]["cgo"] = True
    elif damage == "calls_hash":
        stats["calls_sha256"] = None
    elif damage == "skip_import":
        del path["steps"][-2]
    elif damage == "return_to_local":
        path["steps"].insert(-1, dict(path["steps"][1], symbol="Other"))
        stats.update(visited=5, functions=5)
        bom["dependencies"][0]["dependsOn"].append(path["component_ref"])
    elif damage == "skip_external_edge":
        bom["dependencies"].pop()
    with pytest.raises(ValueError):
        shadow_source.validate("go", stats, rows, project=project, bom=bom)


@pytest.mark.parametrize("language", ["php", "ruby"])
@pytest.mark.parametrize("damage", ["context", "class", "copy", "version", "origin"])
def test_one_source_per_declaring_class_and_exact_install(tmp_path, language, damage):
    project, rows, bom = _report(tmp_path, language)
    stats = project[language + "_calls"]
    row, = rows
    path, = row[language + "_call_evidence"]["witnesses"]
    steps = path["steps"]
    if damage == "context":
        if language == "php":
            path["reference"] = "a" * 40
        else:
            stats["platform"] = "ruby-native"
    elif damage == "class":
        steps[1]["symbol"] = r"Codec\Decoder::other" if language == "php" else "Codec.other"
    elif damage == "copy":
        row["component_refs"].append("another-copy")
    elif damage == "version":
        steps[-1]["purl"] = steps[1]["purl"]
    else:
        steps[0]["sha256"] = "2" * 64
    with pytest.raises(ValueError):
        shadow_source.validate(language, stats, rows, project=project, bom=bom)


@pytest.mark.parametrize("damage", ["version", "target", "hash", "features", "kind", "missing_edge", "copy",
                                    "missing_lock_edge"])
def test_cargo_cannot_swap_equal_source_digests_across_builds_or_versions(tmp_path, damage):
    project, rows, bom = _report(tmp_path, "rust")
    stats, build = project["rust_calls"], project["cargo_build"]
    old, new, _ = rows
    path, = old["rust_call_evidence"]["witnesses"]
    assert stats["sources"][old["purl"]]["sha256"] == stats["sources"][new["purl"]]["sha256"]
    if damage == "version":
        path["steps"][-1]["crate"] = new["purl"]
    elif damage == "target":
        build["target"] = "aarch64-unknown-linux-gnu"
    elif damage == "hash":
        stats["build_sha256"] = "2" * 64
    elif damage == "features":
        stats["sources"]["root"]["features"] = ["unselected"]
    elif damage == "kind":
        build["edges"][0]["kind"] = "dev"
    elif damage == "missing_edge":
        build["edges"].pop(0)
    elif damage == "copy":
        path["component_ref"] = new["component_refs"][0]
    elif damage == "missing_lock_edge":
        bom["dependencies"] = [d for d in bom["dependencies"] if d["ref"] != "depreach:cargo:1"]
    with pytest.raises(ValueError):
        shadow_source.validate("rust", stats, rows, project=project, bom=bom)
