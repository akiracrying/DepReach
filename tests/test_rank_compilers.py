"""Replay authored compiler scans as a mixed, source-free review queue."""
from functools import partial
import json
from pathlib import Path

import pytest

from scripts import ci, cpp_review, erlang_review, haskell_review, julia_review, ocaml_review, r_review
from tests.gleam_calls_example import prepare as _gleam
from tests.haskell_fixtures import prepare as _haskell
from tests.ocaml_fixtures import prepare as _ocaml
from tests.test_ci import read, write
from tests.test_ci_cpp_calls import _prepare as _cpp
from tests.test_ci_elixir_calls import _prepare as _elixir
from tests.test_ci_erlang_calls import _prepare as _erlang
from tests.test_ci_explain import snapshot
from tests.test_ci_julia_calls import _prepare as _julia
from tests.test_ci_r_calls import _prepare as _cran
from tests.test_fleet import offline
from tests.test_r_bioc_calls import _prepare as _bioc
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, no_credentials
from tests.test_shadow_candidates import _rewrite
from tests.test_shadow_r import _saved as _r_scan


pytestmark = pytest.mark.usefixtures("no_credentials")
# Source profile, anonymous adapter, fixture builder, original CI exit.
_PROFILES = (
    ("erlang", "erlang", _erlang, 1),
    ("elixir", "elixir", _elixir, 0),
    ("cran", "r", _cran, 3),
    ("bioconductor", "r", _bioc, 1),
    ("julia", "julia", _julia, 0),
    ("haskell", "haskell", _haskell, 3),
    ("ocaml", "ocaml", _ocaml, 1),
    ("conan", "cpp", _cpp, 0),
    ("vcpkg", "cpp", partial(_cpp, provider="vcpkg"), 3),
    ("gleam", "gleam", _gleam, 1),
)


def _scan(root, prepare, code):
    root.mkdir()
    args = prepare(root)
    if code != 1:
        args[args.index("--fail-on") + 1] = "never"
        if code == 3:
            args.insert(-2, "--require-complete")
    assert ci.main(args) == code
    return Path(args[-1])


def test_real_compiler_selections_map_to_the_original_run_and_witness(tmp_path, monkeypatch):
    runs = [_scan(tmp_path / name, prepare, code) for name, _, prepare, code in _PROFILES]
    before = [snapshot(run) for run in runs]
    options = [arg for run in runs[1:] for arg in ("--compare-run", str(run))]
    output, page = tmp_path / "queue.json", tmp_path / "queue.html"
    assert _invoke(runs[0], monkeypatch, output, page, *options) == 0
    assert [snapshot(run) for run in runs] == before
    result, html = read(output), page.read_text(encoding="utf-8")
    assert result["status"] == "preview" and result["requests"] == 0 and not result["omitted"]
    assert result["scan_exit_codes"] == [item[-1] for item in _PROFILES]
    assert result["runs"] == [{"run_index": i, "scan_exit_code": item[-1], "candidates": 1, "omitted": {}}
                              for i, item in enumerate(_PROFILES, 1)]
    candidates = result["candidates"]
    _packet(result["body"], candidates)
    # The repeated Conan package comes first. The longer Julia path comes last.
    assert [c["run_index"] for c in candidates] == [8, 1, 2, 3, 4, 6, 7, 9, 10, 5]
    assert len({c["binding_sha256"] for c in candidates}) == len(runs)
    combined = json.dumps(result) + html
    for c in candidates:
        n = c["run_index"]
        name, language, _, _ = _PROFILES[n - 1]
        run = runs[n - 1]
        project, = read(run / "summary.json")["projects"]
        row, = read(run / "findings.json")
        proof = row[language + "_call_evidence"]
        assert proof["status"] == "reachable" and proof["runtime_proven"] is False
        witness, = proof["witnesses"]
        assert c["project_index"] == c["entry_index"] == c["finding_index"] == c["witness_index"] == 1
        assert c["target_index"] is None
        assert c["instance_index"] == row["component_refs"].index(witness["component_ref"]) + 1
        assert c["features"] == {"language": language, "depth": len(witness["steps"]), "duplicates": name == "conan",
                                 "gaps": True, "path_status": "witnessed", "test_status": "absent"}
        assert f"Run {n} · Project 1 · Finding 1" in html
        for private in (row["purl"], row["cve"], project["manifest"], project[language + "_calls"]["review_sha256"],
                        witness["component_ref"], "Gateway", "Codec", "secretMarker", "call_ext_only"):
            assert private not in combined


@pytest.mark.parametrize("case,status", [
    ("reverse", "completed"), ("abstain", "abstained"), ("timeout", "error"), ("wrong_copy", "error"),
])
def test_unconfirmed_paths_and_policy_exits_stay_local(tmp_path, monkeypatch, case, status):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    first = _scan(inputs / "typed", partial(_julia, case="typed"), 3)
    second = _scan(inputs / "positive", _haskell, 0)
    third = _scan(inputs / "unused", partial(_elixir, case="unused"), 1)
    fourth = _scan(inputs / "alternate", _cpp, 1)
    fifth = _scan(inputs / "unreviewed", partial(_erlang, mode="other"), 0)
    for run, field, expected in ((first, "julia", "unknown"), (third, "elixir", "no_path_found"),
                                 (fifth, "erlang", "unsupported")):
        evidence = read(run / "findings.json")[0][field + "_call_evidence"]
        assert evidence["status"] == expected and not evidence["witnesses"]
    before = snapshot(inputs)
    calls = _provider(monkeypatch, case)
    output, page = tmp_path / "queue.json", tmp_path / "queue.html"
    flags = [arg for run in (second, third, fourth, fifth) for arg in ("--compare-run", str(run))]
    assert _invoke(first, monkeypatch, output, page, *flags, *_LIVE) == 0
    assert snapshot(inputs) == before
    result = read(output)
    assert result["scan_exit_codes"] == [3, 0, 1, 1, 0] and result["scan_exit_code"] == 3
    assert result["omitted"] == {"unconfirmed_target": 2, "unreviewed_finding": 1}
    assert [item["candidates"] for item in result["runs"]] == [0, 1, 0, 1, 0]
    assert result["status"] == status and result["requests"] == len(calls) == 1
    assert [item["run_index"] for item in result["candidates"]] == [4, 2]
    packet = _packet(calls[0], result["candidates"])
    assert [item["features"]["language"] for item in packet["candidates"]] == ["cpp", "haskell"]
    assert result["baseline_order"] == ["c1", "c2"]
    assert result["proposed_order"] == (["c2", "c1"] if case == "reverse" else result["baseline_order"])


@pytest.mark.parametrize("name,language,prepare,code", _PROFILES, ids=[p[0] for p in _PROFILES])
def test_late_witness_with_wrong_owner_is_checked_beyond_limit(tmp_path, monkeypatch, name, language, prepare, code):
    first = _r_scan(tmp_path, second=True)
    late = _scan(tmp_path / name, prepare, code)
    second = _scan(tmp_path / "early", _ocaml if language != "ocaml" else _haskell, 1)
    options = ("--compare-run", str(second), "--compare-run", str(late), "--limit", "2")
    preview = tmp_path / "preview.json"
    assert _invoke(first, monkeypatch, preview, tmp_path / "preview.html", *options) == 0
    result = read(preview)
    assert [c["run_index"] for c in result["candidates"]] == [1, 2]
    assert result["runs"][-1] == {"run_index": 3, "scan_exit_code": code, "candidates": 0, "omitted": {"limit": 1}}
    summary, rows = read(late / "summary.json"), read(late / "findings.json")
    stats = summary["projects"][0][language + "_calls"]
    steps = rows[0][language + "_call_evidence"]["witnesses"][0]["steps"]
    assert steps[1]["component_ref"] != steps[-1]["component_ref"]
    steps[-1]["component_ref"] = steps[1]["component_ref"]
    # Recompute public digests so ownership must agree with the validated selection.
    if language in {"erlang", "elixir", "gleam"}:
        stats["witness_sha256"] = erlang_review.witness_sha256(
            rows, elixir=language == "elixir", gleam=language == "gleam")
    elif language == "cpp":
        stats["witness_sha256"] = cpp_review.digest([row["cpp_call_evidence"] for row in rows])
        stats["selection_sha256"] = cpp_review.digest({k: v for k, v in stats.items() if k != "selection_sha256"})
    else:
        review = {"haskell": haskell_review, "ocaml": ocaml_review, "julia": julia_review, "r": r_review}[language]
        stats["witness_sha256"] = review.witness_sha256(rows)
        stats["selection_sha256"] = review.selection_sha256(stats)
    write(late / "summary.json", summary)
    _rewrite(late, rows)
    calls = _provider(monkeypatch, "reverse")
    output, page = tmp_path / "queue.json", tmp_path / "queue.html"
    assert _invoke(first, monkeypatch, output, page, *options, *_LIVE) == 4
    assert not calls and not output.exists() and not page.exists()
