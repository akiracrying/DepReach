"""Replay each adapter's inconclusive case using the public offline ranking command."""
import json
import shutil

import pytest

from scripts import shadow_provider
from tests.adapter_cases import CASES
from tests.test_ci import read
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, no_credentials
from tests.test_shadow_candidates import _rewrite
from tests.unresolved_cases import make_runs


_LANGUAGES = {
    "python": "python", "npm": "javascript", "typescript": "typescript", "go": "go",
    "jvm": "jvm", "gradle": "jvm", "dotnet": "dotnet", "pub": "dart", "swift": "swift",
    "rebar": "erlang", "hex": "elixir", "gleam": "gleam", "renv": "r", "bioconductor": "r",
    "julia": "julia", "cabal": "haskell", "opam": "ocaml", "conan": "cpp", "vcpkg": "cpp",
    "rust": "rust", "php": "php", "ruby": "ruby", "deno": "deno",
}
_DISPATCH = {"go", "dotnet", "pub", "rebar", "hex", "bioconductor", "julia", "cabal", "opam", "conan", "ruby", "deno"}
_IDENTITY = {"gleam", "vcpkg"}
_OPTIONAL = {"npm", "typescript", "deno", "rust", "php", "ruby"}


@pytest.fixture(scope="module")
def reports(tmp_path_factory):
    runs = make_runs(tmp_path_factory.mktemp("authored"))
    # Lua uses a positive-only PURL catalog. Its call receipts cannot be ranked yet.
    assert set(CASES) - _LANGUAGES.keys() == {"luarocks"}
    assert _LANGUAGES.keys() - runs.keys() <= _OPTIONAL
    return runs


def _review(profile, row):
    if profile in ("python", "npm", "typescript"):
        return row["reviewed_static_evidence"]
    return row[_LANGUAGES[profile] + "_call_evidence"]


@pytest.mark.parametrize("batch", [0, 1])
def test_offline_preview_keeps_all_scan_decisions_and_exposes_only_fixed_fields(
        reports, tmp_path, monkeypatch, batch):
    profiles = list(reports)[batch::2]
    paths = [reports[p] for p in profiles]
    before = [snapshot(path) for path in paths]
    output, html = tmp_path / "rank.json", tmp_path / "rank.html"
    extra = [arg for path in paths[1:] for arg in ("--compare-run", str(path))]
    assert _invoke(paths[0], monkeypatch, output, html, "--unresolved", *extra, "--limit", "32") == 0
    assert before == [snapshot(path) for path in paths]
    report = read(output)
    assert report["status"] == "preview" and report["requests"] == 0
    assert report["scope"] == "unresolved_priority" and report["policy"] == "unresolved-priority-v1"
    assert report["omitted"] == ({"unsupported": 1} if "rust" in profiles else {})
    assert len(report["runs"]) == len(paths) == len(report["scan_exit_codes"])
    expected = {}
    for i, (profile, path) in enumerate(zip(profiles, paths), 1):
        summary, rows = read(path / "summary.json"), read(path / "findings.json")
        project, = summary["projects"]
        count = 2 if profile == "rust" else 1
        assert report["scan_exit_codes"][i - 1] == summary["exit_code"]
        assert report["runs"][i - 1] == {
            "run_index": i, "scan_exit_code": summary["exit_code"], "policy": summary["policy"],
            "kev_triggered": None, "findings": len(rows), "unresolved": count, "candidates": count,
            "omitted": {"unsupported": 1} if profile == "rust" else {},
        }
        for j, row in enumerate(rows, 1):
            proof = _review(profile, row)
            assert proof["is_reachable"] is None and proof["runtime_proven"] is False
            assert not proof["witnesses"] and proof["reasons"]
            if proof["status"] == "unsupported":
                assert profile == "rust"
                continue
            assert proof["status"] == "unknown"
            expected[i, 1, j] = {
                "language": _LANGUAGES[profile], "instances": len(row["component_refs"]),
                "limitations": len(set(proof["reasons"])), "dispatch": profile in _DISPATCH,
                "identity": profile in _IDENTITY, "bounded": False,
                "partial": project["completeness"] != "complete" or bool(project["lookup_issues"]),
            }
    candidates = report["candidates"]
    assert len(candidates) == len(expected)
    assert {(c["run_index"], c["project_index"], c["finding_index"]): c["features"]
            for c in candidates} == expected
    packet = json.loads(report["body"]["input"])
    assert packet.keys() == {"batch_id", "candidates"}
    assert packet["candidates"] == [{"id": f"c{i}", "evidence_id": f"e{i}", "features": c["features"]}
                                    for i, c in enumerate(candidates, 1)]


@pytest.mark.parametrize("profile", _LANGUAGES)
def test_contradictory_unknown_beyond_limit_prevents_provider_access(
        reports, tmp_path, monkeypatch, profile):
    if profile not in reports:
        pytest.skip(f"Optional grammar for {profile} is unavailable")
    first = reports["go" if profile != "go" else "dotnet"]
    late = shutil.copytree(reports[profile], tmp_path / "late")
    rows = read(late / "findings.json")
    proof = next(_review(profile, row) for row in rows if _review(profile, row)["status"] == "unknown")
    proof["is_reachable"] = False
    _rewrite(late, rows)
    before = snapshot(late)
    monkeypatch.setattr(shadow_provider, "request", lambda *args: pytest.fail("Unexpected provider request"))
    # Fill the queue before the modified run with two distinct, valid inputs.
    second = reports["python" if profile != "python" else "cabal"]
    output, html = tmp_path / "rank.json", tmp_path / "rank.html"
    assert _invoke(first, monkeypatch, output, html, "--unresolved", "--limit", "2",
                   "--compare-run", str(second), "--compare-run", str(late), *_LIVE) == 4
    assert not output.exists() and not html.exists() and snapshot(late) == before
