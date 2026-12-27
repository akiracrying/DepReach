"""Recheck Deno evidence before sending an optional, anonymous ranking request."""
import json

import pytest

from scripts import ci, deno_review, shadow_candidates, shadow_provider
from tests.deno_calls_example import build, read, write
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


pytestmark = pytest.mark.usefixtures("no_credentials")
pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")


def _scan(tmp_path, case="ranked"):
    sample = build(tmp_path, mode=case)
    saved = tmp_path / "out"
    assert ci.main([*sample.args, "--fail-on", "any", "-o", str(saved)]) == 1
    return saved


@pytest.mark.parametrize("case", ["unused", "shortcut", "peer_gap", "dynamic", "other"])
def test_witness_queue_omits_non_witnesses(tmp_path, case):
    saved = _scan(tmp_path, case)
    reason = "unreviewed_finding" if case == "other" else "unconfirmed_target"
    assert shadow_candidates.collect(saved, 8) == (1, [], {reason: 1})


def test_peer_copies_share_the_same_declarations(tmp_path, monkeypatch):
    saved = _scan(tmp_path, "peer_gap")
    summary = read(saved / "summary.json")
    stats = summary["projects"][0]["deno_calls"]
    # One instance calls the only declaration. The other cannot export a second one.
    stats["targets"][0]["name_sha256"] = deno_review.digest("unrelated")
    stats["selection_sha256"] = deno_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    calls = _provider(monkeypatch, "reverse")
    output, page = tmp_path / "new.json", tmp_path / "new.html"
    assert _invoke(saved, monkeypatch, output, page, "--unresolved", *_LIVE) == 4
    assert not calls and not output.exists() and not page.exists()


@pytest.mark.parametrize("case", ["reachable", "direct", "peer", "ranked"])
def test_anonymous_deno_features_only(tmp_path, monkeypatch, capsys, case):
    saved = _scan(tmp_path, case)
    result = _rank(saved, monkeypatch, capsys, "preview")
    assert result["status"] == "preview" and result["requests"] == 0
    candidates = result["candidates"]
    _packet(result["body"], candidates)
    expected = {"reachable": [3], "direct": [2], "ranked": [2, 5], "peer": [3]}[case]
    assert sorted(c["features"]["depth"] for c in candidates) == expected
    for candidate in candidates:
        features = candidate["features"]
        assert shadow_provider.valid_features(features) and features["language"] == "deno"
        assert features["duplicates"] is (case == "peer")
        assert features["gaps"] is True
    stats = read(saved / "summary.json")["projects"][0]["deno_calls"]
    body = json.dumps(result) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    for private in ("deno.lock", "main.ts", "index.js", "gateway", "codec", "relay", "decode", "2.9.10",
                    stats["review_sha256"], stats["sources_sha256"], stats["selection_sha256"]):
        assert private not in body
    for module in stats["modules"]:
        assert module["source_sha256"] not in body
        assert not module["deno_id"] or module["deno_id"] not in body


@pytest.mark.parametrize("mode", ["missing", "verdict", "reverse"])
def test_advisory_only_order_keeps_gate_and_original_files(tmp_path, monkeypatch, capsys, mode):
    saved = _scan(tmp_path)
    calls = [] if mode == "missing" else _provider(monkeypatch, mode)
    result = _rank(saved, monkeypatch, capsys, "suggestions", *_LIVE)
    assert result["baseline_order"] == ["c1", "c2"]
    assert result["requests"] == len(calls) == int(mode != "missing")
    if mode == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == "error" and result["proposed_order"] == result["baseline_order"]


@pytest.mark.parametrize("damage", [
    "policy", "digest", "runtime", "versions", "lock", "approval", "scope", "deno", "foreign", "unmatched",
    "parent", "name", "symbol", "entry", "source", "ref", "site", "steps", "copy", "export", "target",
    "declaration", "alias", "status", "activation", "metadata", "build", "evidence",
])
def test_contradictions_in_rehashed_reports_block_ranking(tmp_path, monkeypatch, damage):
    saved = _scan(tmp_path)
    summary = read(saved / "summary.json")
    rows = read(saved / "findings.json")
    project, = summary["projects"]
    stats = project["deno_calls"]
    row, = [r for r in rows if r["package"] == "codec"]
    proof = row["deno_call_evidence"]
    path, = proof["witnesses"]
    steps = path["steps"]
    if damage == "policy":
        summary["policy"]["fail_on"] = "never"
    elif damage == "runtime":
        proof["runtime_proven"] = True
    elif damage == "versions":
        del stats["parser_versions"]["tree-sitter"]
    elif damage == "lock":
        stats["lock_sha256"] = "a" * 64
    elif damage == "approval":
        stats["deno_build_sha256"] = "a" * 64
    elif damage == "scope":
        stats["scope"] = "gleam_beam_static_v1"
    elif damage == "deno":
        stats["deno_version"] = "2.9.11"
    elif damage == "foreign":
        project["gleam_calls"] = stats.copy()
    elif damage == "unmatched":
        stats["unmatched_reviews"] += 1
    elif damage == "parent":
        stats["visits"][-1]["parent"] = 0
    elif damage == "name":
        steps[-1]["file"] = "other.js"
    elif damage == "symbol":
        steps[-1]["name"] = "other"
    elif damage == "entry":
        steps[0]["component_ref"] = steps[1]["component_ref"]
    elif damage == "source":
        steps[-1]["source_sha256"] = steps[1]["source_sha256"]
    elif damage == "ref":
        path["component_ref"] = steps[1]["component_ref"]
    elif damage == "site":
        steps[0]["call_line"] = True
    elif damage == "steps":
        steps.pop(1)
    elif damage == "copy":
        steps[-1]["deno_id"] = steps[1]["deno_id"]
    elif damage == "export":
        stats["visits"][-1]["exported"] = False
    elif damage == "target":
        stats["targets"][0]["advisory_sha256"] = "b" * 64
    elif damage == "declaration":
        stats["targets"][0]["line"] = 0
    elif damage == "alias":
        path["advisory"] = "FOREIGN-1"
    elif damage == "status":
        proof["status"] = "no_path_found"
    elif damage == "activation":
        stats["visits"][-1]["site"] = 1_000_000
    elif damage == "metadata":
        stats["modules"][1]["file"] = "../other.js"
    elif damage == "build":
        del project["deno_build"]
    elif damage == "evidence":
        row["javascript_call_evidence"] = proof.copy()
    stats["witness_sha256"] = deno_review.witness_sha256(rows)
    stats["selection_sha256"] = "a" * 64 if damage == "digest" else deno_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    before = snapshot(saved)
    calls = _provider(monkeypatch, "reverse")
    output, page = saved.parent / "new.json", saved.parent / "new.html"
    assert _invoke(saved, monkeypatch, output, page, *_LIVE) == 4
    assert not calls and not output.exists() and not page.exists() and snapshot(saved) == before
