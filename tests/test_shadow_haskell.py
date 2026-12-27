"""Only supported, consistent Core witnesses may enter anonymous priority review."""
import json
from pathlib import Path

import pytest

from scripts import ci, haskell_review, shadow_candidates, shadow_provider
from tests.haskell_fixtures import prepare, read, write
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


def _scan(tmp_path, case="transitive"):
    argv = prepare(tmp_path, case)
    assert ci.main(argv) == 1
    return Path(argv[-1])


def test_haskell_witness_discloses_only_aggregate_features(tmp_path, monkeypatch, capsys):
    saved = _scan(tmp_path)
    result = _rank(saved, monkeypatch, capsys, "preview")
    assert result["status"] == "preview" and not result["requests"] and not result["omitted"]
    item, = result["candidates"]
    _packet(result["body"], [item])
    features = item["features"]
    assert features == {"language": "haskell", "path_status": "witnessed", "test_status": "absent",
                        "depth": 3, "duplicates": False, "gaps": True}
    assert shadow_provider.valid_features(features)
    stats = read(saved / "summary.json")["projects"][0]["haskell_calls"]
    body = json.dumps(result) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    for secret in ("Gateway", "Codec", "forward", "cabal-plan.json", "app-1-demo", "ghc-9.10.3",
                   stats["calls_sha256"], stats["plan_sha256"], stats["review_sha256"], stats["witness_sha256"]):
        assert secret not in body
    for module in stats["modules"]:
        assert module["source_fingerprint"] not in body
        assert all(binding not in body for binding in module["visited_bindings"])


@pytest.mark.parametrize("case", ["missing", "higher", "deferred", "partial", "unused", "unrelated"])
def test_haskell_no_path_has_no_candidate(tmp_path, case):
    reason = "unreviewed_finding" if case == "unrelated" else "unconfirmed_target"
    assert shadow_candidates.collect(_scan(tmp_path, case), 8) == (1, [], {reason: 1})


@pytest.mark.parametrize("change", ["suppressed", "false_limit"])
def test_reviewed_targets_must_fit_the_recorded_functions(tmp_path, change):
    argv = prepare(tmp_path)
    snapshot, catalog = tmp_path / "osv.json", tmp_path / "review.json"
    advisories, review = read(snapshot), read(catalog)
    advisories.append(dict(advisories[0], id="TEST-H2", aliases=[]))
    review["targets"].append(dict(review["targets"][0], advisory="TEST-H2"))
    write(snapshot, advisories)
    write(catalog, review)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    assert len(shadow_candidates.collect(saved, 8)[1]) == 2
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["haskell_calls"]
    proof = rows[1]["haskell_call_evidence"]
    if change == "suppressed":
        proof.update(witnesses=[], status="no_path_found", is_reachable=False)
        stats["counts"] = {"reachable": 1, "no_path_found": 1}
    else:
        proof["reasons"] = ["call_witness_limit"]
        stats["status"] = "incomplete"
    stats["witness_sha256"] = haskell_review.witness_sha256(rows)
    stats["selection_sha256"] = haskell_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    with pytest.raises(ValueError):
        shadow_candidates.collect(saved, 8)


@pytest.mark.parametrize("mode", ["missing", "verdict", "reverse"])
def test_provider_is_advisory_for_haskell_calls(tmp_path, mode, monkeypatch, capsys):
    argv = prepare(tmp_path)
    snapshot, catalog = tmp_path / "osv.json", tmp_path / "review.json"
    advisories, review = read(snapshot), read(catalog)
    advisories.append(dict(advisories[0], id="TEST-H2", aliases=[]))
    review["targets"].append(dict(review["targets"][0], advisory="TEST-H2"))
    write(snapshot, advisories)
    write(catalog, review)
    assert ci.main(argv) == 1
    calls = [] if mode == "missing" else _provider(monkeypatch, mode)
    result = _rank(Path(argv[-1]), monkeypatch, capsys, "rank", *_LIVE)
    assert result["baseline_order"] == ["c1", "c2"] and len(calls) == int(mode != "missing")
    if mode == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == "error" and result["proposed_order"] == result["baseline_order"]


@pytest.mark.parametrize("change", [
    "entry", "component", "reference", "arity", "target", "binding", "bypass", "duplicate", "fingerprint",
    "visited", "return_edge", "index", "module", "unknown_unit", "order", "function_count", "extra", "limit", "compiler_id",
    "plan_sha256", "cabal_build_sha256", "witness_sha256", "selection_sha256", "calls_sha256", "owner",
])
def test_inconsistent_core_witness_stops_before_provider(tmp_path, change, monkeypatch):
    saved = _scan(tmp_path)
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["haskell_calls"]
    proof = rows[0]["haskell_call_evidence"]
    witness, = proof["witnesses"]
    steps = witness["steps"]
    modules = {item["module"]: item for item in stats["modules"]}
    if change == "entry":
        stats["entry"]["component"] = "test:demo"
    elif change == "component":
        modules["Codec"]["component"] = "setup"
    elif change == "reference":
        steps[1]["component_ref"] = steps[-1]["component_ref"]
    elif change == "arity":
        steps[1]["arity"] = True
    elif change == "target":
        steps[-1]["name"] = "other"
    elif change == "binding":
        modules["Gateway"]["visited_bindings"] = ["0" * 64]
    elif change == "bypass":
        # Even with regenerated bindings, no edge leads directly from the
        # reviewed executable component to this transitive unit.
        del steps[1]
        modules["Codec"]["visited_bindings"] = [haskell_review.binding(steps[-1], steps[0])]
    elif change == "duplicate":
        proof["witnesses"].append(witness)
    elif change == "fingerprint":
        modules["Main"]["source_fingerprint"] = "0" * 32
    elif change == "visited":
        stats["visited"] += 1
    elif change == "return_edge":
        # A Cabal dependency cannot lead back to its parent, even when the
        # parent has an extra function that could fit an unreported step.
        modules["Gateway"]["visited_bindings"].append("1" * 64)
        stats["visit_modules"].append(stats["visit_modules"][1])
        stats["visited"] += 1
    elif change == "index":
        stats["visit_modules"][0] = False
    elif change == "module":
        stats["modules"].append(modules["Gateway"])
    elif change == "unknown_unit":
        modules["Codec"]["unit_id"] = "private"
    elif change == "order":
        stats["modules"].reverse()
    elif change == "function_count":
        modules["Main"]["functions"] = 0
    elif change == "extra":
        steps[-1]["runtime"] = True
    elif change == "limit":
        proof["reasons"] = stats["reasons"] = ["call_depth_limit"]
        stats["status"] = "incomplete"
    elif change == "owner":
        witness["component_ref"] = steps[1]["component_ref"]
    else:
        stats[change] = "invalid"
    if change != "witness_sha256":
        stats["witness_sha256"] = haskell_review.witness_sha256(rows)
    if change != "selection_sha256":
        stats["selection_sha256"] = haskell_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = tmp_path / "new.json", tmp_path / "new.html"
    assert _invoke(saved, monkeypatch, output, html, *_LIVE) == 4
    assert not calls and not output.exists() and not html.exists()
