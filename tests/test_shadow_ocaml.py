"""Only supported, consistent OCaml witnesses may enter anonymous priority review."""
import json
from pathlib import Path

import pytest

from scripts import ci, ocaml_review, shadow_candidates, shadow_provider
from tests.ocaml_fixtures import approve, call, function, prepare, read, write
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


def _scan(tmp_path, case="transitive"):
    argv = prepare(tmp_path, case)
    assert ci.main(argv) == 1
    return Path(argv[-1])


def test_ocaml_witness_discloses_only_aggregate_features(tmp_path, monkeypatch, capsys):
    saved = _scan(tmp_path)
    result = _rank(saved, monkeypatch, capsys, "preview")
    assert result["status"] == "preview" and not result["requests"] and not result["omitted"]
    item, = result["candidates"]
    _packet(result["body"], [item])
    features = item["features"]
    assert features == {"language": "ocaml", "path_status": "witnessed", "test_status": "absent",
                        "depth": 3, "duplicates": False, "gaps": True}
    assert shadow_provider.valid_features(features)
    stats = read(saved / "summary.json")["projects"][0]["ocaml_calls"]
    body = json.dumps(result) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    for secret in ("Gateway", "Codec", "forward", "opam-switch.export", "pkg:opam", "ocaml-base-compiler",
                   stats["calls_sha256"], stats["switch_sha256"], stats["review_sha256"], stats["witness_sha256"]):
        assert secret not in body
    for module in stats["modules"]:
        assert module["source_digest"] not in body and module["interface_digest"] not in body
        assert all(binding not in body for binding in module["visited_bindings"])


@pytest.mark.parametrize("case", ["missing", "higher", "deferred", "partial", "unused", "unrelated"])
def test_ocaml_no_path_has_no_candidate(tmp_path, case):
    reason = "unreviewed_finding" if case == "unrelated" else "unconfirmed_target"
    assert shadow_candidates.collect(_scan(tmp_path, case), 8) == (1, [], {reason: 1})


@pytest.mark.parametrize("definition", [1, 50])
def test_main_helper_must_precede_terminal_expression(tmp_path, definition):
    argv = prepare(tmp_path, "direct")
    path = tmp_path / "calls.json"
    capture = read(path)
    capture["modules"][0]["functions"] = [
        function("run", call("Codec", "bad", line=3)),
        function("@init", call("Main", "run", line=4), 0, 4)]
    write(path, capture)
    approve(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    assert len(shadow_candidates.collect(saved, 8)[1]) == 1
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["ocaml_calls"]
    modules = {item["module"]: item for item in stats["modules"]}
    entry, helper, target = rows[0]["ocaml_call_evidence"]["witnesses"][0]["steps"]
    helper.update(line=definition, call_line=51)
    modules["Main"]["visited_bindings"][1] = ocaml_review.binding(helper, entry)
    modules["Codec"]["visited_bindings"][0] = ocaml_review.binding(target, helper)
    stats["witness_sha256"] = ocaml_review.witness_sha256(rows)
    stats["selection_sha256"] = ocaml_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    with pytest.raises(ValueError):
        shadow_candidates.collect(saved, 8)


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
    stats = summary["projects"][0]["ocaml_calls"]
    proof = rows[1]["ocaml_call_evidence"]
    if change == "suppressed":
        proof.update(witnesses=[], status="no_path_found", is_reachable=False)
        stats["counts"] = {"reachable": 1, "no_path_found": 1}
    else:
        proof["reasons"] = ["call_witness_limit"]
        stats["status"] = "incomplete"
    stats["witness_sha256"] = ocaml_review.witness_sha256(rows)
    stats["selection_sha256"] = ocaml_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    with pytest.raises(ValueError):
        shadow_candidates.collect(saved, 8)


@pytest.mark.parametrize("mode", ["missing", "verdict", "reverse"])
def test_provider_is_advisory_for_ocaml_calls(tmp_path, mode, monkeypatch, capsys):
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
    "visited", "return_edge", "index", "module", "foreign_module", "call_line", "line", "tail", "interface", "ocaml_version", "order", "function_count", "extra", "limit", "compiler",
    "switch_sha256", "opam_build_sha256", "witness_sha256", "selection_sha256", "calls_sha256", "owner",
])
def test_inconsistent_typed_witness_stops_before_provider(tmp_path, change, monkeypatch):
    saved = _scan(tmp_path)
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["ocaml_calls"]
    proof = rows[0]["ocaml_call_evidence"]
    witness, = proof["witnesses"]
    steps = witness["steps"]
    modules = {item["module"]: item for item in stats["modules"]}
    if change == "entry":
        stats["entry"]["name"] = "init"
    elif change == "component":
        modules["Codec"]["component_ref"] = None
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
        # entry expression to this transitive library.
        del steps[1]
        stats["visited"] -= 1
        del stats["visit_modules"][1]
        modules["Gateway"]["visited_bindings"] = []
        modules["Codec"]["visited_bindings"] = [ocaml_review.binding(steps[-1], steps[0])]
    elif change == "duplicate":
        proof["witnesses"].append(witness)
    elif change == "fingerprint":
        modules["Main"]["source_digest"] = "0" * 32
    elif change == "visited":
        stats["visited"] += 1
    elif change == "return_edge":
        # An opam dependency cannot lead back to its parent, even when the
        # parent has an extra function that could fit an unreported step.
        modules["Gateway"]["visited_bindings"].append("1" * 64)
        stats["visit_modules"].append(stats["visit_modules"][1])
        stats["visited"] += 1
    elif change == "index":
        stats["visit_modules"][0] = False
    elif change == "module":
        stats["modules"].append(modules["Gateway"])
    elif change == "foreign_module":
        modules["Codec"]["module"] = "Stdlib"
    elif change == "call_line":
        steps[0]["call_line"] = 1
        modules["Gateway"]["visited_bindings"] = [ocaml_review.binding(steps[1], steps[0])]
    elif change == "line":
        steps[-1]["line"] = True
        modules["Codec"]["visited_bindings"] = [ocaml_review.binding(steps[-1], steps[-2])]
    elif change == "tail":
        steps[-1]["call_line"] = 3
    elif change == "interface":
        modules["Gateway"]["interface_digest"] = "0" * 32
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
        stats["witness_sha256"] = ocaml_review.witness_sha256(rows)
    if change != "selection_sha256":
        stats["selection_sha256"] = ocaml_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = tmp_path / "new.json", tmp_path / "new.html"
    assert _invoke(saved, monkeypatch, output, html, *_LIVE) == 4
    assert not calls and not output.exists() and not html.exists()
