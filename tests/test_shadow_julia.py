"""Only corroborated Julia witnesses may contribute anonymized priority signals."""
import json
from pathlib import Path

import pytest

from scripts import ci, julia_review, shadow_candidates, shadow_provider
from tests.test_ci import read, write
from tests.test_ci_julia_calls import _prepare
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


def _scan(tmp_path, case="direct"):
    argv = _prepare(tmp_path, case=case)
    assert ci.main(argv) == 1
    return Path(argv[-1])


def test_queue_receives_no_module_symbols_or_release_identity(tmp_path, monkeypatch, capsys):
    saved = _scan(tmp_path)
    preview = _rank(saved, monkeypatch, capsys, "preview")
    assert preview["status"] == "preview" and preview["requests"] == 0 and not preview["omitted"]
    candidate, = preview["candidates"]
    _packet(preview["body"], [candidate])
    features = candidate["features"]
    assert features["language"] == "julia" and features["path_status"] == "witnessed"
    assert shadow_provider.valid_features(features)
    stats = read(saved / "summary.json")["projects"][0]["julia_calls"]
    output = json.dumps(preview) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    for private in ("TEST-Julia", "Gateway", "Codec_jll", "Demo.jl", "Manifest.toml", "uuid=", "helper",
                    stats["review_sha256"], stats["calls_sha256"], stats["selection_sha256"]):
        assert private not in output
    for unit in stats["units"]:
        assert unit["sha256"] not in output
        assert all(binding not in output for binding in unit["visited_bindings"])


@pytest.mark.parametrize("case", ["alternate", "typed", "other"])
def test_unconfirmed_methods_stay_out_of_rank(tmp_path, case):
    saved = _scan(tmp_path, case)
    reason = "unreviewed_finding" if case == "other" else "unconfirmed_target"
    assert shadow_candidates.collect(saved, 8) == (1, [], {reason: 1})


@pytest.mark.parametrize("mode", ["missing", "verdict", "reverse"])
def test_optional_model_only_changes_proposed_order(tmp_path, mode, monkeypatch, capsys):
    argv = _prepare(tmp_path)
    snapshot, catalog = tmp_path / "snapshot.json", tmp_path / "review.json"
    advisories, review = read(snapshot), read(catalog)
    advisories.append(dict(advisories[0], id="TEST-Second"))
    review["targets"].append(dict(review["targets"][0], advisory="TEST-Second"))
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


@pytest.mark.parametrize("change", ["target", "line", "call", "arity", "binding", "owner", "namespace",
                                     "duplicate", "entry", "extra", "visited", "module", "hash", "exports",
                                     "julia_version", "julia_build_sha256", "manifest_sha256", "selection_sha256",
                                     "witness_sha256", "calls_sha256", "header", "overlap", "unterminated"])
def test_drift_rejected_before_provider_even_with_new_report_digests(tmp_path, change, monkeypatch):
    saved = _scan(tmp_path)
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["julia_calls"]
    units = {unit["module"]: unit for unit in stats["units"]}
    steps = rows[0]["julia_call_evidence"]["witnesses"][0]["steps"]
    if change == "target":
        steps[-1]["symbol"] = "other"
    elif change == "line":
        steps[2]["line"] -= 1
    elif change == "call":
        steps[1]["call_line"] += 1
    elif change == "arity":
        steps[-1]["arity"] = 2
    elif change == "binding":
        units["Gateway"]["visited_bindings"][0] = "1" * 64
    elif change == "owner":
        steps[2]["component_ref"] = None
    elif change == "namespace":
        steps[0]["namespace"] = None
    elif change == "duplicate":
        units["Gateway"]["visited_bindings"] *= 2
    elif change == "entry":
        stats["entry"]["line"] -= 1
    elif change == "extra":
        steps[0]["file"] = "private.jl"
    elif change == "visited":
        stats["visited"] += 1
    elif change == "module":
        units["Gateway"]["module"] = "Other"
    elif change == "hash":
        units["Gateway"]["sha256"] = "0" * 64
    elif change == "exports":
        units["Codec_jll"]["exports"] = ["other"]
    elif change == "header":
        units["Codec_jll"]["lines"] = 4
    elif change in {"overlap", "unterminated"}:
        # Replace even the incoming binding. A method still cannot call on a
        # different declaration or take the line needed to close the module.
        index = 1 if change == "overlap" else 2
        caller, callee = steps[index:index + 2]
        bindings = units[callee["module"]]["visited_bindings"]
        slot = bindings.index(julia_review.binding(callee, caller))
        caller["call_line"] = callee["line"] if index == 1 else units["Gateway"]["lines"] - 1
        bindings[slot] = julia_review.binding(callee, caller)
    else:
        stats[change] = "invalid"
    if change != "witness_sha256":
        stats["witness_sha256"] = julia_review.witness_sha256(rows)
    if change != "selection_sha256":
        stats["selection_sha256"] = julia_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = tmp_path / "new.json", tmp_path / "new.html"
    assert _invoke(saved, monkeypatch, output, html, *_LIVE) == 4
    assert not calls and not output.exists() and not html.exists()
