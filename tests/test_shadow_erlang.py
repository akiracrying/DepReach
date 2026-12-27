"""Rank only exact BEAM witnesses that belong to a reviewed Rebar installation."""
import json
from pathlib import Path

import pytest

from scripts import ci, erlang_review, shadow_candidates, shadow_provider
from tests.test_ci import read, write
from tests.test_ci_erlang_calls import _beam, _prepare
from tests.test_erlang_calls_native import _prepare as _prepare_multi
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


def test_preview_only_discloses_anonymous_features(tmp_path, monkeypatch, capsys):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    preview = _rank(saved, monkeypatch, capsys, "preview")
    assert preview["status"] == "preview" and preview["requests"] == 0 and not preview["omitted"]
    candidate, = preview["candidates"]
    _packet(preview["body"], [candidate])
    features = candidate["features"]
    assert features == dict(language="erlang", depth=3, duplicates=False, gaps=True,
                            path_status="witnessed", test_status="absent")
    assert shadow_provider.valid_features(features)
    assert not shadow_provider.valid_features(dict(features, language="rebar"))
    assert not shadow_provider.valid_features(dict(features, test_status="observed"))
    output = json.dumps(preview) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    stats = read(saved / "summary.json")["projects"][0]["erlang_calls"]
    digests = [item["beam_sha256"] for item in stats["modules"]]
    for private in ("TEST-Hex", "codec", "gateway", "hidden_", "rebar.lock", "call_ext_only",
                    stats["review_sha256"], stats["rebar_build_sha256"], stats["lock_sha256"], *digests):
        assert private not in output


@pytest.mark.parametrize("mode", ["unused", "dynamic", "missing", "private", "other"])
def test_no_candidate_without_a_reviewed_call_path(tmp_path, mode):
    argv = _prepare(tmp_path, mode=mode)
    assert ci.main(argv) == 1
    reason = "unreviewed_finding" if mode == "other" else "unconfirmed_target"
    assert shadow_candidates.collect(Path(argv[-1]), 1) == (1, [], {reason: 1})


def _two_reviews(tmp_path):
    argv = _prepare(tmp_path)
    snapshot = Path(argv[argv.index("--advisories") + 1])
    catalog = Path(argv[argv.index("--erlang-reviewed-targets") + 1])
    advisories, review = read(snapshot), read(catalog)
    advisories.append(dict(advisories[0], id="TEST-Second"))
    review["targets"].append(dict(review["targets"][0], advisory="TEST-Second"))
    write(snapshot, advisories)
    write(catalog, review)
    assert ci.main(argv) == 1
    return Path(argv[-1])


@pytest.mark.parametrize("case", ["missing", "verdict", "reverse"])
def test_model_cannot_change_the_scan_or_its_policy(tmp_path, monkeypatch, capsys, case):
    saved = _two_reviews(tmp_path)
    calls = [] if case == "missing" else _provider(monkeypatch, case)
    result = _rank(saved, monkeypatch, capsys, "comparison", *_LIVE)
    assert result["baseline_order"] == ["c1", "c2"]
    if case == "missing":
        assert result["requests"] == 0 and result["reason"] == "missing_credentials"
    else:
        assert len(calls) == 1
    if case == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == "error" and result["proposed_order"] == ["c1", "c2"]


def _reject(saved, summary, rows, monkeypatch, *, rehash=True):
    if rehash:
        summary["projects"][0]["erlang_calls"]["witness_sha256"] = erlang_review.witness_sha256(rows)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = saved.parent / "new.json", saved.parent / "new.html"
    assert _invoke(saved, monkeypatch, output, html, *_LIVE) == 4
    assert not calls and not output.exists() and not html.exists()


@pytest.mark.parametrize("damage", ["site", "predecessor", "unvisited"])
def test_multiple_advisories_must_describe_the_same_walk(tmp_path, monkeypatch, damage):
    saved = _two_reviews(tmp_path)
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["erlang_calls"]
    proof = rows[1]["erlang_call_evidence"]
    steps = proof["witnesses"][0]["steps"]
    if damage == "site":
        # A single opcode cannot resolve to two different overloads.
        steps[-1]["arity"] = 1
        stats["modules"][0]["functions"] = 2
        stats["visited"] = 4
    elif damage == "predecessor":
        steps[1]["offset"] += 12
    else:
        # Spare functions in an unrelated module cannot be the missed target.
        stats["modules"][-1]["functions"] = 2
        proof.update(witnesses=[], status="no_path_found", is_reachable=False)
        stats["counts"] = {"reachable": 1, "no_path_found": 1}
    _reject(saved, summary, rows, monkeypatch)


@pytest.mark.parametrize("damage", ["omitted_gap", "wrong_copy"])
def test_only_the_reviewed_alias_can_enter_the_queue(tmp_path, monkeypatch, damage):
    # Reuse the two-installation Rebar lock with authored bytecode, without OTP.
    modules = {"main": _beam("main", "run", remote=("gateway", "forward")),
               "gateway": _beam("gateway", "forward", remote=("codec", "encode")),
               "codec": _beam("codec", "encode")}
    argv = _prepare_multi(tmp_path, modules, duplicate=True)
    catalog = Path(argv[argv.index("--erlang-reviewed-targets") + 1])
    review = read(catalog)
    review["targets"][0]["arity"] = 0
    write(catalog, review)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    code, candidates, omitted = shadow_candidates.collect(saved, 8)
    candidate, = candidates
    assert code == 1 and not omitted and candidate["features"]["duplicates"] and candidate["features"]["gaps"]
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    row, = rows
    proof = row["erlang_call_evidence"]
    witness, = proof["witnesses"]
    assert row["component_refs"][candidate["instance_index"] - 1] == witness["component_ref"]
    if damage == "omitted_gap":
        proof["reasons"].remove("unreviewed_instances")
        summary["projects"][0]["erlang_calls"]["status"] = "analyzed"
    else:
        other, = set(row["component_refs"]) - {witness["component_ref"]}
        witness["component_ref"] = witness["steps"][-1]["component_ref"] = other
    _reject(saved, summary, rows, monkeypatch)


@pytest.mark.parametrize("reason", [
    "unreviewed_instances", "call_node_limit", "call_edge_limit", "call_depth_limit", "unseen",
])
def test_singleton_without_a_path_cannot_claim_extra_limitations(tmp_path, monkeypatch, reason):
    argv = _prepare(tmp_path, mode="dynamic")
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    rows[0]["erlang_call_evidence"]["reasons"] = [reason]
    summary["projects"][0]["erlang_calls"]["reasons"] = [] if reason == "unreviewed_instances" else [reason]
    _reject(saved, summary, rows, monkeypatch)


@pytest.mark.parametrize("damage", [
    "policy", "graph", "receipt", "lock", "scope", "otp", "visited", "module_order", "digest",
    "casefold", "owner", "entry", "offset", "end", "adjacent", "opcode", "local", "arity", "overload", "other_beam",
    "runtime", "terminal", "ref", "reserved", "repeated", "witness_sha256",
])
def test_inconsistent_evidence_is_rejected_before_provider_access(tmp_path, monkeypatch, damage):
    argv = _prepare(tmp_path)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    project, = summary["projects"]
    stats = project["erlang_calls"]
    modules = stats["modules"]
    proof = rows[0]["erlang_call_evidence"]
    witness, = proof["witnesses"]
    entry, middle, leaf = witness["steps"]
    if damage == "policy":
        summary["policy"]["fail_on"] = "never"
    elif damage == "graph":
        project["rebar_build"]["graph"] = False
    elif damage in ("receipt", "lock", "witness_sha256"):
        key = {"receipt": "rebar_build_sha256", "lock": "lock_sha256"}.get(damage, damage)
        stats[key] = "f" * 64
    elif damage == "scope":
        stats["scope"] = "erlang_beam_static_v2"
    elif damage == "otp":
        stats["otp"] = 28
    elif damage == "visited":
        stats["visited"] = 4
    elif damage == "module_order":
        modules.reverse()
    elif damage == "digest":
        modules[0]["beam_sha256"] = leaf["beam_sha256"] = middle["beam_sha256"]
    elif damage == "casefold":
        modules.insert(0, dict(modules[0], module="coDec", beam_sha256="b" * 64))
    elif damage == "owner":
        modules[-1]["component_ref"] = entry["component_ref"] = middle["component_ref"]
    elif damage == "entry":
        entry["function"] = "other"
    elif damage == "offset":
        middle["offset"] = 7
    elif damage == "end":
        middle["offset"] = (4 << 20) - 1
    elif damage == "adjacent":
        stats["visited"] += 1
        modules[1]["functions"] += 1
        witness["steps"].insert(2, dict(middle, function="helper", offset=9))
        middle["opcode"] = "call_only"
    elif damage == "opcode":
        middle["opcode"] = "apply"
    elif damage == "local":
        middle["opcode"] = "call_only"
    elif damage == "arity":
        leaf["arity"] = False
    elif damage == "overload":
        leaf["arity"] = 1
    elif damage == "other_beam":
        entry["beam_sha256"] = middle["beam_sha256"]
    elif damage == "runtime":
        proof["runtime_proven"] = True
    elif damage == "terminal":
        leaf["offset"] = 9
    elif damage == "ref":
        witness["component_ref"] = middle["component_ref"]
    elif damage == "reserved":
        middle["function"] = "module_info"
    else:
        proof["witnesses"].append(witness)
    _reject(saved, summary, rows, monkeypatch, rehash=damage not in ("overload", "witness_sha256"))
