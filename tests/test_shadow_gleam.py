"""Reconcile saved Gleam BEAM witnesses with the approved production graph before ranking."""
import json
from pathlib import Path

import pytest

from scripts import ci, erlang_review, shadow_candidates, shadow_provider
from tests.gleam_calls_example import prepare
from tests.gleam_fixtures import prepare as inventory
from tests.test_ci import read, write
from tests.test_ci_erlang_calls import _beam, _digest
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


pytestmark = pytest.mark.usefixtures("no_credentials")


def _scan(tmp_path, case="reachable", *, second=False):
    argv = prepare(tmp_path, case)
    if second:
        catalog = tmp_path / "review.json"
        source = tmp_path / "osv.json"
        review, advisories = read(catalog), read(source)
        advisories.append(dict(advisories[0], id="TEST-2", aliases=[]))
        review["targets"].append(dict(review["targets"][0], advisory="TEST-2"))
        write(source, advisories)
        write(catalog, review)
    assert ci.main(argv) == 1
    return Path(argv[-1])


def test_gleam_preview_only_exposes_anonymous_queue_features(tmp_path, monkeypatch, capsys):
    saved = _scan(tmp_path)
    result = _rank(saved, monkeypatch, capsys, "preview")
    assert result["status"] == "preview" and result["requests"] == 0 and not result["omitted"]
    candidate, = result["candidates"]
    _packet(result["body"], [candidate])
    features = candidate["features"]
    assert features == dict(language="gleam", depth=3, duplicates=False, gaps=True,
                            path_status="witnessed", test_status="absent")
    assert shadow_provider.valid_features(features)
    assert not shadow_provider.valid_features(dict(features, language="hex"))
    assert not shadow_provider.valid_features(dict(features, test_status="observed"))
    assert not shadow_provider.valid_features(dict(features, path_status="unconfirmed"))
    project, = read(saved / "summary.json")["projects"]
    stats = project["gleam_calls"]
    output = json.dumps(result) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    for private in ("manifest.toml", "gleam.toml", "gateway", "testkit", "codec", "private_service",
                    "call_ext_only", "1.19.2", project["manifest_sha256"], stats["review_sha256"],
                    stats["gleam_build_sha256"], stats["lock_sha256"], stats["witness_sha256"]):
        assert private not in output
    assert all(item["beam_sha256"] not in output for item in stats["modules"])


@pytest.mark.parametrize("case,status", [
    ("unused", "no_path_found"), ("shortcut", "unknown"), ("private", "unknown"),
    ("unresolved", "unknown"), ("other", "unsupported"),
])
def test_unconfirmed_gleam_targets_do_not_enter_the_queue(tmp_path, case, status):
    saved = _scan(tmp_path, case)
    row, = read(saved / "findings.json")
    proof = row["gleam_call_evidence"]
    assert proof["status"] == status and proof["is_reachable"] is (False if status == "no_path_found" else None)
    reason = "unreviewed_finding" if status == "unsupported" else "unconfirmed_target"
    assert shadow_candidates.collect(saved, 8) == (1, [], {reason: 1})


@pytest.mark.parametrize("mode", ["missing", "verdict", "reverse"])
def test_model_cannot_change_gleam_evidence_or_policy_exit(tmp_path, monkeypatch, capsys, mode):
    saved = _scan(tmp_path, second=True)
    calls = [] if mode == "missing" else _provider(monkeypatch, mode)
    result = _rank(saved, monkeypatch, capsys, "rank", *_LIVE)
    assert result["baseline_order"] == ["c1", "c2"]
    if mode == "missing":
        assert result["requests"] == 0 and result["reason"] == "missing_credentials"
    else:
        assert result["requests"] == len(calls) == 1
    if mode == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == "error" and result["proposed_order"] == result["baseline_order"]


def _reject(saved, summary, rows, monkeypatch, *, rehash=True):
    # Keep both copies and their public digests consistent so deeper checks must catch the change.
    if rehash:
        summary["projects"][0]["gleam_calls"]["witness_sha256"] = erlang_review.witness_sha256(rows, gleam=True)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    before = snapshot(saved)
    calls = _provider(monkeypatch, "reverse")
    output, page = saved.parent / "new.json", saved.parent / "new.html"
    assert _invoke(saved, monkeypatch, output, page, *_LIVE) == 4
    assert not calls and not output.exists() and not page.exists() and snapshot(saved) == before


@pytest.mark.parametrize("damage", [
    "entry", "arity", "entry_owner", "shortcut", "development", "other_beam", "gap", "runtime",
    "scope", "policy", "otp", "compiler", "backend", "mix", "erlang", "digest", "receipt", "lock",
    "module_info", "behaviour_info", "pass@1", "generated", "module", "offset", "local", "terminal",
    "unvisited", "module_order", "witness_sha256",
])
def test_inconsistent_gleam_evidence_stops_before_provider_access(tmp_path, monkeypatch, damage):
    saved = _scan(tmp_path, second=True)
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    project, = summary["projects"]
    stats = project["gleam_calls"]
    modules = {item["module"]: item for item in stats["modules"]}
    if damage == "scope":
        stats["scope"] = "erlang_beam_static_v1"
    elif damage == "policy":
        summary["policy"]["fail_on"] = "never"
    elif damage == "otp":
        stats["otp"] = 28
    elif damage == "compiler":
        stats["gleam_version"] = "1.18.0"
    elif damage == "backend":
        stats["backend"] = "javascript"
    elif damage == "mix":
        stats["mix_build_sha256"] = stats.pop("gleam_build_sha256")
    elif damage == "erlang":
        project["erlang_calls"] = stats
    elif damage == "digest":
        stats["review_sha256"] = "invalid"
    elif damage == "receipt":
        stats["gleam_build_sha256"] = "d" * 64
    elif damage == "lock":
        stats["lock_sha256"] = project["manifest_sha256"]
    elif damage == "unvisited":
        stats["visited"] = 2
    elif damage == "module_order":
        stats["modules"].reverse()
    elif damage == "witness_sha256":
        stats["witness_sha256"] = "d" * 64
    for row in rows:
        proof = row["gleam_call_evidence"]
        path, = proof["witnesses"]
        entry, middle, leaf = path["steps"]
        if damage == "entry":
            stats["entry"]["function"] = entry["function"] = "start"
        elif damage == "arity":
            stats["entry"]["arity"] = entry["arity"] = 1
        elif damage == "entry_owner":
            modules["app"]["component_ref"] = entry["component_ref"] = middle["component_ref"]
        elif damage == "shortcut":
            # The target is installed and approved but is not a main root.
            path["steps"] = [entry, leaf]
        elif damage == "development":
            ref, = project["gleam_build"]["roots"]["dev"]
            modules["gateway"]["component_ref"] = middle["component_ref"] = ref
        elif damage == "other_beam":
            middle["beam_sha256"] = entry["beam_sha256"]
        elif damage == "gap":
            stats["status"] = "incomplete"
            proof["reasons"] = stats["reasons"] = ["protocol_dispatch"]
        elif damage == "runtime":
            proof["runtime_proven"] = True
        elif damage in ("module_info", "behaviour_info", "pass@1"):
            middle["function"] = damage
        elif damage == "generated":
            middle["function"] = "-pass/0-fun-1-"
        elif damage == "module":
            modules["gateway"]["module"] = middle["module"] = "gateway@@nested"
        elif damage == "offset":
            middle["offset"] = 7
        elif damage == "local":
            middle["opcode"] = "call_only"
        elif damage == "terminal":
            leaf["offset"] = 9
    _reject(saved, summary, rows, monkeypatch, rehash=damage != "witness_sha256")


@pytest.mark.parametrize("case", ["dev", "private", "unknown"])
def test_valid_inventory_cannot_borrow_a_call_review_from_another_graph(tmp_path, monkeypatch, case):
    original = _scan(tmp_path / "approved")
    argv = inventory(tmp_path / "changed", case)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    project, = summary["projects"]
    stats = read(original / "summary.json")["projects"][0]["gleam_calls"]
    stats.update(lock_sha256=project["input_sha256"], gleam_build_sha256=project["gleam_build"]["build_sha256"])
    project["gleam_calls"] = stats
    rows[0]["gleam_call_evidence"] = read(original / "findings.json")[0]["gleam_call_evidence"]
    _reject(saved, summary, rows, monkeypatch)


@pytest.mark.parametrize("damage", ["extra_visit", "development_module"])
def test_unvisited_modules_still_require_valid_owners(tmp_path, monkeypatch, damage):
    argv = prepare(tmp_path)
    review = read(tmp_path / "review.json")
    review["modules"] = [item for item in review["modules"] if item["app"] != "gateway"]
    write(tmp_path / "review.json", review)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    assert shadow_candidates.collect(saved, 8) == (1, [], {"unconfirmed_target": 1})
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    project, = summary["projects"]
    stats = project["gleam_calls"]
    if damage == "extra_visit":
        # A missing gateway prevents reaching any of the codec functions.
        stats["modules"][-1]["functions"] = 2
        stats["visited"] = 2
    else:
        ref, = project["gleam_build"]["roots"]["dev"]
        digest = _digest(tmp_path / "modules" / "gateway.beam")
        stats["modules"].append({"module": "gateway", "component_ref": ref, "beam_sha256": digest, "functions": 1})
    _reject(saved, summary, rows, monkeypatch)


def test_sibling_root_cannot_replace_a_same_owner_helper(tmp_path, monkeypatch):
    argv = prepare(tmp_path)
    # Give both gateway and testkit a direct production edge to the codec.
    # A call inside gateway is valid. A call from gateway into testkit is not.
    declaration = Path(argv[0]) / "gleam.toml"
    declaration.write_bytes(declaration.read_bytes().replace(b"[dev_dependencies]\n", b""))
    approval = tmp_path / "approval.json"
    write(approval, dict(read(approval), project_sha256=_digest(declaration)))
    folder = tmp_path / "modules"
    bridge, helper = folder / "gateway.beam", folder / "gateway@helper.beam"
    bridge.write_bytes(_beam("gateway", "pass", remote=("gateway@helper", "wrap")))
    helper.write_bytes(_beam("gateway@helper", "wrap", remote=("codec@decoder", "read")))
    review = read(tmp_path / "review.json")
    review["gleam_build_sha256"] = _digest(approval)
    review["modules"][1]["sha256"] = _digest(bridge)
    review["modules"].append({"module": "gateway@helper", "app": "gateway", "sha256": _digest(helper)})
    write(tmp_path / "review.json", review)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    code, candidates, omitted = shadow_candidates.collect(saved, 8)
    candidate, = candidates
    assert code == 1 and not omitted and candidate["features"]["depth"] == 4
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    project, = summary["projects"]
    stats = project["gleam_calls"]
    step = rows[0]["gleam_call_evidence"]["witnesses"][0]["steps"][2]
    owner = next(item for item in stats["modules"] if item["module"] == step["module"])
    sibling, = set(project["gleam_build"]["roots"]["main"]) - {step["component_ref"]}
    owner["component_ref"] = step["component_ref"] = sibling
    _reject(saved, summary, rows, monkeypatch)
