"""Reconcile reviewed Elixir BEAM paths with the saved Mix selection before ranking."""
import json
from pathlib import Path

import pytest

from scripts import ci, erlang_review, shadow_candidates, shadow_provider
from tests.test_ci import read, write
from tests.test_ci_elixir_calls import _prepare
from tests.test_ci_erlang_calls import _prepare as _erlang
from tests.test_ci_hex import _pin
from tests.test_ci_mix_build import _package, _sha
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


def _scan(argv):
    assert ci.main(argv) == 1
    return Path(argv[-1])


def test_preview_preserves_the_path_without_disclosing_mix_or_beam_names(tmp_path, monkeypatch, capsys):
    saved = _scan(_prepare(tmp_path))
    preview = _rank(saved, monkeypatch, capsys, "preview")
    assert preview["status"] == "preview" and preview["requests"] == 0 and not preview["omitted"]
    candidate, = preview["candidates"]
    _packet(preview["body"], [candidate])
    features = candidate["features"]
    assert features == dict(language="elixir", depth=3, duplicates=False, gaps=True,
                            path_status="witnessed", test_status="absent")
    assert shadow_provider.valid_features(features)
    assert not shadow_provider.valid_features(dict(features, language="mix"))
    assert not shadow_provider.valid_features(dict(features, path_status="unconfirmed"))
    assert not shadow_provider.valid_features(dict(features, test_status="observed"))
    project, = read(saved / "summary.json")["projects"]
    stats = project["elixir_calls"]
    row, = read(saved / "findings.json")
    output = json.dumps(preview) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    for private in (row["cve"], "public_codec", "private_gateway", "local_codec", "gateway", "mix.lock",
                    "mix.exs", "call_ext_only", project["manifest_sha256"], stats["review_sha256"],
                    stats["mix_build_sha256"], stats["lock_sha256"], stats["witness_sha256"]):
        assert private not in output
    for item in stats["modules"]:
        assert item["module"] not in output and item["beam_sha256"] not in output


@pytest.mark.parametrize("case,status", [
    ("unused", "no_path_found"), ("dynamic", "unknown"), ("missing", "unknown"), ("private", "unknown"),
    ("other", "unsupported"),
])
def test_only_positive_reviewed_elixir_paths_can_enter_the_queue(tmp_path, case, status):
    saved = _scan(_prepare(tmp_path, case=case))
    row, = read(saved / "findings.json")
    proof = row["elixir_call_evidence"]
    assert proof["status"] == status
    assert proof["is_reachable"] is (False if status == "no_path_found" else None)
    reason = "unreviewed_finding" if status == "unsupported" else "unconfirmed_target"
    assert shadow_candidates.collect(saved, 8) == (1, [], {reason: 1})


@pytest.mark.parametrize("reason", ["protocol_dispatch", "generated_function"])
@pytest.mark.parametrize("language", ["elixir", "erlang"])
def test_compiler_limits_belong_only_to_the_elixir_profile(tmp_path, language, reason):
    elixir = language == "elixir"
    saved = _scan(_prepare(tmp_path, case="dynamic") if elixir else _erlang(tmp_path, mode="dynamic"))
    # Model a saved walk stopped by a different compiler-specific limitation.
    # Recompute the digest so the validator must check the profile itself.
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0][language + "_calls"]
    stats["reasons"] = rows[0][language + "_call_evidence"]["reasons"] = [reason]
    stats["witness_sha256"] = erlang_review.witness_sha256(rows, elixir=elixir)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    if elixir:
        assert shadow_candidates.collect(saved, 8) == (1, [], {"unconfirmed_target": 1})
    else:
        with pytest.raises(ValueError, match="invalid_reachability_evidence"):
            shadow_candidates.collect(saved, 8)


def _two_reviews(tmp_path):
    argv = _prepare(tmp_path)
    snapshot = Path(argv[argv.index("--advisories") + 1])
    catalog = Path(argv[argv.index("--elixir-reviewed-targets") + 1])
    advisories, review = read(snapshot), read(catalog)
    first = next(item for item in advisories if item["id"] == review["targets"][0]["advisory"])
    advisories.append(dict(first, id="TEST-Second"))
    review["targets"].append(dict(review["targets"][0], advisory="TEST-Second"))
    write(snapshot, advisories)
    write(catalog, review)
    return _scan(argv)


@pytest.mark.parametrize("mode", ["missing", "verdict", "reverse"])
def test_model_response_cannot_change_mix_verdict_or_scan_exit(tmp_path, mode, monkeypatch, capsys):
    saved = _two_reviews(tmp_path)
    calls = [] if mode == "missing" else _provider(monkeypatch, mode)
    result = _rank(saved, monkeypatch, capsys, "rank", *_LIVE)
    assert result["baseline_order"] == ["c1", "c2"]
    if mode == "missing":
        assert result["requests"] == 0 and result["reason"] == "missing_credentials"
    else:
        assert len(calls) == 1
    if mode == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == "error" and result["proposed_order"] == result["baseline_order"]


def _reject(saved, summary, rows, monkeypatch, *, rehash=True):
    if rehash:
        summary["projects"][0]["elixir_calls"]["witness_sha256"] = erlang_review.witness_sha256(rows, elixir=True)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = saved.parent / "new.json", saved.parent / "new.html"
    assert _invoke(saved, monkeypatch, output, html, *_LIVE) == 4
    assert not calls and not output.exists() and not html.exists()


def _extend_selection(tmp_path, extra, roots, edges):
    argv = _prepare(tmp_path)
    lock = Path(argv[0]) / "mix.lock"
    approval = Path(argv[argv.index("--mix-build") + 1])
    catalog = Path(argv[argv.index("--elixir-reviewed-targets") + 1])
    build, review = read(approval), read(catalog)
    text = lock.read_text(encoding="utf-8")
    pins = ",".join(_pin(*pin) for pin in extra)
    lock.write_text(text.replace("%{", "%{" + pins + ","), encoding="utf-8")
    build["public_packages"].extend(_package(alias, name) for alias, name, _ in extra)
    build["roots"] = roots
    build["edges"].extend(edges)
    build["lock_sha256"] = _sha(lock)
    write(approval, build)
    review.update(lock_sha256=_sha(lock), mix_build_sha256=_sha(approval))
    write(catalog, review)
    return _scan(argv)


@pytest.mark.parametrize("links", [64, 65])
def test_dependency_display_limit_does_not_change_the_reviewed_call(tmp_path, links):
    chain = [f"wrapper_{i}" for i in range(links - 2)] + ["private_gateway"]
    pins, edges = [], []
    for parent, child in zip(chain, chain[1:]):
        package = "gateway" if child == "private_gateway" else child
        dep = f'{{:{child}, "~> 1.0", [hex: :{package}, repo: "hexpm", optional: false]}}'
        pins.append((parent, parent, dep))
        edges.append({"from": parent, "to": child})
    saved = _extend_selection(tmp_path, pins, [chain[0]], edges)
    row, = read(saved / "findings.json")
    path, = row["dependency_paths"]
    assert path["status"] == ("resolved" if links == 64 else "unknown")
    assert path["reasons"] == ([] if links == 64 else ["path_depth_limit"])
    assert row["elixir_call_evidence"]["status"] == "reachable"
    code, candidates, omitted = shadow_candidates.collect(saved, 8)
    candidate, = candidates
    assert code == 1 and not omitted and candidate["features"]["depth"] == 3 and candidate["features"]["gaps"]


@pytest.mark.parametrize("damage", ["omit_gap", "wrong_installation"])
def test_a_second_mix_alias_cannot_inherit_the_first_witness(tmp_path, monkeypatch, damage):
    saved = _extend_selection(tmp_path, [("second_copy", "public_codec", "")],
                              ["private_gateway", "second_copy"], [])
    code, candidates, omitted = shadow_candidates.collect(saved, 8)
    candidate, = candidates
    assert code == 1 and not omitted and candidate["features"]["duplicates"] and candidate["features"]["gaps"]
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    row, = rows
    proof = row["elixir_call_evidence"]
    witness, = proof["witnesses"]
    assert row["component_refs"][candidate["instance_index"] - 1] == witness["component_ref"]
    if damage == "omit_gap":
        proof["reasons"].remove("unreviewed_instances")
        summary["projects"][0]["elixir_calls"]["status"] = "analyzed"
    else:
        other, = set(row["component_refs"]) - {witness["component_ref"]}
        witness["component_ref"] = witness["steps"][-1]["component_ref"] = other
    _reject(saved, summary, rows, monkeypatch)


@pytest.mark.parametrize("damage", [
    "policy", "graph", "receipt", "rebar", "lock", "manifest", "scope", "otp", "visited", "module_order",
    "owner", "entry", "offset", "opcode", "local", "arity", "other_beam", "runtime", "terminal", "ref",
    "module_info", "__info__", "__protocol__", "__impl__", "-inlined-run/0-", "MACRO-expand",
    "erlang_module", "lowercase", "repeated", "witness_sha256",
])
def test_inconsistent_elixir_evidence_never_reaches_a_provider(tmp_path, monkeypatch, damage):
    saved = _scan(_prepare(tmp_path))
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    project, = summary["projects"]
    stats = project["elixir_calls"]
    modules = stats["modules"]
    proof = rows[0]["elixir_call_evidence"]
    witness, = proof["witnesses"]
    entry, middle, leaf = witness["steps"]
    if damage == "policy":
        summary["policy"]["fail_on"] = "never"
    elif damage == "graph":
        project["mix_build"]["graph"] = True
    elif damage == "rebar":
        stats["rebar_build_sha256"] = stats.pop("mix_build_sha256")
    elif damage in ("receipt", "lock", "witness_sha256"):
        key = {"receipt": "mix_build_sha256", "lock": "lock_sha256"}.get(damage, damage)
        stats[key] = "f" * 64
    elif damage == "manifest":
        project["manifest_sha256"] = None
    elif damage == "scope":
        stats["scope"] = "erlang_beam_static_v1"
    elif damage == "otp":
        stats["otp"] = 28
    elif damage == "visited":
        stats["visited"] = 2
    elif damage == "module_order":
        modules.reverse()
    elif damage == "owner":
        modules[0]["component_ref"] = entry["component_ref"] = middle["component_ref"]
    elif damage == "entry":
        entry["function"] = stats["entry"]["function"] = "__info__"
    elif damage == "offset":
        middle["offset"] = 7
    elif damage == "opcode":
        middle["opcode"] = "apply"
    elif damage == "local":
        middle["opcode"] = "call_only"
    elif damage == "arity":
        leaf["arity"] = False
    elif damage == "other_beam":
        entry["beam_sha256"] = middle["beam_sha256"]
    elif damage == "runtime":
        proof["runtime_proven"] = True
    elif damage == "terminal":
        leaf["offset"] = 9
    elif damage == "ref":
        witness["component_ref"] = middle["component_ref"]
    elif damage in ("erlang_module", "lowercase"):
        owner = next(item for item in modules if item["module"] == middle["module"])
        owner["module"] = middle["module"] = "bridge" if damage == "erlang_module" else "Elixir.Sample.bridge"
        modules.sort(key=lambda item: item["module"])
    elif damage == "repeated":
        proof["witnesses"].append(witness)
    else:
        middle["function"] = damage
    _reject(saved, summary, rows, monkeypatch, rehash=damage != "witness_sha256")
