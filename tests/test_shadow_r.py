"""Only reviewed, version-bound R calls can become anonymous ranking candidates."""
import json
from pathlib import Path

import pytest

from scripts import ci, r_review, shadow_candidates, shadow_provider
from tests.test_ci import read, write
from tests.test_ci_r_calls import _CODEC, _GATEWAY, _digest, _prepare, _unit
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


def _saved(root, *, mode="transitive", second=False):
    argv = _prepare(root, mode=mode)
    if second:
        catalog = Path(argv[argv.index("--r-reviewed-targets") + 1])
        review = read(catalog)
        snapshot = Path(argv[argv.index("--advisories") + 1])
        records = read(snapshot)
        records.append(dict(records[0], id="TEST-Second"))
        review["targets"].append(dict(review["targets"][0], advisory="TEST-Second"))
        write(snapshot, records)
        write(catalog, review)
    assert ci.main(argv) == 1
    return Path(argv[-1])


def test_preview_only_discloses_anonymous_features(tmp_path, monkeypatch, capsys):
    saved = _saved(tmp_path)
    preview = _rank(saved, monkeypatch, capsys, "preview")
    assert preview["status"] == "preview" and preview["requests"] == 0 and not preview["omitted"]
    candidate, = preview["candidates"]
    _packet(preview["body"], [candidate])
    features = candidate["features"]
    assert features == dict(language="r", depth=3, duplicates=False, gaps=True,
                            path_status="witnessed", test_status="absent")
    assert shadow_provider.valid_features(features)
    assert not shadow_provider.valid_features(dict(features, language="renv"))
    assert not shadow_provider.valid_features(dict(features, test_status="observed"))
    assert not shadow_provider.valid_features(dict(features, path_status="unconfirmed"))
    output = json.dumps(preview) + (tmp_path / "preview.html").read_text(encoding="utf-8")
    stats = read(saved / "summary.json")["projects"][0]["r_calls"]
    digests = [item["sha256"] for item in stats["units"]]
    for private in ("TEST-CRAN", "Codec", "Gateway", "renv.lock", "privateFile.R", "secretMarker", "forward", "encode",
                    stats["review_sha256"], stats["renv_build_sha256"], stats["calls_sha256"],
                    stats["selection_sha256"], stats["lock_sha256"], *digests):
        assert private not in output


@pytest.mark.parametrize("mode", ["unused", "lazy", "dispatch", "private", "unreviewed"])
def test_absent_or_uncertain_path_is_never_a_candidate(tmp_path, mode):
    saved = _saved(tmp_path, mode=mode)
    reason = "unreviewed_finding" if mode == "unreviewed" else "unconfirmed_target"
    assert shadow_candidates.collect(saved, 1) == (1, [], {reason: 1})


@pytest.mark.parametrize("qualified", [True, False])
def test_same_package_calls_across_two_selected_source_files(tmp_path, qualified):
    argv = _prepare(tmp_path)
    src, calls, catalog = tmp_path / "src", tmp_path / "calls.json", tmp_path / "review.json"
    capture, review = read(calls), read(catalog)
    name = "Gateway::helper" if qualified else "helper"
    capture["units"][1] = _unit(src, "gateway.R", _GATEWAY, ["forward"],
                                 f"forward <- function(x) {name}(x)\n")
    capture["units"].append(_unit(src, "helper.R", _GATEWAY, ["helper"] if qualified else [],
                                  "helper <- function(x) Codec::encode(x)\n"))
    write(calls, capture)
    review["calls_sha256"] = _digest(calls)
    write(catalog, review)
    assert ci.main(argv) == 1
    code, candidates, omitted = shadow_candidates.collect(Path(argv[-1]), 1)
    candidate, = candidates
    assert code == 1 and not omitted and candidate["features"]["depth"] == 4


@pytest.mark.parametrize("case", ["missing", "verdict", "reverse"])
def test_provider_opinions_leave_the_scan_and_policy_intact(tmp_path, monkeypatch, capsys, case):
    saved = _saved(tmp_path, second=True)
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


def _reject(saved, summary, rows, monkeypatch, *, unchanged=None):
    stats = summary["projects"][0]["r_calls"]
    if unchanged != "witness":
        stats["witness_sha256"] = r_review.witness_sha256(rows)
    if unchanged != "selection":
        stats["selection_sha256"] = r_review.selection_sha256(stats)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    output, html = saved.parent / "new.json", saved.parent / "new.html"
    assert _invoke(saved, monkeypatch, output, html, *_LIVE) == 4
    assert not calls and not output.exists() and not html.exists()


@pytest.mark.parametrize("case", ["restricted", "private", "alternate_root", "unseen_dynamic"])
def test_visited_respects_callable_exports_and_alternate_package_edges(tmp_path, monkeypatch, case):
    argv = _prepare(tmp_path)
    src, calls, catalog = tmp_path / "src", tmp_path / "calls.json", tmp_path / "review.json"
    capture, review = read(calls), read(catalog)
    units = capture["units"]
    # An explicitly selected entry can have a name excluded from static calls.
    body = "Gateway::forward(x)"
    if case in ("private", "alternate_root"):
        units[1]["exports"] = []
        body = "x"
        if case == "alternate_root":
            build = tmp_path / "build.json"
            write(build, dict(read(build), roots=["Gateway", "Codec"]))
            review["renv_build_sha256"] = _digest(build)
            body = "Codec::encode(x)"
    else:
        unit = _unit(src, "methods.R", _CODEC, ["UseMethod"], "UseMethod <- function(x) x\n")
        units.append(unit)
        if case == "unseen_dynamic":
            review["targets"][0].update(symbol="UseMethod", sha256=unit["sha256"])
    units[0] = _unit(src, "privateFile.R", None, [], f"UseMethod <- function(x) {body}\n")
    review["entry"].update(symbol="UseMethod", sha256=units[0]["sha256"])
    write(calls, capture)
    write(catalog, dict(review, calls_sha256=_digest(calls)))
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    _, candidates, _ = shadow_candidates.collect(saved, 1)
    assert bool(candidates) == (case in ("restricted", "alternate_root"))
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["r_calls"]
    assert stats["visited"] == {"private": 1, "alternate_root": 2}.get(case, 3)
    stats["visited"] += 1
    _reject(saved, summary, rows, monkeypatch)


@pytest.mark.parametrize("damage", ["missing", "dynamic"])
def test_witness_limit_needs_another_reachable_export_in_the_same_package(tmp_path, monkeypatch, damage):
    argv = _prepare(tmp_path)
    src, calls, catalog = tmp_path / "src", tmp_path / "calls.json", tmp_path / "review.json"
    capture, review = read(calls), read(catalog)
    names = list("abcdefghi")
    body = "; ".join(f"Codec::{name}(x)" for name in names)
    implementation = "".join(f"{name} <- function(x) x\n" for name in names)
    capture["units"][1] = _unit(src, "gateway.R", _GATEWAY, ["forward"],
                                 "forward <- function(x) { " + body + " }\n")
    capture["units"][2] = _unit(src, "codec.R", _CODEC, names, implementation)
    write(calls, capture)
    review["calls_sha256"] = _digest(calls)
    review["targets"] = [dict(review["targets"][0], symbol=name, sha256=capture["units"][2]["sha256"])
                         for name in names]
    write(catalog, review)
    assert ci.main(argv) == 1
    saved = Path(argv[-1])
    code, candidates, omitted = shadow_candidates.collect(saved, 2)
    assert code == 1 and len(candidates) == 2 and omitted == {"limit": 6}
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    assert rows[0]["r_call_evidence"]["reasons"] == ["call_witness_limit"]
    stats = summary["projects"][0]["r_calls"]
    unit = next(item for item in stats["units"] if item["exports"] == names)
    unit["exports"].pop()
    if damage == "dynamic":
        unit["exports"].insert(0, "UseMethod")
    _reject(saved, summary, rows, monkeypatch)


def test_a_local_call_must_fit_before_the_next_known_declaration(tmp_path, monkeypatch):
    saved = _saved(tmp_path, mode="local")
    assert len(shadow_candidates.collect(saved, 1)[1]) == 1
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    steps = rows[0]["r_call_evidence"]["witnesses"][0]["steps"]
    # The helper starts on line two in the same file. Line three cannot
    # contain an invocation of that helper in the preceding function.
    steps[1]["call_line"] = 3
    _reject(saved, summary, rows, monkeypatch)


@pytest.mark.parametrize("damage", ["predecessor", "declaration", "unvisited"])
def test_target_binding_is_shared_across_advisories(tmp_path, monkeypatch, damage):
    saved = _saved(tmp_path, second=True)
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["r_calls"]
    proof = rows[1]["r_call_evidence"]
    middle = proof["witnesses"][0]["steps"][1]
    if damage == "unvisited":
        # A spare application function cannot explain a missed public export.
        app = next(item for item in stats["units"] if item["component_ref"] is None)
        app["functions"] += 1
        proof.update(witnesses=[], status="no_path_found", is_reachable=False)
        stats["counts"] = {"reachable": 1, "no_path_found": 1}
    else:
        unit = next(item for item in stats["units"] if item["sha256"] == middle["sha256"])
        unit["lines"] += 1
        middle["call_line"] += 1
        if damage == "declaration":
            middle["line"] += 1
    _reject(saved, summary, rows, monkeypatch)


@pytest.mark.parametrize("damage", [
    "policy", "receipt", "lock", "selection", "witness", "capture", "version", "scope", "reason",
    "depth", "runtime", "visited", "entry", "app_export", "order", "digest", "owner", "unselected",
    "unused_export", "private_target", "case", "qualified", "bypass", "wrong_unit", "terminal",
    "ref", "line", "call_line", "reserved", "dispatch", "repeated", "size", "tokens", "edge_size", "edge_tokens",
])
def test_inconsistent_capture_is_rejected_before_provider_access(tmp_path, monkeypatch, damage):
    saved = _saved(tmp_path)
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    project, = summary["projects"]
    stats = project["r_calls"]
    units = {item["sha256"]: item for item in stats["units"]}
    proof = rows[0]["r_call_evidence"]
    witness, = proof["witnesses"]
    entry, middle, leaf = witness["steps"]
    if damage == "policy":
        summary["policy"]["fail_on"] = "never"
    elif damage in ("receipt", "lock", "selection", "witness"):
        key = "renv_build" if damage == "receipt" else damage
        stats[key + "_sha256"] = "f" * 64
    elif damage == "capture":
        stats["calls_sha256"] = "not-a-digest"
    elif damage == "version":
        stats["r_version"] = "4.6.1"
    elif damage == "scope":
        stats["scope"] = "r_namespace_static_v2"
    elif damage in ("reason", "depth"):
        stats["status"] = "incomplete"
        proof["reasons"] = stats["reasons"] = ["unseen" if damage == "reason" else "call_depth_limit"]
    elif damage == "runtime":
        proof["runtime_proven"] = True
    elif damage == "visited":
        stats["visited"] = 2
    elif damage == "entry":
        entry["symbol"] = "other"
    elif damage == "app_export":
        units[entry["sha256"]]["exports"] = [entry["symbol"]]
    elif damage == "order":
        stats["units"].reverse()
    elif damage == "digest":
        units[leaf["sha256"]]["sha256"] = middle["sha256"]
    elif damage == "owner":
        units[entry["sha256"]]["component_ref"] = entry["component_ref"] = middle["component_ref"]
    elif damage == "unselected":
        units[middle["sha256"]]["component_ref"] = middle["component_ref"] = "unselected"
    elif damage == "unused_export":
        units[middle["sha256"]]["exports"] = []
    elif damage == "private_target":
        units[leaf["sha256"]]["exports"] = []
    elif damage == "case":
        middle["namespace"] = middle["namespace"].swapcase()
    elif damage == "qualified":
        entry["namespace"] = None
    elif damage == "bypass":
        entry["namespace"] = middle["namespace"]
        witness["steps"].pop(1)
    elif damage == "wrong_unit":
        middle["sha256"] = entry["sha256"]
    elif damage == "terminal":
        leaf["namespace"] = middle["namespace"]
    elif damage == "ref":
        witness["component_ref"] = middle["component_ref"]
    elif damage == "line":
        middle["line"] = True
    elif damage == "call_line":
        middle["call_line"] = units[middle["sha256"]]["lines"] + 1
    elif damage in ("reserved", "dispatch"):
        middle["symbol"] = "function" if damage == "reserved" else "UseMethod"
        units[middle["sha256"]]["exports"] = [middle["symbol"]]
    elif damage == "size":
        units[middle["sha256"]]["lines"] = 1 << 20
    elif damage == "tokens":
        units[middle["sha256"]]["functions"] = 17_000
    elif damage == "edge_size":
        # Room for run<-function()0, but not Gateway::forward().
        units[entry["sha256"]]["lines"] = (1 << 20) - 15
    elif damage == "edge_tokens":
        # 99,996 terminals for minimal declarations leave room for just one qualified call.
        units[middle["sha256"]]["functions"] = 16_664
    else:
        proof["witnesses"].append(witness)
    _reject(saved, summary, rows, monkeypatch, unchanged=damage)
