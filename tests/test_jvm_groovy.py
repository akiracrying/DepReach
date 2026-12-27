"""Exercise Groovy annotations and runtime dispatch without loading a JVM."""
import json

import pytest

from scripts import jvm_class, jvm_review, shadow_candidates
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_jvm_calls import _class, _ORIGIN, _TARGET, project
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _rank, no_credentials
from tests.test_shadow_candidates import _rewrite


pytestmark = pytest.mark.usefixtures("no_credentials")
_HELPER = ("sample/Gateway", "forward", "()V")
_SITE = "org/codehaus/groovy/runtime/callsite/CallSite"
_INVOKER = "org/codehaus/groovy/runtime/InvokerHelper"
_GAP = "groovy_dynamic_dispatch"
_FLAG = "groovy_generated"


def _call(target, opcode="invokestatic", offset=0):
    return jvm_class.Call(*target, opcode, offset, opcode == "invokeinterface")


def _route(project, *, second=False, gaps=(), access=9):
    review, classes, _, _, extras, run = project
    extras.extend(["--fail-on", "any"])
    classes["entry"] = _class(_ORIGIN, calls=(_call(_HELPER),), gaps=gaps)
    bridge = classes["bridge"] = _class(_HELPER)
    bridge.methods[_HELPER[1:]] = jvm_class.Method(
        access, (_call((_HELPER[0], "forward", "(I)V")),), (), groovy_generated=True)
    calls = [_call(_TARGET)]
    if second:
        review["targets"].append(dict(review["targets"][0], descriptor="(J)V"))
        classes["lib"].methods["encode", "(J)V"] = jvm_class.Method(9, (), ())
        calls.append(_call((_TARGET[0], "encode", "(J)V"), offset=5))
    bridge.methods["forward", "(I)V"] = jvm_class.Method(9, tuple(calls), ())
    return run(1)


@pytest.mark.parametrize("access,gaps,flags", [
    (9, (), [_FLAG]), (0x1049, (), ["bridge", "synthetic", _FLAG]),
    (0x1009, (_GAP, "invokedynamic"), ["synthetic", _FLAG]),
])
def test_direct_static_calls_and_marker_remain_independent_of_gaps(project, tmp_path, access, gaps, flags):
    proof = _route(project, access=access, gaps=gaps)
    assert proof["status"] == "reachable" and proof["is_reachable"] is True
    assert proof["runtime_proven"] is False and proof["reasons"] == list(gaps)
    witness, = proof["witnesses"]
    steps = witness["steps"]
    assert [(s["owner"], s["name"], s["descriptor"]) for s in steps] == [
        _ORIGIN, _HELPER, (_HELPER[0], "forward", "(I)V"), _TARGET]
    assert [s.get("method_flags") for s in steps] == [None, flags, None, None]
    out = tmp_path / "result"
    summary = read(out / "summary.json")
    stats = summary["projects"][0]["jvm_calls"]
    assert stats["visited"] == 4 and stats["method_flag_counts"] == dict.fromkeys(flags, 1)
    assert stats["status"] == ("incomplete" if gaps else "analyzed")
    assert stats["witness_sha256"] == jvm_review.witness_sha256(read(out / "findings.json"))
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["jvm_call_evidence"] == proof
    for filename in ("index.html", "summary.md"):
        text = (out / filename).read_text(encoding="utf-8")
        assert "Groovy generated marker 1" in text and "@groovy.transform.Generated" in text
        assert ("Groovy dynamic calls" in text) == bool(gaps)
    code, candidates, omitted = shadow_candidates.collect(out, 8)
    assert code == 1 and len(candidates) == 1 and not omitted


@pytest.mark.parametrize("owner,name,opcode", [
    (_SITE, "call", "invokeinterface"), (_SITE, "callConstructor", "invokeinterface"),
    (_SITE, "callSafe", "invokeinterface"), (_SITE, "callStatic", "invokeinterface"),
    (_SITE, "callGetProperty", "invokeinterface"), (_INVOKER, "invokeMethod", "invokestatic"),
    (_INVOKER, "invokeStaticMethod", "invokestatic"), (_INVOKER, "invokeClosure", "invokestatic"),
    ("groovy/lang/MetaClass", "invokeMethod", "invokeinterface"),
    ("groovy/lang/MetaObjectProtocol", "invokeConstructor", "invokeinterface"),
    ("groovy/lang/GroovyObject", "invokeMethod", "invokeinterface"),
    ("groovy/lang/Closure", "call", "invokevirtual"), ("groovy/lang/Closure", "run", "invokevirtual"),
])
def test_runtime_dispatch_cannot_fabricate_an_application_edge(project, tmp_path, owner, name, opcode):
    _, classes, _, _, _, run = project
    classes["entry"] = _class(_ORIGIN, calls=(_call((owner, name, "()Ljava/lang/Object;"), opcode),))
    classes["bridge"] = _class(_HELPER, calls=(_call(_TARGET),))
    proof = run(0)
    assert proof["status"] == "unknown" and proof["is_reachable"] is None and not proof["witnesses"]
    assert _GAP in proof["reasons"]
    out = tmp_path / "result"
    stats = read(out / "summary.json")["projects"][0]["jvm_calls"]
    assert stats["visited"] == 1 and "method_flag_counts" not in stats
    assert stats["witness_sha256"] == jvm_review.witness_sha256(read(out / "findings.json"))
    assert shadow_candidates.collect(out, 2) == (0, [], {"unconfirmed_target": 1})
    for filename in ("index.html", "summary.md"):
        assert "Groovy dynamic calls" in (out / filename).read_text(encoding="utf-8")


@pytest.mark.parametrize("owner,name", [
    ("other/Closure", "call"), (_SITE, "callback"), (_INVOKER, "invokeLater"),
    ("sample/GroovyObject", "getProperty"), ("groovy/lang/Closure", "getOwner"),
])
def test_names_and_unused_code_alone_do_not_imply_groovy_dispatch(project, tmp_path, owner, name):
    _, classes, _, _, _, run = project
    method = (owner, name, "()V")
    classes["entry"] = _class(_ORIGIN, calls=(_call(method),))
    classes["bridge"] = _class(method)
    classes["bridge"].methods["other", "()V"] = jvm_class.Method(
        9, (_call(_TARGET),), (_GAP, "invokedynamic"), groovy_generated=True)
    proof = run(0)
    assert proof["status"] == "no_path_found" and proof["is_reachable"] is False
    assert not proof["reasons"] and not proof["witnesses"]
    out = tmp_path / "result"
    stats = read(out / "summary.json")["projects"][0]["jvm_calls"]
    assert not {"witness_sha256", "method_flag_counts"}.intersection(stats)
    assert "Groovy" not in (out / "summary.md").read_text(encoding="utf-8")
    assert shadow_candidates.collect(out, 1) == (0, [], {"unconfirmed_target": 1})


def test_exact_runtime_helper_is_distinct_from_its_dynamic_destination(project, tmp_path):
    doc, classes, _, _, _, run = project
    dispatch = (_INVOKER, "invokeMethod", "(Ljava/lang/Object;Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;")
    classes["entry"] = _class(_ORIGIN, calls=(_call(dispatch),))
    classes["lib"] = _class(dispatch)
    doc["targets"][0].update(owner=dispatch[0], name=dispatch[1], descriptor=dispatch[2])
    proof = run(0)
    assert proof["status"] == "reachable" and proof["reasons"] == [_GAP]
    first, last = proof["witnesses"][0]["steps"]
    assert first["opcode"] == "invokestatic" and last["owner"] == _INVOKER
    assert len(shadow_candidates.collect(tmp_path / "result", 8)[1]) == 1


@pytest.mark.parametrize("matched", [False, True])
def test_missing_dispatch_digest_is_rejected_even_without_a_witness(project, tmp_path, matched):
    review, classes, _, _, _, run = project
    classes["entry"] = _class(_ORIGIN, gaps=(_GAP, "invokedynamic"))
    if not matched:
        review["targets"][0]["advisory"] = "TEST-OTHER"
    proof = run(0)
    assert proof["status"] == ("unknown" if matched else "unsupported") and proof["is_reachable"] is None
    out = tmp_path / "result"
    summary = read(out / "summary.json")
    stats = summary["projects"][0]["jvm_calls"]
    assert stats["reasons"] == [_GAP, "invokedynamic"]
    reason = "unconfirmed_target" if matched else "unreviewed_finding"
    assert shadow_candidates.collect(out, 2) == (0, [], {reason: 1})
    del stats["witness_sha256"]
    write(out / "summary.json", summary)
    with pytest.raises(ValueError, match="invalid_reachability_evidence"):
        shadow_candidates.collect(out, 2)


def test_full_method_descriptor_survives_html_and_saved_validation(project, tmp_path):
    doc, classes, _, _, _, run = project
    descriptor = "(" + "Ljava/lang/Object;" * 251 + ")V"
    assert len(descriptor) == 4521
    target = ("sample/" + "A" * 550, "encode", descriptor)
    classes["lib"] = _class(target)
    classes["entry"] = _class(_ORIGIN, calls=(_call(target),))
    doc["targets"][0].update(owner=target[0], descriptor=descriptor)
    proof = run(0)
    assert proof["witnesses"][0]["steps"][-1]["descriptor"] == descriptor
    out = tmp_path / "result"
    assert target[0] + ".encode" + descriptor in (out / "index.html").read_text(encoding="utf-8")
    assert len(shadow_candidates.collect(out, 1)[1]) == 1


@pytest.mark.parametrize("opcode", ["invokevirtual", "invokespecial", "invokestatic"])
@pytest.mark.parametrize("slots,wide", [(254, False), (255, False), (254, True), (255, True)])
def test_saved_call_reserves_one_slot_for_the_receiver(project, tmp_path, opcode, slots, wide):
    _route(project)
    saved = tmp_path / "result"
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["jvm_calls"]
    steps = rows[0]["jvm_call_evidence"]["witnesses"][0]["steps"]
    steps[0]["opcode"] = opcode
    if opcode == "invokespecial":
        steps[1]["name"] = "<init>"
    parameters = "J" * 127 + "I" * (slots - 254) if wide else "Ljava/lang/Object;" * slots
    steps[1]["descriptor"] = "(" + parameters + ")V"
    stats["witness_sha256"] = jvm_review.witness_sha256(rows)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    if opcode != "invokestatic" and slots == 255:
        with pytest.raises(ValueError, match="invalid_reachability_evidence"):
            shadow_candidates.collect(saved, 2)
    else:
        code, candidates, omitted = shadow_candidates.collect(saved, 2)
        assert code == 1 and len(candidates) == 1 and not omitted


@pytest.mark.parametrize("distance", [-3, -2, -1, 0, 1, 2, 3])
def test_saved_calls_cannot_overlap_within_one_method(project, tmp_path, distance):
    _route(project, second=True)
    saved = tmp_path / "result"
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    first, second = rows[0]["jvm_call_evidence"]["witnesses"]
    first["steps"][-2]["offset"] = 3
    second["steps"][-2]["offset"] = 3 + distance
    summary["projects"][0]["jvm_calls"]["witness_sha256"] = jvm_review.witness_sha256(rows)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    if abs(distance) < 3:
        with pytest.raises(ValueError, match="invalid_reachability_evidence"):
            shadow_candidates.collect(saved, 2)
    else:
        code, candidates, omitted = shadow_candidates.collect(saved, 2)
        assert code == 1 and len(candidates) == 2 and not omitted


@pytest.mark.parametrize("change", ["order", "duplicate", "absent", "invented", "count", "moved", "digest", "missing"])
def test_rank_refuses_inconsistent_flags_before_any_request(project, tmp_path, monkeypatch, change):
    _route(project, access=0x1009)
    saved = tmp_path / "result"
    summary, rows = read(saved / "summary.json"), read(saved / "findings.json")
    stats = summary["projects"][0]["jvm_calls"]
    steps = rows[0]["jvm_call_evidence"]["witnesses"][0]["steps"]
    flags = steps[1]["method_flags"]
    if change == "order":
        flags.reverse()
    elif change == "duplicate":
        flags.append(_FLAG)
    elif change == "absent":
        flags.remove(_FLAG)
    elif change == "invented":
        flags.append("groovy_guessed")
    elif change == "count":
        stats["method_flag_counts"][_FLAG] += 1
    elif change == "moved":
        flags.remove(_FLAG)
        steps[2]["method_flags"] = [_FLAG]
    elif change == "digest":
        stats["witness_sha256"] = "0" * 64
    else:
        del stats["witness_sha256"]
    if change not in ("moved", "digest", "missing"):
        stats["witness_sha256"] = jvm_review.witness_sha256(rows)
    write(saved / "summary.json", summary)
    _rewrite(saved, rows)
    calls = _provider(monkeypatch, "reverse")
    before = snapshot(saved)
    output, page = tmp_path / "queue.json", tmp_path / "queue.html"
    assert _invoke(saved, monkeypatch, output, page, *_LIVE) == 4
    assert not calls and not output.exists() and not page.exists() and before == snapshot(saved)


@pytest.mark.parametrize("mode", ["preview", "missing", "verdict", "reverse"])
def test_rank_uses_anonymous_jvm_features_and_preserves_original_policy(project, tmp_path, monkeypatch, capsys, mode):
    _route(project, second=True)
    saved = tmp_path / "result"
    calls = [] if mode in ("preview", "missing") else _provider(monkeypatch, mode)
    result = _rank(saved, monkeypatch, capsys, "queue", *(() if mode == "preview" else _LIVE))
    assert result["baseline_order"] == ["c1", "c2"]
    assert all(c["features"]["language"] == "jvm" for c in result["candidates"])
    assert not any(token in json.dumps(result) for token in (_FLAG, _HELPER[0], _TARGET[0], "forward"))
    if mode == "preview":
        assert result["requests"] == 0 and result["status"] == "preview"
        _packet(result["body"], result["candidates"])
    elif mode == "missing":
        assert result["requests"] == 0 and result["reason"] == "missing_credentials"
    else:
        assert len(calls) == result["requests"] == 1
        _packet(calls[0], result["candidates"])
        assert result["status"] == ("completed" if mode == "reverse" else "error")
    assert result["proposed_order"] == (["c2", "c1"] if mode == "reverse" else result["baseline_order"])
