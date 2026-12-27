"""Check source-free repair review packets and offline pages with simulated provider replies."""
from copy import deepcopy
from html import unescape
import json
import re

import pytest

from scripts import ai_review, shadow_html, shadow_provider as provider
from tests.test_ci_explain import KEY, SECRET, mock_provider, offline
from tests.test_shadow_provider import _packet as _call_packet


_REVERSE = {"batch_id": "0123456789abcdef", "next_check": "investigate_tests",
            "order": [{"id": "c2", "evidence_id": "e2"}, {"id": "c1", "evidence_id": "e1"}]}


def _features(**overrides):
    return {"ecosystem": "python", "changes": 2, "instances": 3, "transitive": True,
            "removed": 4, "remaining": 1, "high": 2, "before": "passed", "after": "failed",
            "joint": True, **overrides}


def _packet():
    return {"batch_id": _REVERSE["batch_id"], "candidates": [
        {"id": "c1", "evidence_id": "e1", "features": _features()},
        {"id": "c2", "evidence_id": "e2", "features": _features(
            ecosystem="npm", changes=1, transitive=False, remaining=100, joint=False,
            before="blocked", after="not_run")}]}


@pytest.mark.parametrize("name", ai_review.PROVIDERS)
def test_fix_packets_use_only_repair_features_and_checks(monkeypatch, name):
    calls = mock_provider(monkeypatch, name, _REVERSE)
    packet = _packet()
    body = provider.request(name, "offline-preview", packet, 1024)
    assert not calls
    if name == "openai":
        fmt = body["text"]["format"]
        assert fmt["name"] == "depreach_repair_ranking" and fmt["strict"] and not body["store"]
        schema = fmt["schema"]["properties"]
        assert schema["next_check"]["enum"] == [*provider.REPAIR_CHECKS, "abstain"]
        assert schema["batch_id"]["enum"] == [packet["batch_id"]]
        assert schema["order"]["items"]["additionalProperties"] is False
        prompt, data = body["instructions"], body["input"]
    else:
        prompt = body["system"] if name == "claude" else body["messages"][0]["content"]
        data = body["messages"][-1]["content"]
    assert json.loads(data) == _packet()
    assert all(term in prompt for term in ("Never authorize", "joint", "100", "abstain", *provider.REPAIR_CHECKS))
    assert not any(term in prompt for term in provider.NEXT_CHECKS)
    assert provider.ask(name, body, packet, 30) == {
        "status": "completed", "order": ["c2", "c1"], "next_check": "investigate_tests"}
    assert calls == [body] and packet == _packet()
    mock_provider(monkeypatch, name, dict(_REVERSE, order=[], next_check="abstain"))
    assert provider.ask(name, body, packet, 30) == {"status": "abstained"}


@pytest.mark.parametrize("override", [
    {"ecosystem": SECRET}, {"version": "1.0"}, {"code": SECRET}, {"path": SECRET},
    {"binding_sha256": "a" * 64}, {"project_index": 1}, {"candidate": SECRET}, {"approved": True},
    {"changes": 0}, {"changes": True}, {"changes": 4}, {"instances": 101}, {"instances": 2.0},
    {"removed": 0, "high": 0}, {"removed": 101}, {"removed": True}, {"high": False}, {"high": -1},
    {"high": 5}, {"remaining": -1}, {"remaining": 101}, {"remaining": 0.0},
    {"transitive": 1}, {"joint": 0}, {"joint": None}, {"before": "failed"}, {"before": "blocked"},
    {"before": "not_run", "after": "passed"}, {"after": SECRET}, {"before": None}, {"after": []},
])
def test_refuse_arbitrary_or_inconsistent_facts_before_transport(monkeypatch, override):
    packet = _packet()
    body = provider.request("openai", "offline-preview", packet, 128)
    flags = packet["candidates"][1]["features"] = _features(**override)
    assert not provider.valid_repair_features(flags)
    with pytest.raises(ValueError, match="^invalid_request$"):
        provider.request("openai", "offline-preview", packet, 128)
    calls = mock_provider(monkeypatch, "openai", _REVERSE)
    assert provider.ask("openai", body, packet, 30) == {"status": "error", "reason": "invalid_request"}
    assert calls == []


@pytest.mark.parametrize("ecosystem", ["python", "npm", "cargo", "composer"])
def test_capped_counts_and_permitted_outcomes(ecosystem):
    states = ("passed", "failed", "blocked", "not_run")
    for before in states:
        for after in states:
            flags = _features(ecosystem=ecosystem, changes=100, instances=100, high=100, removed=100,
                              remaining=0, before=before, after=after)
            assert provider.valid_repair_features(flags) == (before == "passed" or after == "not_run")
            for key in flags:
                assert not provider.valid_repair_features({k: v for k, v in flags.items() if k != key})


@pytest.mark.parametrize("i", [0, 1])
def test_mixed_review_modes_are_rejected_in_both_orders(i):
    packet = _packet()
    packet["candidates"][i] = _call_packet()["candidates"][i]
    with pytest.raises(ValueError, match="^invalid_request$"):
        provider.request("openai", "offline-preview", packet, 512)


@pytest.mark.parametrize("reply", [
    {"next_check": "inspect_call_path"}, {"next_check": "apply"}, {"next_check": "abstain"},
    {"approved": True}, {"verdict": SECRET}, {"batch_id": "0000000000000000"},
    {"order": [{"id": "c2", "evidence_id": "e1"}, {"id": "c1", "evidence_id": "e2"}]},
    {"order": [_REVERSE["order"][0]] * 2}, {"order": []},
])
def test_invalid_advice_cannot_replace_the_evidence(monkeypatch, reply):
    packet = _packet()
    body = provider.request("openai", "offline-preview", packet, 128)
    mock_provider(monkeypatch, "openai", {**_REVERSE, **reply})
    assert provider.ask("openai", body, packet, 30) == {"status": "error", "reason": "invalid_provider_response"}
    assert packet == _packet()


def test_no_credentials_or_cross_scope_advice(monkeypatch):
    packet = _packet()
    body = provider.request("openai", "offline-preview", packet, 128)
    assert provider.ask("openai", body, packet, 30) == {"status": "error", "reason": "missing_credentials"}
    calls = mock_provider(monkeypatch, "openai", _REVERSE)
    edited = dict(body, input=SECRET)
    assert provider.ask("openai", edited, packet, 30) == {"status": "error", "reason": "invalid_request"}
    assert not calls
    call = _call_packet()
    original = provider.request("openai", "offline-preview", call, 128)
    assert provider.ask("openai", original, call, 30) == {"status": "error", "reason": "invalid_provider_response"}
    assert len(calls) == 1


def _report():
    items = [dict(c, run_index=i, project_index=i + 1, binding_sha256="b" * 64)
             for i, c in enumerate(_packet()["candidates"], 1)]
    return {"scope": "repair_priority", "status": "preview", "provider": "openai", "model": "offline-preview",
            "candidates": items, "baseline_order": ["c1", "c2"], "proposed_order": ["c1", "c2"],
            "scan_exit_codes": [3, 0], "scan_exit_code": 3, "positions_changed": 0, "requests": 0,
            "policy": "repair-priority-v1", "elapsed_ms": 0, "reserved_output_tokens": 0, "omitted": {"limit": 1}}


def test_preview_shows_only_the_actual_body_and_local_review_context():
    body = provider.request("openai", "offline-preview", _packet(), 1024)
    report = dict(_report(), body=body, model="<script>alert(1)</script>")
    page = shadow_html.render(report)
    outbound = re.search(r"<pre>(.*?)</pre>", page, re.S)[1]
    assert json.loads(unescape(outbound)) == body
    assert all(label in page for label in (
        "Repair review priority", "Run 1 exit code 3", "Run 2 exit code 0", "Run 1 · Project 2", "Remaining 100+",
        "Joint run tests", "Before · passed", "After · failed", "Before · blocked", "After · not run",
        "default-src 'none'", "limit · 1", "cannot change a finding", "Offline preview", "&lt;script&gt;"))
    assert not any(token in page for token in ("<script", " src=", " href=", "b" * 64, SECRET, KEY, "No recorded path"))
    assert page.count("<article") == 2


@pytest.mark.parametrize("status", ["completed", "skipped", "abstained", "error"])
def test_model_advice_only_affects_display_order(status):
    report = dict(_report(), status=status)
    if status == "completed":
        report.update(next_check="investigate_tests", positions_changed=2, proposed_order=["c2", "c1"])
    snapshot = deepcopy(report)
    page = shadow_html.render(report)
    assert report == snapshot and "After · failed" in page and "After · not run" in page
    assert ("Suggested #1" in page) == ("investigate tests" in page) == (status == "completed")
    assert (page.index("Baseline #2") < page.index("Baseline #1")) == (status == "completed")
    empty = dict(_report(), status="skipped", candidates=[], baseline_order=[], proposed_order=[])
    assert "No eligible repair proposals" in shadow_html.render(empty)
