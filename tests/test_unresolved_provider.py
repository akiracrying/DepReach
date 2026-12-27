"""Verify unresolved review requests and simulated replies without contacting providers."""
from itertools import product
import json

import pytest

from scripts import ai_review, shadow_provider as provider
from tests.test_ci_explain import SECRET, mock_provider, offline
from tests.test_repair_provider import _packet as _repair_packet
from tests.test_shadow_provider import _packet as _call_packet


_REVERSE = {"batch_id": "0123456789abcdef", "next_check": "inspect_dispatch",
            "order": [{"id": "c2", "evidence_id": "e2"}, {"id": "c1", "evidence_id": "e1"}]}


def _flags(**changes):
    return {"language": "python", "instances": 1, "limitations": 1, "dispatch": False,
            "bounded": False, "identity": False, "partial": True, **changes}


def _packet():
    return {"batch_id": _REVERSE["batch_id"], "candidates": [
        {"id": "c1", "evidence_id": "e1", "features": _flags()},
        {"id": "c2", "evidence_id": "e2", "features": _flags(
            language="jvm", instances=100, limitations=3, dispatch=True, bounded=True, identity=True, partial=False)}]}


@pytest.mark.parametrize("name", ai_review.PROVIDERS)
def test_unresolved_request_and_advisory_order(monkeypatch, name):
    packet = _packet()
    calls = mock_provider(monkeypatch, name, _REVERSE)
    body = provider.request(name, "offline-preview", packet, 1024)
    assert not calls
    if name == "openai":
        assert body["store"] is False and body["max_output_tokens"] == 1024
        fmt = body["text"]["format"]
        assert fmt["name"] == "depreach_unresolved_ranking" and fmt["strict"] is True
        assert fmt["schema"]["additionalProperties"] is False
        fields = fmt["schema"]["properties"]
        assert fields["next_check"]["enum"] == [*provider.UNRESOLVED_CHECKS, "abstain"]
        assert fields["batch_id"]["enum"] == [packet["batch_id"]]
        assert fields["order"]["items"]["additionalProperties"] is False
        prompt, data = body["instructions"], body["input"]
    else:
        assert body["max_tokens"] == 1024
        prompt = body["system"] if name == "claude" else body["messages"][0]["content"]
        data = body["messages"][-1]["content"]
    assert json.loads(data) == _packet()
    assert all(term in prompt for term in ("unknown", "Never infer", "100", "abstain", *provider.UNRESOLVED_CHECKS))
    assert not any(term in prompt for term in (*provider.NEXT_CHECKS, *provider.REPAIR_CHECKS))
    assert provider.ask(name, body, packet, 30) == {
        "status": "completed", "order": ["c2", "c1"], "next_check": "inspect_dispatch"}
    assert calls == [body]
    mock_provider(monkeypatch, name, dict(_REVERSE, order=[], next_check="abstain"))
    assert provider.ask(name, body, packet, 30) == {"status": "abstained"}
    assert packet == _packet()


def test_limits_count_distinct_reasons_and_exclude_partial_inventory():
    for language in ("python", "javascript", "typescript", *provider._BUILD_LANGUAGES):
        for dispatch, bounded, identity, partial in product((False, True), repeat=4):
            for n in (1, 2, 3, 100):
                flags = _flags(language=language, instances=100, limitations=n, dispatch=dispatch,
                               bounded=bounded, identity=identity, partial=partial)
                assert provider.valid_unresolved_features(flags) is (n >= dispatch + bounded + identity)
    for key in _flags():
        flags = _flags()
        del flags[key]
        assert not provider.valid_unresolved_features(flags)


@pytest.mark.parametrize("changes", [
    {"language": "npm"}, {"language": SECRET}, {"language": ["jvm"]},
    {"instances": 0}, {"instances": True}, {"instances": 101}, {"instances": 1.0},
    {"limitations": 0}, {"limitations": True}, {"limitations": 101}, {"limitations": "1"},
    {"dispatch": 1}, {"bounded": None}, {"identity": 0}, {"partial": 1}, {"dispatch": True, "bounded": True},
    {"reasons": [SECRET]}, {"binding_sha256": "a" * 64}, {"scan_exit_code": 3}, {"run_index": 1},
    {"kev": True}, {"epss": 0.3}, {"severity": "high"}, {"path_status": "unconfirmed"}, {"code": SECRET},
])
def test_malformed_or_private_fields_never_reach_transport(monkeypatch, changes):
    calls = mock_provider(monkeypatch, "openai", _REVERSE)
    packet = _packet()
    body = provider.request("openai", "offline-preview", packet, 128)
    flags = packet["candidates"][1]["features"] = _flags(**changes)
    assert provider.valid_unresolved_features(flags) is False
    with pytest.raises(ValueError, match="^invalid_request$"):
        provider.request("openai", "offline-preview", packet, 128)
    assert provider.ask("openai", body, packet, 30) == {"status": "error", "reason": "invalid_request"}
    assert not calls


@pytest.mark.parametrize("other", [_call_packet, _repair_packet])
@pytest.mark.parametrize("index", [0, 1])
def test_reject_cross_scope_requests_and_responses(monkeypatch, other, index):
    packet = _packet()
    packet["candidates"][index] = other()["candidates"][index]
    with pytest.raises(ValueError, match="^invalid_request$"):
        provider.request("openai", "offline-preview", packet, 128)
    original = other()
    mock_provider(monkeypatch, "openai", _REVERSE)
    body = provider.request("openai", "offline-preview", original, 128)
    assert provider.ask("openai", body, original, 30) == {"status": "error", "reason": "invalid_provider_response"}


@pytest.mark.parametrize("changes", [
    {"next_check": "inspect_call_path"}, {"next_check": "inspect_update"}, {"next_check": "abstain"},
    {"batch_id": "fedcba9876543210"}, {"order": []}, {"order": _REVERSE["order"][:1]},
    {"order": [_REVERSE["order"][0]] * 2}, {"order": [dict(_REVERSE["order"][0], evidence_id="e1"),
                                                     _REVERSE["order"][1]]},
    {"is_reachable": True}, {"verdict": SECRET}, {"scan_exit_code": 0},
])
def test_invalid_advice_cannot_add_claims_or_change_identity(monkeypatch, changes):
    packet = _packet()
    body = provider.request("claude", "offline-preview", packet, 128)
    mock_provider(monkeypatch, "claude", {**_REVERSE, **changes})
    assert provider.ask("claude", body, packet, 30) == {"status": "error", "reason": "invalid_provider_response"}
    assert packet == _packet()


def test_validate_body_and_time_budget_before_sending(monkeypatch):
    packet = _packet()
    body = provider.request("deepseek", "offline-preview", packet, 128)
    assert provider.ask("deepseek", body, packet, 30) == {"status": "error", "reason": "missing_credentials"}
    calls = mock_provider(monkeypatch, "deepseek", _REVERSE)
    for request, timeout in [(dict(body, code=SECRET), 30), (dict(body, max_tokens=4097), 30), (body, 121)]:
        assert provider.ask("deepseek", request, packet, timeout) == {"status": "error", "reason": "invalid_request"}
    assert not calls
