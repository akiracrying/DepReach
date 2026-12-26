"""Exercise the anonymous ranking protocol with offline provider envelopes."""
import json
from unittest.mock import MagicMock

import pytest
import requests

from scripts import ai_review, shadow_provider as provider
from tests.test_ci_explain import KEY, SECRET, mock_provider, offline


def _packet(count=2):
    return {"batch_id": "0123456789abcdef", "candidates": [
        {"id": f"c{i}", "evidence_id": f"e{i}", "features": {
            "language": "python" if i % 2 else "javascript", "path_status": "witnessed",
            "test_status": "observed", "depth": i, "duplicates": False, "gaps": True}}
        for i in range(1, count + 1)]}


_FIRST = {"id": "c1", "evidence_id": "e1"}
_SECOND = {"id": "c2", "evidence_id": "e2"}
_ANSWER = {"batch_id": "0123456789abcdef", "order": [_SECOND, _FIRST], "next_check": "inspect_call_path"}


def _ask(name="openai"):
    packet = _packet()
    body = provider.request(name, "offline-preview", packet, 1024)
    result = provider.ask(name, body, packet, 30)
    assert packet == _packet()
    if result["status"] == "error":
        assert result["reason"] in provider.ERROR_CODES
    return result


@pytest.mark.parametrize("name", ai_review.PROVIDERS)
def test_provider_envelopes_and_abstention(monkeypatch, name):
    calls = mock_provider(monkeypatch, name, _ANSWER)
    assert _ask(name) == {"status": "completed", "order": ["c2", "c1"], "next_check": "inspect_call_path"}
    body, = calls
    if name == "openai":
        assert body["store"] is False and body["max_output_tokens"] == 1024
        fmt = body["text"]["format"]
        assert fmt["strict"] is True and fmt["schema"]["additionalProperties"] is False
        props = fmt["schema"]["properties"]
        assert props["batch_id"]["enum"] == [_ANSWER["batch_id"]]
        assert props["next_check"]["enum"] == [*provider.NEXT_CHECKS, "abstain"]
        assert props["order"]["items"]["required"] == ["id", "evidence_id"]
        prompt, data = body["instructions"], body["input"]
    else:
        assert body["max_tokens"] == 1024
        prompt = body["system"] if name == "claude" else body["messages"][0]["content"]
        data = body["messages"][-1]["content"]
    assert json.loads(data) == _packet()
    assert all(field in prompt for field in ("batch_id", "order", "evidence_id", "abstain", *provider.NEXT_CHECKS))
    mock_provider(monkeypatch, name, dict(_ANSWER, order=[], next_check="abstain"))
    assert _ask(name) == {"status": "abstained"}


@pytest.mark.parametrize("changes", [
    {"batch_id": "0123456789abcdee"}, {"reason": SECRET}, {"next_check": KEY}, {"next_check": ["inspect_call_path"]},
    {"next_check": "abstain"}, {"order": []}, {"order": [_SECOND]}, {"order": [_FIRST, _FIRST]},
    {"order": [_FIRST, {"id": "c3", "evidence_id": "e3"}]}, {"order": [_FIRST, {"id": "c2"}]},
    {"order": [{"id": "c2", "evidence_id": "e1"}, {"id": "c1", "evidence_id": "e2"}]},
    {"order": [_FIRST, dict(_SECOND, evidence_id="e1")]}, {"order": [dict(_FIRST, reachable=True), _SECOND]},
    {"order": [_FIRST, dict(_SECOND, id=["c2"])]}, {"order": ["c1", "c2"]},
    {"order": [], "next_check": "abstain", "batch_id": "0123456789abcdee"},
])
def test_malformed_or_replayed_answer_has_no_effect(monkeypatch, changes):
    mock_provider(monkeypatch, "openai", {**_ANSWER, **changes})
    assert _ask() == {"status": "error", "reason": "invalid_provider_response"}


@pytest.mark.parametrize("scope, changes", [
    ("packet", {"source": SECRET}), ("packet", {"batch_id": SECRET}), ("packet", {"candidates": []}),
    ("packet", _packet(33)), ("item", {"id": "c2"}), ("item", {"evidence_id": "e2"}),
    ("item", {"binding_sha256": SECRET}), ("features", {"path": SECRET}), ("features", {"language": SECRET}),
    ("features", {"depth": True}), ("features", {"depth": 65}), ("features", {"gaps": 1}),
    ("features", {"path_status": "reachable"}), ("features", {"test_status": SECRET}),
])
def test_private_or_out_of_bounds_packet_rejected_in_preview(scope, changes):
    packet = _packet()
    item = packet["candidates"][0]
    {"packet": packet, "item": item, "features": item["features"]}[scope].update(changes)
    with pytest.raises(ValueError, match="^invalid_request$"):
        provider.request("openai", "offline-preview", packet, 128)


def test_no_credentials_or_tampered_body(monkeypatch):
    assert _ask() == {"status": "error", "reason": "missing_credentials"}
    calls = mock_provider(monkeypatch, "openai", _ANSWER)
    packet = _packet(32)
    body = provider.request("openai", "offline-preview", packet, 4096)
    for changed in (dict(body, instructions=SECRET), dict(body, model=KEY), dict(body, max_output_tokens=4097)):
        assert provider.ask("openai", changed, packet, 30) == {"status": "error", "reason": "invalid_request"}
    assert calls == []


@pytest.mark.parametrize("status, reply, reason", [
    (302, None, "provider_http_error"), (429, None, "provider_http_error"),
    (200, requests.Timeout(KEY), "provider_unavailable"), (200, requests.ConnectionError(SECRET), "provider_unavailable"),
])
def test_sanitized_transport_errors(monkeypatch, status, reply, reason):
    calls = mock_provider(monkeypatch, "openai", reply, status=status)
    assert _ask() == {"status": "error", "reason": reason}
    assert len(calls) == 1


def test_reject_duplicate_keys_in_both_layers_and_invalid_json(monkeypatch):
    monkeypatch.setenv(ai_review.PROVIDERS["claude"][1], KEY)
    response = MagicMock(status_code=200)
    response.__enter__.return_value = response
    monkeypatch.setattr(requests.Session, "post", lambda *a, **kw: response)

    def wrap(text):
        return json.dumps({"stop_reason": "end_turn", "content": [{"type": "text", "text": text}]})

    valid = json.dumps(_ANSWER)
    for raw in ('{"stop_reason":"end_turn",' + wrap(valid)[1:], wrap('{"order":[],' + valid[1:]),
                wrap(valid.replace('"id":', '"id":"c3","id":')), wrap(valid + SECRET),
                '{"metadata":NaN,' + wrap(valid)[1:], "[]", ""):
        response.iter_content.return_value = [raw.encode()]
        assert _ask("claude") == {"status": "error", "reason": "invalid_provider_response"}
    raw = wrap(valid).encode()
    monkeypatch.setattr(ai_review, "MAX_RESPONSE_BYTES", len(raw) - 1)
    response.iter_content.return_value = [raw[:-1], raw[-1:]]
    assert _ask("claude") == {"status": "error", "reason": "response_size_limit"}
