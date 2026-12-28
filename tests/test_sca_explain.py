"""Autopilot chooses one bounded review of a fresh CI report. All provider responses are authored."""
import json

import pytest
import requests

from scripts import action_explain
from tests.test_ai_dependencies import _answer, _saved
from tests.test_ci_evidence_bundle import _cli, bundle, project
from tests.test_ci_explain import SECRET, read, run, snapshot, write
from tests.test_fleet import offline


_KEY = "fictional-provider-key"


@pytest.fixture(autouse=True)
def config(monkeypatch, offline):
    for name, value in {
        "DEPREACH_AI_MODE": "review", "DEPREACH_AI_SCOPE": "auto",
        "DEPREACH_AI_PROVIDER": "openai", "DEPREACH_AI_MODEL": "example", "DEPREACH_AI_KEY": _KEY,
        "GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_EVENT_NAME": "schedule",
        "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "main", "DEPREACH_DEFAULT_BRANCH": "main",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(requests.Session, "post", lambda *a, **k: pytest.fail("No network"))


def _review(root, expected=0):
    before = snapshot(root)
    assert action_explain.main([str(root)]) == expected
    assert all(path.read_bytes() == data for path, data in before.items())
    if expected == 4:
        assert not list(root.glob("ai-review.*"))
        return
    result = read(root / "ai-review.json")
    assert result["scan_exit_code"] == 1 and result["scan_unchanged"] is True
    page = (root / "ai-review.html").read_text(encoding="utf-8")
    assert not any(value in json.dumps(result) + page for value in (SECRET, _KEY, "main.cjs", "private-service"))
    return result, page


def _provider(monkeypatch, answer):
    calls = []

    class Response:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def iter_content(self, size):
            message = {"type": "message", "content": [{"type": "output_text", "text": json.dumps(answer)}]}
            yield json.dumps({"status": "completed", "output": [message]}).encode()

    def post(session, url, **options):
        body = options["json"]
        assert _KEY in str(options["headers"])
        assert not any(s in str(body) for s in (_KEY, SECRET, "private-service", "pkg:", "file://"))
        calls.append(body)
        if isinstance(answer, Exception):
            raise answer
        return Response()

    monkeypatch.setattr(requests.Session, "post", post)
    return calls


def test_reviewed_evidence_precedes_inventory_on_failed_gate(tmp_path, bundle, monkeypatch):
    root = tmp_path / "out"
    assert _cli(monkeypatch, bundle.root, bundle.db, root, "--reviewed-evidence", str(bundle.config),
                "--fail-on", "any") == 1
    monkeypatch.setenv("DEPREACH_AI_MODE", "preview")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    data, page = _review(root)
    assert data["scope"] == "reachability" and data["dry_run"]
    assert data["entries"][0]["contingency"] == "reviewed_path"
    assert "No requests were sent" in page and "Local mitigation checklist" in page and "feature flag" in page


@pytest.mark.parametrize("route", ["direct", "transitive"])
def test_no_fix_guidance_distinguishes_missing_hint(tmp_path, monkeypatch, route):
    root = _saved(tmp_path, route)
    calls = _provider(monkeypatch, _answer(route))
    data, page = _review(root)
    assert data["scope"] == "dependencies" and len(calls) == 1
    assert ("Local mitigation checklist" in page) == (route == "transitive")
    assert ("Test both the restricted path" in page) == (route == "transitive")


@pytest.mark.parametrize("failure", [False, True])
def test_update_priorities_are_structured_and_never_retried(run, monkeypatch, failure):
    answer = {"focus": "review_mitigation", "next_steps": ["run_isolated_tests", "review_rescan"],
              "evidence_ids": ["e1"]}
    calls = _provider(monkeypatch, requests.Timeout(_KEY) if failure else answer)
    data, page = _review(run, 3 if failure else 0)
    assert data["scope"] == "updates" and len(calls) == 1
    assert "focus" in calls[0]["text"]["format"]["schema"]["required"]
    assert "Local mitigation checklist" in page and "Assign an owner" in page
    if failure:
        assert data["entries"][0]["reason"] == "provider_unavailable"
    else:
        assert data["entries"][0]["opinion"]["next_steps"] == [answer["focus"], *answer["next_steps"]]


def test_auto_rejects_provider_free_text(run, monkeypatch):
    calls = _provider(monkeypatch, {"summary": "Safe to release", "evidence_ids": ["e1"], "next_steps": []})
    data, page = _review(run, 3)
    assert len(calls) == 1 and data["entries"][0]["reason"] == "invalid_explanation"
    assert "Safe to release" not in page


@pytest.mark.parametrize("provider", ["openai", "deepseek", "claude"])
def test_preview_of_unverified_repair_uses_the_same_closed_menu(run, monkeypatch, provider):
    monkeypatch.setenv("DEPREACH_AI_PROVIDER", provider)
    monkeypatch.setenv("DEPREACH_AI_MODE", "preview")
    data, page = _review(run)
    assert data["scope"] == "updates" and data["dry_run"] is True
    entry, = data["entries"]
    assert entry["contingency"] == "unverified_update"
    assert "Local mitigation checklist" in page and "No requests were sent" in page
    request = json.dumps(entry["body"])
    assert "No free text" in request and "run_isolated_tests" in request and "review_mitigation" in request


def test_no_fallback_on_corrupt_review(tmp_path):
    root = _saved(tmp_path)
    summary = read(root / "summary.json")
    summary["projects"][0]["static_evidence"] = {}
    write(root / "summary.json", summary)
    _review(root, 4)


def test_live_review_stays_off_pull_requests(run, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    _review(run, 4)
