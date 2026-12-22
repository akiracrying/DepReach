"""Exercise the advisory-only Action step with authored evidence and fake transports."""
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from scripts import action_explain, ai_review, ci_explain
from tests.test_ci_explain import read, snapshot, write
from tests.test_supply_explain import _save, reports


_KEY = "fake-provider-credential-123"
_GITHUB = "github-credential-must-never-leave"
_PRIVATE = "private-component"
_FILES = {"ai-review.json", "ai-review.html"}
_PROVIDERS = tuple(name for _, name in ai_review.PROVIDERS.values())
_REMOVED = (*_PROVIDERS, "GITHUB_TOKEN", "GH_TOKEN", "DRAFT_TOKEN", "DEPREACH_GITHUB_TOKEN", "DEPREACH_AI_KEY")


def _forbidden(*args, **kwargs):
    pytest.fail("No network, external tools or unintended provider calls")


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    for operation in ("subprocess.Popen", "os.system", "socket.socket.connect", "socket.getaddrinfo",
                      "requests.Session.request", "requests.Session.post"):
        monkeypatch.setattr(operation, _forbidden)
    for name in (*_PROVIDERS, "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
        monkeypatch.setenv(name, "ambient-" + name)
    for name, value in {
        "DEPREACH_AI_MODE": "review", "DEPREACH_AI_SCOPE": "updates",
        "DEPREACH_AI_PROVIDER": "openai", "DEPREACH_AI_MODEL": "test-version:1", "DEPREACH_AI_KEY": _KEY,
        "GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_EVENT_NAME": "schedule",
        "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "main", "DEPREACH_DEFAULT_BRANCH": "main",
        "GITHUB_TOKEN": _GITHUB, "GH_TOKEN": _GITHUB, "DRAFT_TOKEN": _GITHUB, "DEPREACH_GITHUB_TOKEN": _GITHUB,
    }.items():
        monkeypatch.setenv(name, value)


def _run(root, capsys, expected, *, edited_summary=False):
    before = snapshot(root)
    assert action_explain.main([str(root)]) == expected
    captured = capsys.readouterr()
    assert not captured.out and not captured.err
    assert not set(_REMOVED).intersection(os.environ)
    after = snapshot(root)
    assert set(after) - set(before) == ({root / path for path in _FILES} if expected in (0, 3) else set())
    for path, data in before.items():
        if not (edited_summary and path.name == "summary.json"):
            assert after[path] == data
    if expected in (0, 3):
        for path in _FILES:
            for secret in (_KEY, _GITHUB, _PRIVATE, "ambient-", "private-user", "private-package"):
                assert secret.encode() not in after[root / path]
        result = read(root / "ai-review.json")
        assert result["scan_unchanged"] is True and result["scan_exit_code"] == read(root / "summary.json")["exit_code"]
        return result


def _report(tmp_path, *, count=1, **overrides):
    root = tmp_path / "report with spaces"
    project = root / "project-0001"
    packages = [f"pkg:pypi/{_PRIVATE}-{i}@1.0" for i in range(count)]
    write(root / "summary.json", {
        "format": "depreach.ci", "schema_version": 1, "exit_code": 0, "status": "observed", "errors": [],
        "projects": [{"status": "scanned", "provider": "pinned_requirements", "packages": packages,
                      "artifacts": project.name, "manifest": "requirements.txt"}], **overrides})
    write(project / "plan.json", {"schema_version": 1, "mode": "dry_run", "actions": [
        {"purl": purl, "status": "review_candidate", "candidate_version": "1.1", "advisories": [{"id": "TEST-1"}]}
        for purl in packages]})
    write(project / "open-risks.json", [])
    return root


@pytest.mark.parametrize("code,status", [(0, "scanned"), (0, "observed"), (1, "policy_failed"), (3, "incomplete")])
def test_preview_is_offline_and_removes_credentials_even_for_pull_requests(tmp_path, monkeypatch, capsys, code, status):
    root = _report(tmp_path, exit_code=code, status=status)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("DEPREACH_AI_MODE", "preview")
    monkeypatch.delenv("DEPREACH_AI_MODEL")
    original = ci_explain.main

    def preview(argv):
        assert not set(_REMOVED).intersection(os.environ)
        assert "--dry-run" in argv and _KEY not in str(argv)
        for option, value in (("--limit", "3"), ("--max-input-chars", "24000"), ("--max-tokens", "500"),
                              ("--max-total-tokens", "1500"), ("--timeout", "20")):
            assert argv[argv.index(option) + 1] == value
        return original(argv)

    monkeypatch.setattr(ci_explain, "main", preview)
    data = _run(root, capsys, 0)
    assert data["dry_run"] is True and data["model"] == "offline-preview" and data["status"] == "preview"
    assert data["entries"][0]["body"]["max_output_tokens"] == 500


def test_supply_preview_uses_only_anonymous_change_facts(reports, monkeypatch, capsys):
    reports.head.update(status="observed", errors=[])
    root = _save(reports)
    monkeypatch.setenv("DEPREACH_AI_MODE", "preview")
    monkeypatch.setenv("DEPREACH_AI_SCOPE", "supply-chain")
    monkeypatch.setenv("DEPREACH_AI_KEY", "")
    data = _run(root, capsys, 0)
    assert data["scope"] == "supply-chain" and data["reserved_output_tokens"] == 1500
    assert [entry["event_index"] for entry in data["entries"]] == [1, 2, 3]


@pytest.mark.parametrize("provider", ["openai", "claude", "deepseek"])
@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
@pytest.mark.parametrize("count", [1, 4])
def test_live_uses_only_the_chosen_credential_and_never_retries(tmp_path, monkeypatch, capsys, provider, event, count):
    monkeypatch.setenv("DEPREACH_AI_PROVIDER", provider)
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    url, variable = ai_review.PROVIDERS[provider]
    sent = []

    class Answer:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

        def iter_content(self, size):
            text = json.dumps({"summary": "Check the candidate.", "evidence_ids": ["e1"], "next_steps": []})
            data = {
                "openai": {"status": "completed", "output": [
                    {"type": "message", "content": [{"type": "output_text", "text": text}]}]},
                "deepseek": {"choices": [{"finish_reason": "stop", "message": {"content": text}}]},
                "claude": {"stop_reason": "end_turn", "content": [{"type": "text", "text": text}]},
            }[provider]
            yield json.dumps({**data, "private": _KEY}).encode()

    def post(session, endpoint, **options):
        assert endpoint == url and not session.trust_env and not options["allow_redirects"]
        assert options["timeout"] == (10, 20)
        assert options["json"].get("max_tokens", options["json"].get("max_output_tokens")) == 500
        assert {k: os.environ[k] for k in _REMOVED if k in os.environ} == {variable: _KEY}
        assert _KEY in str(options["headers"]) and _KEY not in str(options["json"])
        assert _GITHUB not in str(options) and _PRIVATE not in str(options)
        sent.append(endpoint)
        if len(sent) == 2:
            raise requests.Timeout(_KEY)
        return Answer()

    monkeypatch.setattr(requests.Session, "post", post)
    data = _run(_report(tmp_path, count=count), capsys, 3 if count > 3 else 0)
    if count == 1:
        assert sent == [url] and data["status"] == "completed" and not data["omitted"]
        assert data["entries"][0]["opinion"]["summary"] == "Check the candidate."
        return
    assert sent == [url] * 3 and data["status"] == "partial" and data["omitted"] == {"limit": 1}
    assert [entry["status"] for entry in data["entries"]] == ["completed", "error", "completed"]
    assert data["reserved_output_tokens"] == 1500 and data["input_chars"] <= 24000


@pytest.mark.parametrize("name,value", [
    ("GITHUB_ACTIONS", "1"), ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_EVENT_NAME", "pull_request_target"),
    ("GITHUB_EVENT_NAME", "push"), ("GITHUB_EVENT_NAME", "workflow_call"), ("GITHUB_REF_TYPE", "tag"),
    ("GITHUB_REF_NAME", "other"), ("GITHUB_REF_NAME", ""), ("DEPREACH_DEFAULT_BRANCH", "Main"),
    ("GITHUB_SERVER_URL", "https://github.com/other"), ("GITHUB_SERVER_URL", "http://github.com"),
    ("DEPREACH_AI_PROVIDER", "other"), ("DEPREACH_AI_SCOPE", "all"), ("DEPREACH_AI_MODE", "live"),
    ("DEPREACH_AI_MODEL", ""), ("DEPREACH_AI_MODEL", "https://untrusted.invalid"),
    ("DEPREACH_AI_MODEL", "sk-fake-token"), ("DEPREACH_AI_MODEL", "m" + _KEY),
    ("DEPREACH_AI_MODEL", "x" * 101), ("DEPREACH_AI_MODEL", "model\n"),
    ("DEPREACH_AI_KEY", ""), ("DEPREACH_AI_KEY", _GITHUB), ("DEPREACH_AI_KEY", "short"),
    ("DEPREACH_AI_KEY", "ghs_dummy-fake-value"), ("DEPREACH_AI_KEY", "fake invalid"),
    ("DEPREACH_AI_KEY", "invalid\nkey"), ("DEPREACH_AI_KEY", "non-ascii-ä"),
    ("DEPREACH_AI_KEY", "x" * 4097), ("DEPREACH_AI_KEY", _PRIVATE),
])
def test_options_context_and_key_rejections_precede_any_provider_call(tmp_path, monkeypatch, capsys, name, value):
    monkeypatch.setenv(name, value)
    monkeypatch.setattr(ci_explain, "main", _forbidden)
    _run(_report(tmp_path), capsys, 4)


@pytest.mark.parametrize("change", [
    {"format": "other"}, {"exit_code": True}, {"exit_code": 2}, {"exit_code": 4, "status": "error"},
    {"schema_version": True}, {"schema_version": 2}, {"exit_code": 1}, {"status": "error"},
    {"status": "incomplete", "exit_code": 3, "errors": [{"kind": "failed"}]}, {"projects": [1]},
])
def test_bad_scan_does_not_send_or_create_advice(tmp_path, monkeypatch, capsys, change):
    monkeypatch.setattr(ci_explain, "main", _forbidden)
    _run(_report(tmp_path, **change), capsys, 4)


@pytest.mark.parametrize("name", sorted(_FILES))
def test_existing_opinions_are_never_overwritten(tmp_path, monkeypatch, capsys, name):
    root = _report(tmp_path)
    (root / name).write_bytes(b"keep")
    monkeypatch.setattr(ci_explain, "main", _forbidden)
    _run(root, capsys, 4)


def test_secret_equal_to_a_projected_fact_stops_before_transport(tmp_path, monkeypatch, capsys):
    # This value is in the plan and the projected packet, but not the summary.
    monkeypatch.setenv("DEPREACH_AI_KEY", "review_candidate")
    _run(_report(tmp_path), capsys, 4)


@pytest.mark.parametrize("kind", ["duplicate", "missing", "linked", "unsafe_staging"])
def test_uncertain_input_or_temporary_location_never_reaches_a_provider(tmp_path, monkeypatch, capsys, kind):
    root = _report(tmp_path)
    summary = root / "summary.json"
    if kind == "duplicate":
        summary.write_bytes(b'{"exit_code":4,' + summary.read_bytes()[1:])
    elif kind == "missing":
        summary.unlink()
    elif kind == "linked":
        real = Path.lstat

        def linked(path):
            return SimpleNamespace(st_nlink=2, st_mode=real(path).st_mode) if path == summary else real(path)

        monkeypatch.setattr(Path, "lstat", linked)
    else:
        monkeypatch.setattr("tempfile.gettempdir", lambda: str(root))
    monkeypatch.setattr(ci_explain, "main", _forbidden)
    _run(root, capsys, 4)


@pytest.mark.parametrize("args", [[], ["--help"], ["//host/reports"], [".", "--model"], ["../report"]])
def test_invalid_arguments_are_silent_and_credentials_are_cleaned(tmp_path, monkeypatch, capsys, args):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ci_explain, "main", _forbidden)
    assert action_explain.main(args) == 4
    captured = capsys.readouterr()
    assert not captured.out and not captured.err and not set(_REMOVED).intersection(os.environ)


@pytest.mark.parametrize("failure", [
    "json_key", "escaped_json_key", "html_key", "escaped_html_key", "scan_code", "authority",
    "missing_html", "broken_json", "changed_summary", "cli_error", "exception", "system_exit",
])
def test_untrusted_or_changed_outputs_are_never_published(tmp_path, monkeypatch, capsys, failure):
    root = _report(tmp_path)
    original = ci_explain.main
    monkeypatch.setattr(ci_explain, "_ask", lambda *_: {"status": "error", "reason": "provider_http_error"})

    def changed(argv):
        print(_KEY)
        print(_GITHUB, file=sys.stderr)
        if failure == "system_exit":
            raise SystemExit(2)
        if failure == "exception":
            raise RuntimeError(_KEY)
        if failure == "cli_error":
            return 4
        assert original(argv) == 0
        json_file, page = (Path(argv[argv.index(option) + 1]) for option in ("--output", "--html"))
        assert json_file.parent == page.parent != root
        if failure == "missing_html":
            page.unlink()
        elif failure == "broken_json":
            json_file.write_bytes(b"{")
        elif failure == "changed_summary":
            write(root / "summary.json", {**read(root / "summary.json"), "changed": True})
        elif failure.endswith("html_key"):
            page.write_text(_KEY.replace("-", "&#45;") if failure.startswith("escaped") else _KEY)
        elif failure == "escaped_json_key":
            json_file.write_text(json.dumps({**read(json_file), "leak": _KEY}).replace(_KEY, r"\u0066" + _KEY[1:]))
        else:
            change = {"scan_code": {"scan_exit_code": 1}, "authority": {"advisory_only": False},
                      "json_key": {"leak": _KEY}}[failure]
            write(json_file, {**read(json_file), **change})
        return 0

    monkeypatch.setattr(ci_explain, "main", changed)
    _run(root, capsys, 4, edited_summary=failure == "changed_summary")
