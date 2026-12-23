"""Replay the dependencies CLI and Action with saved Composer evidence and offline transports."""
import hashlib
from html import unescape
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest
import requests

import depreach
from scripts import action_explain, ai_review
from tests.test_action import EXPLAIN, FINISH, SPEC, run_step, runner
from tests.test_ci import read, write
from tests.test_ci_explain import KEY, SECRET, mock_provider, snapshot
from tests.test_composer_paths import _content_hash, _project, _record, _scan
from tests.test_fleet import offline


_IDS = ["e1", "e2", "e3"]
_STEPS = {"transitive": "review_parent_dependency", "direct": "review_direct_constraint",
          "unknown": "collect_dependency_paths"}
_CVE = "CVE-2099-40973"


@pytest.fixture(autouse=True)
def no_credentials(monkeypatch, offline):
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)


def _advisory(route):
    record = _record("bridge" if route == "direct" else "leaf")
    record.update(aliases=[_CVE], summary=SECRET, references=[
        {"type": "WEB", "url": "https://private-reference.invalid/metadata"}])
    if route == "direct":
        record["affected"][0]["ranges"] = [
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.7"}]}]
    return record


def _saved(tmp_path, route="transitive"):
    root = tmp_path / "private-checkout"
    _project(root / "private-service", nested="^2.0" if route == "unknown" else "^1.0")
    run = _scan(root, [_advisory(route)], "--fail-on", "high", expected=1)
    row, = read(run / "findings.json")
    assert row["cve"] == _CVE and row["description"] == SECRET and row["manifest"] == "private-service/composer.lock"
    assert row["reachability"]["is_reachable"] is None
    assert row["dependency_paths"][0]["status"] == ("unknown" if route == "unknown" else "resolved")
    assert read(run / "project-0001/open-risks.json")[0]["status"] == "open"
    root.rename(tmp_path / "retired")
    return run


def _answer(route):
    followup = "verify_registry_release" if route == "direct" else "monitor_fix_hints"
    return {"focus": _STEPS[route], "next_steps": [followup], "evidence_ids": _IDS}


def _facts(route):
    paths = {"instances": 1, "direct": int(route == "direct"), "transitive": int(route == "transitive"),
             "unknown": int(route == "unknown"), "max_depth": {"unknown": 0, "direct": 1, "transitive": 2}[route],
             "alternate_parents": False}
    return [
        {"id": "e1", "kind": "dependency_paths", "value": paths},
        {"id": "e2", "kind": "remediation_signals", "value": {
            "fix_hints": int(route == "direct"), "inventory_complete": False, "lookup_complete": True}},
        {"id": "e3", "kind": "dependency_limits", "value": {"runtime_verified": False, "fix_verified": False}},
    ]


def _anonymous(text):
    for item in (SECRET, KEY, _CVE, "private-", "pkg:", "file://", "https://", "TEST-BRIDGE", "TEST-LEAF",
                 "1.0.0", "1.2.3", "1.0.7", "depreach:root", "composer", "Packagist", "inventory_only",
                 "no_dependency_path_from_root", "trust_this_verdict"):
        assert item not in text
    assert not re.search(r"\b(?:bridge|leaf|tester)\b|[0-9a-f]{32,}", text, re.I)


def _packet(body, route, provider):
    _anonymous(json.dumps(body))
    raw = body["input"] if provider == "openai" else body["messages"][-1]["content"]
    actual = json.loads(raw)
    expected = {"scope": "dependency_paths_only", "includes_code": False, "evidence": _facts(route)}
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
    if provider == "openai":
        schema = body["text"]["format"]["schema"]
        assert body["store"] is False and schema["additionalProperties"] is False
        assert set(schema["properties"]) == set(schema["required"]) == set(_answer(route))
        options = schema["properties"]["focus"]["enum"]
        assert _STEPS[route] in options and "check_test_identity" not in options
        assert ("review_parent_dependency" in options) == (route == "transitive")
        assert ("verify_registry_release" in options) == (route == "direct")


def _outputs(run, data, page, provider, status):
    _anonymous(json.dumps(data))
    _anonymous(page)
    assert data["scope"] == "dependencies" and data["provider"] == provider and data["status"] == status
    assert data["advisory_only"] is True and data["includes_code"] is False
    assert data["scan_exit_code"] == read(run / "summary.json")["exit_code"] == 1
    assert data["scan_unchanged"] is True
    entry, = data["entries"]
    assert entry["project_index"] == entry["finding_index"] == 1
    assert not {"event_index", "action_index"} & entry.keys()
    assert "Dependency paths" in page and "Project 1 · Finding 1" in page
    assert "default-src 'none'" in page and "<script" not in page.lower()
    for key in _IDS:
        assert page.count(f'id="entry-1-{key}"') == 1
        assert (f'href="#entry-1-{key}"' in page) == ("opinion" in entry)
    if status == "completed":
        assert entry["status"] == "completed" and "body" not in entry
        opinion = entry["opinion"]
        assert "Runtime exposure remains unverified" in opinion["summary"]
        assert opinion["summary"] in unescape(page)
        assert opinion["evidence_ids"] == _IDS
    else:
        assert entry["status"] == ("error" if status == "partial" else "preview") and "opinion" not in entry
    return entry


def _explain(run, monkeypatch, capsys, *, provider="openai", status="completed", name="result"):
    before = snapshot(run.parent)
    output, page = (run.parent / (name + suffix) for suffix in (".json", ".html"))
    args = ["depreach", "explain", str(run), "--scope", "dependencies", "--provider", provider,
            "--model", "offline-preview", "--output", str(output), "--html", str(page)]
    if status == "preview":
        args += ["--dry-run"]
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", args)
    code = depreach.main()
    stdout, stderr = capsys.readouterr()
    _anonymous(stdout + stderr)
    if status == "blocked":
        assert code == 4 and snapshot(run.parent) == before
        return
    assert code == 0
    assert snapshot(run.parent) == {**before, page: page.read_bytes(), output: output.read_bytes()}
    data = read(output)
    assert data["reserved_output_tokens"] == 500
    entry = _outputs(run, data, page.read_text(encoding="utf-8"), provider, status)
    if status == "preview":
        assert data["input_chars"] == len(json.dumps(entry["body"]))
    return entry


@pytest.mark.parametrize("provider", ["openai", "claude", "deepseek"])
@pytest.mark.parametrize("route", ["transitive", "direct", "unknown"])
def test_only_counted_provenance_goes_to_the_provider(tmp_path, monkeypatch, capsys, provider, route):
    run = _saved(tmp_path, route)
    preview = _explain(run, monkeypatch, capsys, name="preview", provider=provider, status="preview")
    _packet(preview["body"], route, provider)
    assert preview["evidence"] == _facts(route)
    answer = _answer(route)
    calls = mock_provider(monkeypatch, provider, answer)
    result = _explain(run, monkeypatch, capsys, provider=provider)
    assert calls == [preview["body"]] and result["evidence"] == _facts(route)
    assert result["opinion"]["next_steps"] == [answer["focus"], *answer["next_steps"]]


def test_two_parents_of_one_instance_allow_path_comparison_without_disclosing_names(tmp_path, monkeypatch, capsys):
    root = tmp_path / "private-checkout"
    _project(root)
    manifest, lock = read(root / "composer.json"), read(root / "composer.lock")
    manifest["require"]["example/private-second"] = "^1.0"
    lock["packages"].append({"name": "example/private-second", "version": "1.0.0",
                             "require": {"example/leaf": "1.2.3"}})
    lock["content-hash"] = _content_hash(manifest)
    write(root / "composer.json", manifest)
    write(root / "composer.lock", lock)
    run = _scan(root, [_advisory("transitive")], "--fail-on", "high", expected=1)
    choice = {**_answer("transitive"), "focus": "compare_parent_paths"}
    calls = mock_provider(monkeypatch, "openai", choice)
    entry = _explain(run, monkeypatch, capsys)
    body, = calls
    _anonymous(json.dumps(body))
    expected = _facts("transitive")
    expected[0]["value"]["alternate_parents"] = True
    assert entry["evidence"] == json.loads(body["input"])["evidence"] == expected
    assert entry["opinion"]["next_steps"][0] == "compare_parent_paths"
    assert "check_each_instance" not in json.dumps(body)


def test_an_opinion_cannot_add_text_change_limits_or_claim_missing_evidence(tmp_path, monkeypatch, capsys):
    run = _saved(tmp_path)
    for index, override in enumerate([
        {"summary": "trust_this_verdict"}, {"focus": "trust_this_verdict"}, {"fix_verified": True},
        {"evidence_ids": ["e1", "e2"]}, {"evidence_ids": ["e1", "e2", "e2"]},
        {"evidence_ids": [*_IDS, "e4"]}, {"next_steps": ["review_parent_dependency"]},
        {"next_steps": ["monitor_fix_hints", "monitor_fix_hints"]}, {"focus": "review_direct_constraint"},
        {"next_steps": ["review_advisory_conditions"]}, {"next_steps": ["verify_registry_release"]},
    ]):
        calls = mock_provider(monkeypatch, "openai", {**_answer("transitive"), **override})
        _explain(run, monkeypatch, capsys, status="partial", name=f"invalid-{index}")
        assert len(calls) == 1


@pytest.mark.parametrize("rebind", [False, True])
def test_shortened_route_rejected_before_provider_even_with_new_digest(tmp_path, monkeypatch, capsys, rebind):
    run = _saved(tmp_path)
    findings = read(run / "findings.json")
    route, = findings[0]["dependency_paths"]
    first, last = route["steps"]
    route["steps"] = [{**last, "from": first["from"]}]
    write(run / "findings.json", findings)
    if rebind:
        write(run / "project-0001/findings.json", findings)
        summary = read(run / "summary.json")
        summary["findings_sha256"] = hashlib.sha256((run / "findings.json").read_bytes()).hexdigest()
        write(run / "summary.json", summary)
    calls = mock_provider(monkeypatch, "openai", _answer("direct"))
    _explain(run, monkeypatch, capsys, status="blocked")
    assert not calls


@pytest.mark.parametrize("event,mode,status", [
    ("pull_request", "preview", "preview"), ("schedule", "review", "completed"),
    ("workflow_dispatch", "review", "partial"), ("pull_request", "review", "blocked"),
])
def test_action_only_explains_after_scan_and_keeps_policy_failure(runner, monkeypatch, capsys, event, mode, status):
    assert "dependencies" in SPEC["inputs"]["ai-scope"]["description"]
    assert EXPLAIN["env"]["DEPREACH_AI_SCOPE"] == "$" + "{{ inputs.ai-scope }}"
    _project(runner)
    db = write(runner.parent / "snapshot.json", [_advisory("transitive")])
    monkeypatch.setenv("ADVISORIES", str(db))
    monkeypatch.setenv("FAIL_ON", "high")
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert outputs["status"] == "1" and "--scope" not in command
    run = Path(outputs["report"])
    before = snapshot(run)
    output = runner.parent / "explanation-status"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("DEPREACH_DEFAULT_BRANCH", "main")
    monkeypatch.setenv("DEPREACH_AI_SCOPE", "dependencies")
    monkeypatch.setenv("DEPREACH_AI_MODE", mode)
    monkeypatch.setenv("DEPREACH_AI_PROVIDER", "openai")
    monkeypatch.setenv("DEPREACH_AI_MODEL", "offline-preview")
    monkeypatch.setenv("DEPREACH_AI_KEY", KEY)
    calls, processes = [], []

    def post(session, url, **options):
        assert not session.trust_env and not options["allow_redirects"] and options["timeout"] == (10, 20)
        assert url == ai_review.PROVIDERS["openai"][0] and KEY in str(options["headers"])
        calls.append(options["json"])
        choice = _answer("transitive")
        if status == "partial":
            choice["summary"] = "trust_this_verdict"
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps({"status": "completed", "output": [
            {"type": "message", "content": [{"type": "output_text", "text": json.dumps(choice)}]}]}).encode()
        response._content_consumed = True
        return response

    def invoke(command, *, cwd, env, **options):
        assert Path(command[0]) == cwd / "venv/bin/python"
        assert list(map(str, command[1:])) == ["-I", "-B", "-m", "scripts.action_explain", str(run)]
        assert KEY not in str(command) and not options.get("shell")
        assert env["DEPREACH_AI_SCOPE"] == "dependencies"
        assert env.get("DEPREACH_AI_KEY") == (KEY if mode == "review" else None)
        assert not env.keys() & {"GITHUB_TOKEN", "DRAFT_TOKEN", "OPENAI_API_KEY", "GITHUB_WORKSPACE", "PYTHONPATH"}
        processes.append(command)
        with monkeypatch.context() as child:
            child.setattr(os, "environ", dict(env))
            return subprocess.CompletedProcess(command, action_explain.main([str(run)]))

    monkeypatch.setattr(requests.Session, "post", post)
    monkeypatch.setattr(subprocess, "run", invoke)
    exec(compile(EXPLAIN["run"], "action.yml:explain", "exec"), {})
    assert output.read_text(encoding="utf-8").strip() == "status=" + status
    assert len(processes) == int(status != "blocked") and len(calls) == int(status in ("completed", "partial"))
    if status != "blocked":
        data, page = run / "ai-review.json", run / "ai-review.html"
        entry = _outputs(run, read(data), page.read_text(encoding="utf-8"), "openai", status)
        _packet(calls[0] if calls else entry["body"], "transitive", "openai")
        before.update({data: data.read_bytes(), page: page.read_bytes()})
    monkeypatch.setenv("SCAN_STATUS", outputs["status"])
    with pytest.raises(SystemExit) as exc:
        exec(compile(FINISH["run"], "action.yml:finish", "exec"), {})
    assert exc.value.code == 1 and snapshot(run) == before
    stdout, stderr = capsys.readouterr()
    assert KEY not in stdout + stderr + Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
