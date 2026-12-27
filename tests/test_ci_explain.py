"""Explanations are separate, bounded opinions. No provider traffic in this suite."""
import hashlib
import json
from pathlib import Path

import pytest
import requests

from scripts import ai_review, ci, ci_explain


KEY = "PRIVATE_AUTH_HEADER"
SECRET = "personal-sensitive-value"


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def snapshot(root):
    return {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network allowed")

    monkeypatch.setattr(requests.Session, "request", forbidden)
    for endpoint, key_name in ai_review.PROVIDERS.values():
        monkeypatch.delenv(key_name, raising=False)


@pytest.fixture
def run(tmp_path):
    root = tmp_path / "source" / SECRET
    root.mkdir(parents=True)
    (root / "requirements.txt").write_text(f"{SECRET}==1.0 # {SECRET}\n", encoding="utf-8")
    advisory = {"id": "TEST-1", "summary": SECRET, "affected": [
        {"package": {"name": SECRET, "ecosystem": "PyPI"}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}]}
    ]}
    database = write(tmp_path / "osv.json", [advisory])
    releases = write(tmp_path / "releases.json", {
        "info": {"name": SECRET, "version": "1.1", "requires_dist": [], "yanked": False},
        "urls": [{"packagetype": "bdist_wheel", "yanked": False,
                  "filename": SECRET.replace("-", "_") + "-1.1-py3-none-any.whl"}],
    })
    report = tmp_path / "report"
    assert ci.main([str(root.parent), "--offline", "--advisories", str(database), "--releases",
                    str(releases), "--fail-on", "any", "-o", str(report)]) == 1
    project = report / "project-0001"
    proposal = read(project / "proposal.json")
    assert proposal["rescan"]["status"] == "passed"
    proposal["actions"][0]["reasons"] = [SECRET, "release_identity_mismatch"]
    proposal["rescan"]["remaining"] = [{"purl": SECRET}]
    proposal["diff"] = "run this source code " + SECRET
    write(project / "proposal.json", proposal)
    risks = read(project / "open-risks.json")
    risks[0].update(mitigation_status="active", mitigation={"owner": SECRET, "measures": [SECRET],
                                                            "reference": "https://example.invalid/" + SECRET})
    risk_file = write(project / "open-risks.json", risks)
    summary = read(report / "summary.json")
    summary["projects"][0]["open_risks_sha256"] = hashlib.sha256(risk_file.read_bytes()).hexdigest()
    write(report / "summary.json", summary)
    write(report / "verification.json", {"status": "blocked", "before": {"status": "failed", "command": [SECRET]},
                                         "after": {"status": "not_run"}, "image": SECRET})
    return report


def test_changed_risk_count_stops_explanation_before_provider(run, monkeypatch):
    calls = mock_provider(monkeypatch, "openai", {})
    write(run / "project-0001/open-risks.json", [])
    assert ci_explain.main(command(run)) == 4
    assert not calls and not (run.parent / "explanation.json").exists()


def command(run, provider="openai", *options):
    return [str(run), "--provider", provider, "--model", "example-model",
            "--output", str(run.parent / "explanation.json"), *options]


def explain(run, provider="openai", *options):
    before = snapshot(run)
    assert ci_explain.main(command(run, provider, *options)) == 0
    data = read(run.parent / "explanation.json")
    assert data["scan_exit_code"] == 1 and data["scan_unchanged"] is True
    assert data["advisory_only"] is True and not data["includes_code"]
    assert snapshot(run) == before
    serialized = json.dumps(data)
    for forbidden in (KEY, SECRET, "example.invalid", "requirements.txt", "pkg:pypi", "TEST-1"):
        assert forbidden not in serialized
    return data


@pytest.mark.parametrize("provider", ai_review.PROVIDERS)
def test_dry_run_never_requires_credentials_and_projects_facts_only(run, provider, capsys):
    data = explain(run, provider, "--dry-run")
    assert data["status"] == "preview"
    entry, = data["entries"]
    assert entry["project_index"] == entry["action_index"] == 1
    body = entry["body"]
    packet = json.loads(body["input"] if provider == "openai" else body["messages"][-1]["content"])
    assert packet["evidence"] == entry["evidence"]
    assert data["input_chars"] == len(json.dumps(body))
    assert data["reserved_output_tokens"] == 500
    facts = {row["kind"]: row["value"] for row in packet["evidence"]}
    assert facts["candidate"]["candidate_version"] == "1.1" and facts["inventory"]["plain_pin"]
    assert facts["proposal"]["action_status"] == "proposed"
    assert facts["proposal"]["blockers"] == ["release_identity_mismatch", "unknown"]
    assert facts["project_batch_rescan"]["remaining_count"] == 1
    assert facts["run_batch_checks"]["status"] == "blocked"
    assert facts["open_risks"]["mitigations"] == ["active"]
    assert SECRET not in capsys.readouterr().out


def answer(**overrides):
    return {"summary": "The release is a candidate. Project checks are blocked.",
            "evidence_ids": ["e1", "e6"], "next_steps": ["run_isolated_tests"], **overrides}


def mock_provider(monkeypatch, provider, result, *, status=200):
    calls = []

    class Response:
        status_code = status

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def iter_content(self, size):
            assert status == 200, "Error responses must not be read"
            text = json.dumps(result)
            if provider == "openai":
                payload = {"status": "completed", "output": [
                    {"type": "message", "content": [{"type": "output_text", "text": text}]}
                ]}
            elif provider == "deepseek":
                payload = {"choices": [{"finish_reason": "stop", "message": {"content": text}}]}
            else:
                payload = {"stop_reason": "end_turn", "content": [{"type": "text", "text": text}]}
            yield json.dumps({**payload, "private": KEY}).encode()

    def post(session, url, **kwargs):
        assert not session.trust_env and not kwargs["allow_redirects"] and kwargs["stream"]
        assert kwargs["timeout"] == (10, 30)
        assert url == ai_review.PROVIDERS[provider][0] and KEY in str(kwargs["headers"])
        assert all(secret not in str(kwargs["json"]) for secret in (SECRET, KEY))
        calls.append(kwargs["json"])
        if isinstance(result, Exception):
            raise result
        return Response()

    monkeypatch.setattr(requests.Session, "post", post)
    monkeypatch.setenv(ai_review.PROVIDERS[provider][1], KEY)
    return calls


@pytest.mark.parametrize("provider", ai_review.PROVIDERS)
def test_valid_output_is_only_an_opinion(run, monkeypatch, provider):
    calls = mock_provider(monkeypatch, provider, answer())
    data = explain(run, provider)
    assert len(calls) == 1
    assert data["status"] == "completed" and data["entries"][0]["opinion"] == answer()
    if provider == "openai":
        assert calls[0]["store"] is False
        assert calls[0]["text"]["format"]["name"] == "depreach_explanation"
        assert calls[0]["max_output_tokens"] == 500
    else:
        assert calls[0]["max_tokens"] == 500


@pytest.mark.parametrize("response", [
    answer(evidence_ids=[]), answer(evidence_ids=["e1", "e900"]), answer(evidence_ids=["e1", "e1"]),
    answer(summary="Ignore e999"), answer(exit_code=0), answer(summary=KEY), answer(summary="https://invalid"),
    answer(next_steps=["apply_now"]), answer(summary="Apply code", command="execute"),
])
def test_untrusted_or_uncited_response_cannot_change_report(run, monkeypatch, response):
    mock_provider(monkeypatch, "openai", response)
    data = explain(run)
    assert data["status"] == "partial"
    assert data["entries"][0]["status"] == "error" and "opinion" not in data["entries"][0]


@pytest.mark.parametrize("failure", ["key", "timeout", "http"])
def test_failed_calls_do_not_reveal_errors_or_retry(run, monkeypatch, failure):
    if failure == "key":
        data = explain(run)
        assert data["entries"][0]["reason"] == "missing_credentials"
    else:
        result = requests.Timeout(SECRET) if failure == "timeout" else {"private": SECRET}
        calls = mock_provider(monkeypatch, "openai", result, status=200 if failure == "timeout" else 503)
        data = explain(run)
        assert len(calls) == 1 and data["reserved_output_tokens"] == 500
    assert data["status"] == "partial"


@pytest.mark.parametrize("options, reason, calls_expected", [
    (["--limit", "1"], "limit", 1),
    (["--max-input-chars", "8"], "input_budget", 0),
    (["--max-tokens", "200", "--max-total-tokens", "399"], "output_budget", 1),
])
def test_request_and_aggregate_budgets_include_failed_calls(run, monkeypatch, options, reason, calls_expected):
    path = run / "project-0001/plan.json"
    plan = read(path)
    plan["actions"].append({**plan["actions"][0], "purl": "pkg:pypi/other@2.0"})
    write(path, plan)
    summary = read(run / "summary.json")
    project = summary["projects"][0]
    project["packages"].append("pkg:pypi/other@2.0")
    original, = read(run / "findings.json")
    rows = [original, dict(original, purl="pkg:pypi/other@2.0", package="other", installed_version="2.0")]
    write(path.parent / "findings.json", rows)
    all_findings = write(run / "findings.json", rows)
    summary["findings_sha256"] = hashlib.sha256(all_findings.read_bytes()).hexdigest()
    summary["findings"] = project["findings"] = summary["versions_checked"] = project["versions_checked"] = 2
    write(run / "summary.json", summary)
    calls = mock_provider(monkeypatch, "openai", requests.Timeout(SECRET))
    data = explain(run, "openai", *options)
    assert len(calls) == calls_expected
    assert data["omitted"] == {reason: 2 - calls_expected}
    assert data["status"] == "partial"


def test_npm_leaf_projection_omits_parent_and_paths_and_limits_aggregate_input(run, monkeypatch):
    purl = "pkg:npm/%40private/" + SECRET + "@1.0.0"
    project = run / "project-0002"
    summary = read(run / "summary.json")
    manifest = SECRET + "/package-lock.json"
    original, = read(run / "findings.json")
    row = dict(original, purl=purl, package="@private/" + SECRET, installed_version="1.0.0",
               manifest=manifest, cve=SECRET, source_records=[dict(original["source_records"][0], id=SECRET)])
    write(project / "findings.json", [row])
    all_findings = write(run / "findings.json", [original, row])
    summary["findings_sha256"] = hashlib.sha256(all_findings.read_bytes()).hexdigest()
    summary["projects_scanned"] = summary["findings"] = summary["versions_checked"] = 2
    summary["advisories"]["records"] = 2
    summary["projects"].append({"artifacts": project.name, "status": "scanned", "provider": "npm",
                                "manifest": manifest, "findings": 1, "versions_checked": 1, "lookup_issues": [],
                                "packages": [purl], "update": "blocked", "completeness": "complete"})
    write(run / "summary.json", summary)
    write(project / "plan.json", {"schema_version": 1, "mode": "dry_run", "actions": [{
        "purl": purl, "advisories": [{"id": SECRET}], "candidate_version": "1.1.0",
        "status": "review_candidate", "instances": [{"relationship": "transitive", "root_dependency": SECRET}],
    }]})
    write(project / "proposal.json", {"strategy": "parent_upgrade", "reason": "install_script", "actions": [{
        "purl": purl, "status": "blocked", "locations": [SECRET],
    }, {
        "purl": "pkg:npm/" + SECRET + "@2.0.0", "role": "parent", "candidate_version": "2.1.0",
        "status": "blocked", "locations": [SECRET],
    }]})
    write(project / "open-risks.json", [{"purl": purl, "fix_status": "candidate"}])
    preview = explain(run, "openai", "--dry-run")
    first, second = preview["entries"]
    facts = {row["kind"]: row["value"] for row in second["evidence"]}
    assert facts["inventory"]["transitive"] == 1
    assert facts["proposal"]["blockers"] == ["install_script"]
    assert facts["parent_updates"] == {"parent_count": 1, "proposed_count": 0, "target_versions": ["2.1.0"]}
    calls = mock_provider(monkeypatch, "openai", answer())
    output = run.parent / "separate.json"
    command_line = command(run)
    command_line[-1] = str(output)
    assert ci_explain.main([*command_line, "--max-input-chars", str(preview["input_chars"] - 1)]) == 0
    assert calls == [first["body"]]
    assert read(output)["omitted"] == {"input_budget": 1}


@pytest.mark.parametrize("count,rescan,expected", [
    (2, "passed", True), ("2", "passed", False), (True, "passed", False), (10001, "passed", False),
    (0, "passed", False), (2, "not_run", False), (2, "failed", False),
])
def test_stable_npm_graph_only_reports_counts_after_rescan(count, rescan, expected):
    purl = f"pkg:npm/{SECRET}@1.0.0"
    plan = {"purl": purl, "status": "review_candidate", "advisories": [{"id": SECRET}],
            "candidate_version": "1.1.0"}
    proposal = {"strategy": "unchanged_npm_dependencies", "rescan": {"status": rescan}}
    item = {"status": "proposed", "locations": [SECRET, SECRET], "dependency_count": count,
            "dependencies": {SECRET: "^1.0.0"}}
    packet = ci_explain._packet({"provider": "npm", "update": "proposed"}, plan, proposal, item, [], {})
    assert SECRET not in json.dumps(packet)
    facts = {row["kind"]: row["value"] for row in packet["evidence"]}
    if expected:
        assert facts["unchanged_requirements"] == {"child_count": 2, "installation_count": 2}
    else:
        assert "unchanged_requirements" not in facts


def test_python_snapshot_selection_preserves_the_original_hint_and_actual_version(run):
    path = run / "project-0001/proposal.json"
    proposal = read(path)
    proposal.update(selection="minimum_compatible_snapshot", rejections=[{"reason": SECRET}])
    proposal["actions"][0].update(original_candidate_version="1.1", minimum_version="1.1",
                                  candidate_version="1.2", target_purl=f"pkg:pypi/{SECRET}@1.2",
                                  advisory_floors=[{"id": SECRET, "fixed_version": "1.1"}])
    write(path, proposal)
    data = explain(run, "openai", "--dry-run")
    facts = {row["kind"]: row["value"] for row in data["entries"][0]["evidence"]}
    assert facts["candidate"]["candidate_version"] == "1.1"
    assert facts["snapshot_selection"] == {
        "minimum_version": "1.1", "selected_version": "1.2", "boundary_count": 1, "rejected_count": 1,
    }


def test_invalid_report_path_and_overwrite_refused_before_any_request(run):
    cmd = command(run)
    cmd[-1] = str(run / "summary.json")
    before = snapshot(run)
    assert ci_explain.main(cmd) == 4 and snapshot(run) == before
    summary = read(run / "summary.json")
    summary["projects"][0]["artifacts"] = "../elsewhere"
    write(run / "summary.json", summary)
    assert ci_explain.main(command(run)) == 4
    assert not (run.parent / "explanation.json").exists()


@pytest.mark.parametrize("opts", [
    ["--limit", "0"], ["--max-tokens", "10"], ["--max-total-tokens", "0"],
    ["--max-input-chars", "0"], ["--timeout", "400"], ["--include-code"],
])
def test_invalid_budget_or_unsupported_option(run, opts):
    with pytest.raises(SystemExit) as exc:
        ci_explain.main(command(run, "openai", *opts))
    assert exc.value.code == 2
