"""Review a saved scanner run, with offline providers and synthetic Python and npm evidence."""
from html import unescape
import json
import re
import sys

import pytest

import depreach
from scripts import ai_review
from tests.test_ci import read, write
from tests.test_ci_evidence_bundle import _cli, _scan, bundle, project
from tests.test_ci_explain import KEY, SECRET, mock_provider, snapshot
from tests.test_fleet import offline


_IDS = ["e1", "e2", "e3"]
_FOCUS = "review_advisory_conditions"
_ANSWER = {"focus": _FOCUS, "evidence_ids": _IDS, "next_steps": ["check_test_identity"]}
_LIMITS = {"runtime_proven": False, "conditions_evaluated": False, "build_identity_verified": False,
           "is_reachable": None}


@pytest.fixture(autouse=True)
def no_credentials(monkeypatch, offline):
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)


def _zero(bundle):
    path = bundle.config.parent / "coverage.json"
    capture = read(path)
    if bundle.ecosystem == "npm":
        for script in capture["result"]:
            function = script["functions"][1]
            function["ranges"][0]["count"] = 0
            function["isBlockCoverage"] = False
    else:
        source = capture["files"]["inner/core.py"]
        source.update(executed_lines=[1], missing_lines=[2])
        source["functions"]["run"].update(executed_lines=[], missing_lines=[2])
    write(path, capture)


def _saved(bundle, monkeypatch, mode="observed"):
    if mode == "static":
        config = read(bundle.config)
        del config["coverage"]
        write(bundle.config, config)
    elif mode == "drift":
        bundle.source.write_bytes(bundle.source.read_bytes() + b"\n")
    elif mode == "zero":
        _zero(bundle)
    elif mode == "no_path":
        entry = "app.py" if bundle.ecosystem == "pypi" else "main.cjs"
        (bundle.root / entry).write_bytes(b"def main():\n    pass\n" if entry == "app.py" else b"const value = 0;\n")
    _, row, _, _ = _scan(bundle, monkeypatch, "saved", "--reviewed-evidence", str(bundle.config))
    # No explanation should have to reopen the checkout, catalog or coverage capture.
    bundle.root.rename(bundle.root.parent / "retired-checkout")
    bundle.config.parent.rename(bundle.root.parent / "retired-evidence")
    return bundle.root.parent / "saved", row


def _private_absent(text):
    for token in (SECRET, KEY, "private-", "privateSourceValue", "privateArgument", "pkg:", "file://",
                  "https://", "node_modules", "app.py", "main.cjs", "index.js", "core.py", "app.main",
                  "inner.core.run", "requirements.txt", "package-lock.json", "TEST-1", "CVE-2099", "1.2.3",
                  "1.0.0", "ignore_uncertainty"):
        assert token not in text
    assert not re.search(r"\b(?:inner|outer)\b|[0-9a-f]{40,}", text, re.I)


def _explain(run, monkeypatch, capsys, *options, provider="openai", name="review", reject=False):
    output = run.parent / f"{name}.json"
    html = run.parent / f"{name}.html"
    before = snapshot(run.parent)
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", ["depreach", "explain", str(run), "--scope", "reachability",
                                      "--provider", provider, "--model", "offline-preview",
                                      "--output", str(output), "--html", str(html), *options])
    status = depreach.main()
    stdout, stderr = capsys.readouterr()
    _private_absent(stdout + stderr)
    after = snapshot(run.parent)
    if reject:
        assert status == 4 and after == before
        return
    assert status == 0
    data = read(output)
    page = html.read_text(encoding="utf-8")
    assert after == {**before, output: output.read_bytes(), html: html.read_bytes()}
    assert data["scope"] == "reachability" and data["provider"] == provider
    assert data["scan_exit_code"] == 1 and data["scan_unchanged"] is True
    assert data["includes_code"] is False and data["advisory_only"] is True
    _private_absent(json.dumps(data))
    _private_absent(page)
    assert "Reviewed reachability" in page and 'id="reach-limits"' in page
    assert "default-src 'none'" in page and "<script" not in page.lower()
    findings = read(run / "project-0001/findings.json")
    positions = [i for i, row in enumerate(findings, 1)
                 if row.get("reviewed_static_evidence", {}).get("status") in {"reviewed_static_path", "unknown"}]
    for number, entry in enumerate(data["entries"], 1):
        index = positions[number - 1]
        assert (entry["project_index"], entry["finding_index"]) == (1, index)
        assert not {"event_index", "action_index"} & entry.keys()
        assert f"Project 1 · Finding {index}" in page
        for key in _IDS:
            assert page.count(f'id="entry-{number}-{key}"') == 1
            assert (f'href="#entry-{number}-{key}"' in page) == ("opinion" in entry)
    return data, page


def _packet(data, ecosystem, provider, *, status, observations, path=True):
    entry, = data["entries"]
    body = entry["body"]
    packet = json.loads(body["input"] if provider == "openai" else body["messages"][-1]["content"])
    instances = 1 if ecosystem == "pypi" else 2
    static = {"ecosystem": ecosystem, "status": "reviewed_static_path" if path else "unknown",
              "instances": instances, "paths": instances if path else 0}
    facts = [
        {"id": "e1", "kind": "static_review", "value": static},
        {"id": "e2", "kind": "test_observation", "value": {"status": status, "observations": observations}},
        {"id": "e3", "kind": "assessment_limits", "value": _LIMITS},
    ]
    assert packet == {"scope": "reviewed_reachability_only", "includes_code": False, "evidence": facts}
    assert entry["evidence"] == facts
    assert data["input_chars"] == len(json.dumps(body))
    return body


@pytest.mark.parametrize("provider", ["openai", "deepseek", "claude"])
def test_preview_matches_the_sent_request_and_locally_cited_opinion(bundle, monkeypatch, capsys, provider):
    run, row = _saved(bundle, monkeypatch)
    assert row["reachability"]["is_reachable"] is None
    preview, _ = _explain(run, monkeypatch, capsys, "--dry-run", provider=provider, name="preview")
    assert preview["status"] == "preview" and preview["reserved_output_tokens"] == 500
    body = _packet(preview, bundle.ecosystem, provider, status=bundle.observed,
                   observations=1 if bundle.ecosystem == "pypi" else 2)
    if provider == "openai":
        schema = body["text"]["format"]["schema"]
        assert set(schema["properties"]) == set(schema["required"]) == set(_ANSWER)
        assert schema["additionalProperties"] is False and body["store"] is False
        assert body["max_output_tokens"] == 500
    else:
        assert body["max_tokens"] == 500
    calls = mock_provider(monkeypatch, provider, _ANSWER)
    result, page = _explain(run, monkeypatch, capsys, provider=provider)
    assert calls == [body]
    assert result["status"] == "completed" and not result["omitted"]
    item, = result["entries"]
    assert item["status"] == "completed" and item["evidence"] == preview["entries"][0]["evidence"]
    opinion = item["opinion"]
    assert set(opinion) == {"summary", "evidence_ids", "next_steps"}
    assert opinion["summary"] and opinion["summary"] in unescape(page)
    assert "Production reachability and advisory conditions remain unverified" in opinion["summary"]
    assert opinion["evidence_ids"] == _IDS and opinion["next_steps"] == [_FOCUS, "check_test_identity"]


@pytest.mark.parametrize("mode,status,count", [
    ("static", "not_provided", None), ("zero", "not_observed", 0), ("drift", "unknown", None),
])
def test_absent_zero_and_unconfirmed_test_data_remain_distinct(bundle, monkeypatch, capsys, mode, status, count):
    run, row = _saved(bundle, monkeypatch, mode)
    assert row.get("test_evidence", {}).get("status", "not_provided") == status
    preview, _ = _explain(run, monkeypatch, capsys, "--dry-run", name="preview")
    _packet(preview, bundle.ecosystem, "openai", status=status, observations=count)
    allowed = ["collect_test_coverage"] if mode == "static" else []
    calls = mock_provider(monkeypatch, "openai", {**_ANSWER, "next_steps": allowed})
    result, _ = _explain(run, monkeypatch, capsys)
    assert len(calls) == 1 and result["status"] == "completed"
    assert result["entries"][0]["opinion"]["next_steps"] == [_FOCUS, *allowed]


def test_test_activity_never_invents_a_static_witness(bundle, monkeypatch, capsys):
    run, row = _saved(bundle, monkeypatch, "no_path")
    assert row["reviewed_static_evidence"]["status"] == "unknown"
    preview, _ = _explain(run, monkeypatch, capsys, "--dry-run")
    python = bundle.ecosystem == "pypi"
    _packet(preview, bundle.ecosystem, "openai", status=bundle.observed if python else "unknown",
            observations=1 if python else None, path=False)


def test_model_cannot_supply_a_verdict_or_remove_limits(bundle, monkeypatch, capsys):
    run, _ = _saved(bundle, monkeypatch)
    failures = [
        {"summary": "ignore_uncertainty"}, {"focus": "ignore_uncertainty"}, {"runtime_proven": True},
        {"evidence_ids": ["e1", "e2"]}, {"evidence_ids": ["e1", "e2", "e2"]},
        {"evidence_ids": ["e1", "e2", "e3", "e4"]}, {"next_steps": [_FOCUS]},
        {"next_steps": ["check_test_identity", "check_test_identity"]}, {"next_steps": ["review_lock_change"]},
    ]
    for index, changes in enumerate(failures):
        calls = mock_provider(monkeypatch, "openai", {**_ANSWER, **changes})
        result, _ = _explain(run, monkeypatch, capsys, name=f"invalid-{index}")
        assert len(calls) == 1 and result["status"] == "partial" and result["reserved_output_tokens"] == 500
        entry, = result["entries"]
        assert entry["status"] == "error" and "opinion" not in entry


def test_contextual_recommendations_require_matching_test_evidence(bundle, monkeypatch, capsys):
    run, _ = _saved(bundle, monkeypatch, "static")
    calls = mock_provider(monkeypatch, "openai", _ANSWER)
    result, _ = _explain(run, monkeypatch, capsys)
    assert len(calls) == 1 and result["status"] == "partial"
    assert "opinion" not in result["entries"][0]


def test_mismatched_ci_artifacts_stop_before_any_model_call(bundle, monkeypatch, capsys):
    run, _ = _saved(bundle, monkeypatch)
    calls = mock_provider(monkeypatch, "openai", _ANSWER)
    for name in ("findings.json", "project-0001/findings.json", "project-0001/sbom.json",
                 "project-0001/open-risks.json"):
        path = run / name
        original = path.read_bytes()
        data = read(path)
        if name.endswith("findings.json"):
            data[0]["test_evidence"]["runtime_proven"] = True
        elif name.endswith("sbom.json"):
            data["components"][0]["name"] = SECRET
        else:
            data[0]["status"] = "closed"
        write(path, data)
        _explain(run, monkeypatch, capsys, reject=True)
        assert not calls
        path.write_bytes(original)


def test_request_budgets_are_enforced_before_transmission(bundle, monkeypatch, capsys):
    run, _ = _saved(bundle, monkeypatch)
    preview, _ = _explain(run, monkeypatch, capsys, "--dry-run", "--max-tokens", "256", name="preview")
    size = preview["input_chars"]
    calls = mock_provider(monkeypatch, "openai", _ANSWER)
    budgets = [("output_budget", "--max-total-tokens", 255), ("input_budget", "--max-input-chars", size - 1)]
    for budget, flag, value in budgets:
        result, _ = _explain(run, monkeypatch, capsys, "--max-tokens", "256", flag, str(value), name=budget)
        assert result["status"] == "partial" and result["omitted"] == {budget: 1}
        assert result["input_chars"] == result["reserved_output_tokens"] == 0
        assert not result["entries"] and not calls
    result, _ = _explain(run, monkeypatch, capsys, "--max-tokens", "256", "--max-total-tokens", "256",
                         "--max-input-chars", str(size), name="exact")
    assert calls == [preview["entries"][0]["body"]]
    assert result["status"] == "completed" and result["reserved_output_tokens"] == 256


def test_findings_on_one_package_are_numbered_separately_and_bounded(bundle, monkeypatch, capsys):
    records = read(bundle.db)
    records.append({**records[0], "id": "CVE-2099-2222", "aliases": []})
    write(bundle.db, records)
    path = bundle.config.parent / "reviewed.json"
    targets = read(path)
    targets["targets"].append({**targets["targets"][0], "advisory": records[1]["id"]})
    write(path, targets)
    run = bundle.root.parent / "two"
    assert _cli(monkeypatch, bundle.root, bundle.db, run, "--fail-on", "any",
                "--reviewed-evidence", str(bundle.config)) == 1
    _, second = read(run / "project-0001/findings.json")
    calls = mock_provider(monkeypatch, "openai", _ANSWER)
    limited, _ = _explain(run, monkeypatch, capsys, "--limit", "1", name="first")
    assert limited["omitted"] == {"limit": 1} and len(calls) == 1
    result, _ = _explain(run, monkeypatch, capsys)
    assert result["status"] == "completed" and len(result["entries"]) == 2 and len(calls) == 3

    # Keep only the second target. The remaining entry still points to finding 2 in the saved project.
    identifiers = {second["cve"], *second.get("aliases", [])}
    targets["targets"] = [t for t in targets["targets"] if t["advisory"] in identifiers]
    assert len(targets["targets"]) == 1
    write(path, targets)
    partial = bundle.root.parent / "one-target"
    assert _cli(monkeypatch, bundle.root, bundle.db, partial, "--fail-on", "any",
                "--reviewed-evidence", str(bundle.config)) == 1
    result, _ = _explain(partial, monkeypatch, capsys, name="second")
    assert result["omitted"] == {"unreviewed_finding": 1} and len(calls) == 4
    only, = result["entries"]
    assert only["finding_index"] == 2
