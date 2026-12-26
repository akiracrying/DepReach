"""Exercise the public ranking command against real offline CI reports and a fake provider."""
import json
import re
import sys

import pytest
import requests

import depreach
from scripts import ai_review
from scripts.npm_paths import instance_ref
from tests.test_ci import read, write
from tests.test_ci_evidence_bundle import _scan, bundle, project
from tests.test_ci_explain import KEY, SECRET, mock_provider, snapshot
from tests.test_ci_explain_reach import _private_absent
from tests.test_fleet import offline
from tests.test_node_reviewed import INNER, OTHER


_LIVE = ("--live", "--model", "offline-preview")


@pytest.fixture(autouse=True)
def no_credentials(monkeypatch, offline):
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.delenv(variable, raising=False)


def _saved(bundle, monkeypatch):
    _, row, _, _ = _scan(bundle, monkeypatch, "saved", "--reviewed-evidence", str(bundle.config))
    return bundle.root.parent / "saved", row


def _invoke(run, monkeypatch, output, html, *options):
    monkeypatch.setattr(sys, "argv", ["depreach", "rank", str(run), "--output", str(output),
                                      "--html", str(html), *options])
    return depreach.main()


def _rank(run, monkeypatch, capsys, name, *options):
    before = snapshot(run.parent)
    output, html = run.parent / f"{name}.json", run.parent / f"{name}.html"
    capsys.readouterr()
    assert _invoke(run, monkeypatch, output, html, *options) == 0
    stdout, stderr = capsys.readouterr()
    _private_absent(stdout + stderr)
    assert snapshot(run.parent) == {**before, output: output.read_bytes(), html: html.read_bytes()}
    data = read(output)
    assert data["format"] == "depreach.rank" and data["schema_version"] == 1
    assert data["scan_exit_code"] == 1 and data["scan_unchanged"] is True
    assert data["advisory_only"] is True and data["includes_code"] is False
    page = html.read_text(encoding="utf-8")
    assert "default-src 'none'" in page and "<script" not in page.lower()
    for token in (SECRET, KEY, "privateSourceValue", "privateArgument", "node_modules", "pkg:", "TEST-1"):
        assert token not in page + json.dumps(data)
    if data["status"] != "completed":
        assert data["proposed_order"] == data["baseline_order"] and data["positions_changed"] == 0
        assert "next_check" not in data
    return data


def _packet(body, expected):
    _private_absent(json.dumps(body))
    packet = json.loads(body["input"])
    assert set(packet) == {"batch_id", "candidates"}
    assert re.fullmatch("[0-9a-f]{16}", packet["batch_id"])
    assert packet["candidates"] == [
        {"id": f"c{i}", "evidence_id": f"e{i}", "features": c["features"]}
        for i, c in enumerate(expected, 1)]
    for candidate in packet["candidates"]:
        assert set(candidate["features"]) == {
            "language", "duplicates", "path_status", "test_status", "gaps", "depth"}
    return packet


def test_default_preview_sends_nothing_and_discloses_only_opaque_features(bundle, monkeypatch, capsys):
    run, row = _saved(bundle, monkeypatch)
    preview = _rank(run, monkeypatch, capsys, "preview")
    assert preview["status"] == "preview" and preview["requests"] == 0 and preview["dry_run"]
    candidates = preview["candidates"]
    _packet(preview["body"], candidates)
    assert len(candidates) == len(row["reviewed_static_evidence"]["witnesses"])
    assert all(c["features"]["path_status"] == "witnessed" for c in candidates)
    if bundle.ecosystem == "pypi":
        candidate, = candidates
        assert candidate["features"]["language"] == "python"
        assert candidate["features"]["test_status"] == "observed"
    else:
        nested, direct = candidates
        assert nested["features"]["language"] == direct["features"]["language"] == "javascript"
        assert nested["features"]["duplicates"] and direct["features"]["duplicates"]
        assert nested["features"]["test_status"] == "observed"
        assert direct["features"]["test_status"] == "not_observed"
        assert nested["binding_sha256"] != direct["binding_sha256"]
        for candidate, location in ((nested, INNER), (direct, OTHER)):
            assert row["component_refs"][candidate["instance_index"] - 1] == instance_ref(location)


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_catalog_adds_only_the_missing_copy_without_borrowing_a_witness(bundle, monkeypatch, capsys):
    (bundle.root / "main.cjs").write_bytes(
        b"const lib = require('inner');\nconst outer = require('outer'); outer.start();\n")
    run, row = _saved(bundle, monkeypatch)
    witness, = row["reviewed_static_evidence"]["witnesses"]
    assert witness["component_ref"] == instance_ref(INNER)
    without = _rank(run, monkeypatch, capsys, "witnessed", *_LIVE)
    assert without["status"] == "skipped" and without["requests"] == 0
    assert without["baseline_order"] == ["c1"]
    catalog = bundle.config.with_name("reviewed.json")
    preview = _rank(run, monkeypatch, capsys, "expanded", "--catalog", str(catalog))
    assert preview["status"] == "preview" and preview["baseline_order"] == ["c1", "c2"]
    nested, direct = preview["candidates"]
    assert row["component_refs"][nested["instance_index"] - 1] == instance_ref(INNER)
    assert row["component_refs"][direct["instance_index"] - 1] == instance_ref(OTHER)
    assert nested["witness_index"] == 1 and nested["features"]["path_status"] == "witnessed"
    assert direct["witness_index"] is None and direct["features"]["path_status"] == "unconfirmed"
    assert direct["features"]["depth"] == 0 and direct["features"]["test_status"] != "observed"
    _packet(preview["body"], preview["candidates"])
    calls = _provider(monkeypatch, "reverse")
    result = _rank(run, monkeypatch, capsys, "promoted", "--catalog", str(catalog), *_LIVE)
    assert len(calls) == 1 and result["status"] == "completed"
    assert result["proposed_order"] == [direct["id"], nested["id"]]
    assert result["candidates"] == [nested, direct]


def _provider(monkeypatch, case, *, change=None):
    reply = {}
    calls = mock_provider(monkeypatch, "openai", reply)
    respond = requests.Session.post

    def post(session, url, **kwargs):
        response = respond(session, url, **kwargs)
        if change:
            change()
        if case == "timeout":
            raise requests.Timeout(SECRET)
        batch = json.loads(kwargs["json"]["input"])["batch_id"]
        order = [{"id": "c2", "evidence_id": "e2"}, {"id": "c1", "evidence_id": "e1"}]
        reply.update(batch_id=batch, order=order, next_check="inspect_call_path")
        if case == "wrong_copy":
            order[0]["evidence_id"], order[1]["evidence_id"] = "e1", "e2"
        elif case == "fabricated":
            order[0]["id"] = "c9"
        elif case == "replay":
            reply["batch_id"] = "f" * 16 if batch != "f" * 16 else "0" * 16
        elif case == "abstain":
            reply.update(order=[], next_check="abstain")
        elif case == "verdict":
            reply.update(is_reachable=True, command=SECRET)
        return response

    monkeypatch.setattr(requests.Session, "post", post)
    return calls


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("case", ["reverse", "abstain", "wrong_copy", "fabricated", "replay", "timeout", "verdict"])
def test_only_a_complete_and_correctly_cited_order_changes_the_comparison(bundle, monkeypatch, capsys, case):
    run, _ = _saved(bundle, monkeypatch)
    baseline = _rank(run, monkeypatch, capsys, "preview", "--dry-run")
    calls = _provider(monkeypatch, case)
    result = _rank(run, monkeypatch, capsys, "comparison", *_LIVE)
    body, = calls
    packet = _packet(body, baseline["candidates"])
    assert packet["batch_id"] != _packet(baseline["body"], baseline["candidates"])["batch_id"]
    assert result["requests"] == 1 and "body" not in result
    assert result["baseline_order"] == baseline["baseline_order"] == ["c1", "c2"]
    assert result["input_sha256"] == baseline["input_sha256"]
    assert result["candidates"] == baseline["candidates"]
    if case == "reverse":
        assert result["status"] == "completed" and result["positions_changed"] == 2
        assert result["proposed_order"] == ["c2", "c1"] and result["next_check"] == "inspect_call_path"
    else:
        assert result["status"] == ("abstained" if case == "abstain" else "error")


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("case", ["reverse", "timeout", "policy"])
def test_a_changed_report_invalidates_the_result_even_after_provider_failure(bundle, monkeypatch, case):
    run, _ = _saved(bundle, monkeypatch)
    before = snapshot(run.parent)
    if case == "policy":
        path = run / "summary.json"
        changed = read(path)
        changed["policy"]["require_complete"] = not changed["policy"]["require_complete"]
    else:
        path = run / "project-0001" / "findings.json"
        changed = []
    calls = _provider(monkeypatch, case, change=lambda: write(path, changed))
    assert _invoke(run, monkeypatch, run.parent / "new.json", run.parent / "new.html", *_LIVE) == 4
    assert len(calls) == 1 and read(path) == changed
    assert snapshot(run.parent) == {**before, path: path.read_bytes()}


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_missing_credentials_and_budget_caps_preserve_the_local_baseline(bundle, monkeypatch, capsys):
    run, _ = _saved(bundle, monkeypatch)
    missing = _rank(run, monkeypatch, capsys, "unavailable", *_LIVE)
    assert missing["status"] == "error" and missing["reason"] == "missing_credentials"
    assert missing["baseline_order"] == ["c1", "c2"]
    calls = _provider(monkeypatch, "reverse")
    for reason, option in (("input_budget", "--max-input-chars"), ("output_budget", "--max-total-tokens")):
        result = _rank(run, monkeypatch, capsys, reason, *_LIVE, option, "1")
        assert result["status"] == "skipped" and result["requests"] == 0
        assert result["reason"] == reason and result["candidates"] == missing["candidates"]
    limited = _rank(run, monkeypatch, capsys, "limited", *_LIVE, "--limit", "1")
    assert limited["status"] == "skipped" and limited["requests"] == 0
    assert limited["omitted"]["limit"] == 1 and len(limited["candidates"]) == 1
    assert not calls


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_check_destinations_and_model_before_spending_provider_budget(bundle, monkeypatch):
    run, _ = _saved(bundle, monkeypatch)
    calls = _provider(monkeypatch, "reverse")
    before = snapshot(run.parent)
    output = run.parent / "rank.json"
    html = run.parent / "rank.html"
    with pytest.raises(SystemExit) as exc:
        _invoke(run, monkeypatch, output, html, "--live")
    assert exc.value.code == 2
    for first, second in ((run / "rank.json", html), (output, run / "new.html"), (output, output),
                          (bundle.db, html), (output, bundle.config)):
        assert _invoke(run, monkeypatch, first, second, *_LIVE) == 4
    assert not calls and snapshot(run.parent) == before
