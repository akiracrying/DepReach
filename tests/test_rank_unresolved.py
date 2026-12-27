"""End-to-end review of unknown call findings, without credentials or network access."""
from functools import partial
import json

import pytest
import requests

from scripts import shadow
from tests.test_ci import read
from tests.test_ci_explain import KEY, SECRET, mock_provider, snapshot
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, no_credentials
from tests.test_rank_compilers import _cran, _elixir, _erlang, _haskell, _julia, _scan


pytestmark = pytest.mark.usefixtures("no_credentials")


@pytest.fixture
def pair(tmp_path):
    return (_scan(tmp_path / "private-julia", partial(_julia, case="typed"), 3),
            _scan(tmp_path / "private-cran", partial(_cran, mode="dispatch"), 1))


def _rank(tmp_path, monkeypatch, inputs, *options, code=0, name="rank"):
    output, page = tmp_path / (name + ".json"), tmp_path / (name + ".html")
    flags = [arg for run in inputs[1:] for arg in ("--compare-run", str(run))]
    assert _invoke(inputs[0], monkeypatch, output, page, "--unresolved", *flags, *options) == code
    if code:
        assert not output.exists() and not page.exists()
        return
    report, html = read(output), page.read_text(encoding="utf-8")
    assert report["scan_unchanged"] is report["advisory_only"] is True and report["includes_code"] is False
    assert report["policy"] == "unresolved-priority-v1" and report["scope"] == "unresolved_priority"
    assert "Unresolved call reviews" in html and "Original scans" in html
    assert "default-src 'none'" in html and "<script" not in html.lower()
    for marker in (SECRET, KEY, "private-cran", "private-julia", "pkg:", "TEST-CRAN", "dynamic_dispatch",
                   "Codec", "Gateway", "renv.lock", "Manifest.toml", "CVE-"):
        assert marker not in html + json.dumps(report)
    return report, html


def _transport(monkeypatch, provider, mode, *, change=None):
    answer = {}
    calls = mock_provider(monkeypatch, provider, answer)
    send = requests.Session.post

    def post(session, url, **kwargs):
        response = send(session, url, **kwargs)
        body = kwargs["json"]
        packet = json.loads(body["input"] if provider == "openai" else body["messages"][-1]["content"])
        if change:
            change()
        if mode == "timeout":
            raise requests.Timeout(SECRET)
        order = [{"id": "c2", "evidence_id": "e2"}, {"id": "c1", "evidence_id": "e1"}]
        answer.update(batch_id=packet["batch_id"], order=order, next_check="inspect_dispatch")
        if mode == "verdict":
            answer["is_reachable"] = True
        elif mode == "wrong_scope":
            answer["next_check"] = "inspect_call_path"
        elif mode == "abstain":
            answer.update(order=[], next_check="abstain")
        elif mode == "replay":
            answer["batch_id"] = "old-batch"
        elif mode == "wrong_ref":
            order[0]["evidence_id"] = "e1"
        return response

    monkeypatch.setattr(requests.Session, "post", post)
    return calls


@pytest.mark.parametrize("provider", ["openai", "deepseek", "claude"])
@pytest.mark.parametrize("case", ["reverse", "abstain", "wrong_scope", "wrong_ref", "timeout", "verdict", "replay"])
def test_only_order_changes_after_an_exact_reply(tmp_path, pair, monkeypatch, provider, case):
    before = [snapshot(root) for root in pair]
    options = ["--provider", provider]
    calls = _transport(monkeypatch, provider, case)
    preview, page = _rank(tmp_path, monkeypatch, pair, *options, name="preview")
    assert preview["status"] == "preview" and preview["requests"] == 0 and not calls
    assert "Inspect the outbound request" in page and "Trace indirect calls" in page
    assert "Complete coverage required" in page and "Exit code 3" in page and "Exit code 1" in page
    result, page = _rank(tmp_path, monkeypatch, pair, *options, *_LIVE)
    assert result["requests"] == len(calls) == 1 and "body" not in result
    assert before == [snapshot(root) for root in pair]
    assert result["status"] == {"reverse": "completed", "abstain": "abstained"}.get(case, "error")
    assert result["batch_id"] != preview["batch_id"]
    assert result["scan_exit_codes"] == [3, 1]
    assert [r["policy"]["triggered"] for r in result["runs"]] == [False, True]
    for key in ("runs", "candidates", "input_sha256", "omitted", "baseline_order"):
        assert result[key] == preview[key]
    body, = calls
    packet = json.loads(body["input"] if provider == "openai" else body["messages"][-1]["content"])
    assert packet == {"batch_id": result["batch_id"], "candidates": [
        {key: c[key] for key in ("id", "evidence_id", "features")} for c in result["candidates"]]}
    for c in packet["candidates"]:
        assert c["features"].keys() == {"language", "instances", "limitations", "dispatch", "identity",
                                        "bounded", "partial"}
    if case == "reverse":
        assert result["proposed_order"] == ["c2", "c1"] and result["positions_changed"] == 2
        assert "Suggested next check · inspect dispatch" in page
    else:
        assert "next_check" not in result and result["positions_changed"] == 0
        assert result["proposed_order"] == result["baseline_order"]


@pytest.mark.parametrize("options,reason", [
    (["--max-input-chars", "1"], "input_budget"), (["--max-total-tokens", "1"], "output_budget"),
    (["--limit", "1"], "single_candidate"),
])
def test_local_budget_and_omissions_are_visible(tmp_path, pair, monkeypatch, options, reason):
    calls = _transport(monkeypatch, "openai", "reverse")
    report, page = _rank(tmp_path, monkeypatch, pair, *options, *_LIVE)
    assert report["status"] == "skipped" and report["reason"] == reason and report["requests"] == 0 and not calls
    if reason == "single_candidate":
        assert "1 over limit" in page and report["omitted"] == {"limit": 1}
        assert report["runs"][1]["unresolved"] == 1 and report["runs"][1]["candidates"] == 0


def test_recheck_original_bytes_of_an_omitted_finding_after_transport(tmp_path, pair, monkeypatch):
    excluded = _scan(tmp_path / "unused", partial(_elixir, case="unused"), 1)
    path = excluded / "project-0001/findings.json"
    calls = _transport(monkeypatch, "openai", "reverse", change=lambda: path.write_bytes(path.read_bytes() + b"\n"))
    _rank(tmp_path, monkeypatch, [*pair, excluded], *_LIVE, code=4)
    assert len(calls) == 1


def test_resolved_and_unsupported_are_not_unresolved(tmp_path, monkeypatch):
    runs = [_scan(tmp_path / "positive", _haskell, 0),
            _scan(tmp_path / "unused", partial(_elixir, case="unused"), 1),
            _scan(tmp_path / "other", partial(_erlang, mode="other"), 0)]
    calls = _transport(monkeypatch, "openai", "reverse")
    report, page = _rank(tmp_path, monkeypatch, runs, *_LIVE)
    assert report["reason"] == "no_candidates" and not calls and not report["candidates"]
    assert report["omitted"] == {"witnessed": 1, "unsupported": 1, "no_path_found": 1}
    assert "No eligible unknown call results" in page and "No path found · 1" in page and "Unsupported · 1" in page


@pytest.mark.parametrize("flags", [["--repairs"], ["--catalog", "private.json"]])
def test_unresolved_scope_cannot_mix_inputs(flags):
    with pytest.raises(SystemExit) as exc:
        shadow.main(["scan", "--unresolved", "-o", "never.json", *flags])
    assert exc.value.code == 2
