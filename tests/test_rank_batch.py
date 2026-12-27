"""Exercise call review across trusted CI jobs with separate projects, entries and exits."""
import json
import shutil

import pytest

from scripts import ci, shadow
from tests.test_ci import read
from tests.test_ci_evidence_bundle import bundle, project
from tests.test_ci_explain import snapshot
from tests.test_ci_python_review import _args
from tests.test_fleet import offline
from tests.test_rank_acceptance import _invoke, _LIVE, _packet, _provider, _saved, no_credentials


@pytest.fixture
def runs(bundle, project, monkeypatch, tmp_path):
    web, _ = _saved(bundle, monkeypatch)
    api = tmp_path / "private-api"
    assert ci.main(_args(project, api)) == 0
    return web, api


def _compare(runs, monkeypatch, tmp_path, *options, name="rank", code=0):
    out, html = tmp_path / (name + ".json"), tmp_path / (name + ".html")
    flags = [value for root in runs[1:] for value in ("--compare-run", str(root))]
    assert _invoke(runs[0], monkeypatch, out, html, *flags, *options) == code
    if code:
        assert not out.exists() and not html.exists()
        return
    page = html.read_text(encoding="utf-8")
    report = read(out)
    assert "default-src 'none'" in page and "<script" not in page.lower()
    assert "Original scans" in page and "Run 2" in page
    assert report["scan_unchanged"] is report["advisory_only"] is True and report["includes_code"] is False
    assert report["policy"] == "review-priority-batch-v1" and report["scope"] == "review_priority"
    assert report["scan_exit_codes"] == [read(run / "summary.json")["exit_code"] for run in runs]
    assert report["scan_exit_code"] == report["scan_exit_codes"][0]
    for private in ("private-", "pkg:", "privateSourceValue", "node_modules", "TEST-1", "app.main"):
        assert private not in page + json.dumps(report)
    for candidate in report["candidates"]:
        assert f'Run {candidate["run_index"]} · Project 1 · Finding 1' in page
    return report


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("limit,counts,omissions", [
    (1, [1, 0], [1, 1]), (2, [1, 1], [1, 0]), (3, [2, 1], [0, 0]), (32, [2, 1], [0, 0]),
])
def test_each_scan_has_a_turn_before_another_copy_is_considered(runs, tmp_path, monkeypatch, limit, counts, omissions):
    before = [snapshot(run) for run in runs]
    report = _compare(runs, monkeypatch, tmp_path, "--limit", str(limit))
    assert report["status"] == "preview" and report["requests"] == 0
    assert report["scan_exit_codes"] == [1, 0]
    assert report["runs"] == [
        {"run_index": i + 1, "scan_exit_code": 1 - i, "candidates": counts[i],
         "omitted": {"limit": omissions[i]} if omissions[i] else {}} for i in range(2)]
    assert report["omitted"] == ({"limit": sum(omissions)} if sum(omissions) else {})
    candidates = report["candidates"]
    assert candidates[0]["run_index"] == 1
    assert sorted(c["run_index"] for c in candidates) == [1] * counts[0] + [2] * counts[1]
    if limit > 1:
        assert candidates[0]["features"]["test_status"] == "observed"
        assert {c["features"]["language"] for c in candidates} == {"python", "javascript"}
    _packet(report["body"], candidates)
    other = _compare(runs[::-1], monkeypatch, tmp_path, "--limit", str(limit), name="swapped")
    assert report["input_sha256"] != other["input_sha256"]
    assert other["scan_exit_codes"] == [0, 1]
    if limit == 1:
        assert other["candidates"][0]["features"]["language"] == "python"
    assert [snapshot(run) for run in runs] == before


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("case", ["reverse", "abstain", "wrong_copy", "fabricated", "replay", "timeout", "verdict"])
def test_one_request_can_only_suggest_an_order_across_runs(runs, monkeypatch, tmp_path, case):
    before = [snapshot(run) for run in runs]
    flags = ("--limit", "2")
    preview = _compare(runs, monkeypatch, tmp_path, *flags)
    calls = _provider(monkeypatch, case)
    result = _compare(runs, monkeypatch, tmp_path, *flags, *_LIVE, name="live")
    body, = calls
    _packet(body, preview["candidates"])
    assert result["requests"] == 1 and result["scan_exit_codes"] == [1, 0]
    assert result["input_sha256"] == preview["input_sha256"]
    assert result["candidates"] == preview["candidates"]
    assert result["baseline_order"] == ["c1", "c2"]
    if case == "reverse":
        assert result["status"] == "completed" and result["proposed_order"] == ["c2", "c1"]
    else:
        assert result["status"] == ("abstained" if case == "abstain" else "error")
        assert result["proposed_order"] == result["baseline_order"] and result["positions_changed"] == 0
    assert [snapshot(run) for run in runs] == before


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("kind", ["summary.json", "project-0001/sbom.json", "project-0001/findings.json"])
def test_even_an_omitted_run_is_bound_after_the_provider_returns(runs, kind, monkeypatch, tmp_path):
    unreviewed = tmp_path / "no-witness"
    assert ci.main(_args(tmp_path / "checkout", unreviewed, review=False)) == 0
    batch = [*runs, unreviewed]
    baseline = _compare(batch, monkeypatch, tmp_path, "--limit", "2")
    assert baseline["runs"][2]["omitted"] == {"unreviewed_finding": 1}
    target = unreviewed / kind
    original = target.read_bytes()
    calls = _provider(monkeypatch, "reverse", change=lambda: target.write_bytes(original + b" "))
    _compare(batch, monkeypatch, tmp_path, "--limit", "2", *_LIVE, name="drift", code=4)
    assert len(calls) == 1


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
def test_repeated_inputs_and_destination_collisions_never_use_credentials(runs, monkeypatch, tmp_path):
    web, api = runs
    copy = tmp_path / "copy"
    shutil.copytree(api, copy)
    (copy / "summary.json").write_text(json.dumps(read(copy / "summary.json"), sort_keys=True), encoding="utf-8")
    calls = _provider(monkeypatch, "reverse")
    for run in (web, api, copy):
        _compare([web, api, run], monkeypatch, tmp_path, *_LIVE, code=4)
    for destination in runs:
        _compare(runs, monkeypatch, destination, *_LIVE, code=4)
    assert not calls


@pytest.mark.parametrize("flags", [["--catalog", "unused", "--compare-run", "api"], ["--compare-run", "web"] * 16])
def test_batch_argument_conflicts(flags):
    with pytest.raises(SystemExit) as exc:
        shadow.main(["unused", "-o", "ignored.json", *flags])
    assert exc.value.code == 2


@pytest.mark.parametrize("bundle", ["npm"], indirect=True)
@pytest.mark.parametrize("index", [0, 1], ids=["npm", "python"])
@pytest.mark.parametrize("case", ["missing", "exit", "triggered", "incomplete", "new_only", "counter", "extra"])
def test_validate_policy_even_outside_the_window(runs, monkeypatch, tmp_path, case, index):
    target = runs[index]
    path = target / "summary.json"
    summary = read(path)
    if case == "missing":
        del summary["policy"]
    elif case == "exit":
        summary.update(status="observed" if not index else "policy_failed", exit_code=index)
    elif case == "triggered":
        summary["policy"]["triggered"] = not summary["policy"]["triggered"]
    elif case == "incomplete":
        summary.update(status="incomplete", exit_code=3)
    elif case == "new_only":
        summary["policy"]["new_only"] = True
    elif case == "counter":
        summary["projects_scanned"] = True
    else:
        summary["scan_exit_codes"] = [0, 0]
    path.write_text(json.dumps(summary), encoding="utf-8")
    calls = _provider(monkeypatch, "reverse")
    _compare([target], monkeypatch, tmp_path, *_LIVE, code=4)
    _compare([runs[1 - index], target], monkeypatch, tmp_path, *_LIVE, "--limit", "1", code=4)
    assert not calls
