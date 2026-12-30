"""Exercise the advisory-only repair queue against real offline CI exports and simulated checks."""
import hashlib
import json
import shutil
import subprocess

import pytest
import requests

from scripts import repair_rank, shadow
from tests import test_ci_cargo as cargo, test_ci_composer_fix as composer, test_ci_npm as npm
from tests.test_ci import advisory, read, release, repo, run, write
from tests.test_ci_explain import KEY, SECRET, mock_provider, snapshot
from tests.test_fleet import offline
from tests.test_isolated_tests import docker, IMAGE
from tests.test_rank_acceptance import _invoke, _LIVE, no_credentials


def _scan(root, monkeypatch, *, codes=None, projects=1, policy=(), no_update=False):
    root.mkdir()
    source = repo.__wrapped__(root)
    for i in range(1, projects):
        folder = source / f"private-{i}"
        folder.mkdir()
        (folder / "requirements.txt").write_text(f"demo==1.2.0  # {SECRET}\n", encoding="utf-8")
    options = [] if no_update else ["--releases", str(root / "releases.json")]
    with monkeypatch.context() as patch:
        if codes is not None:
            options.extend(["--verify-image", IMAGE])
            docker.__wrapped__(patch)
            results = iter(codes)
            patch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, next(results)))
        code, out, summary = run(source, *options, *policy)
    assert code == summary["exit_code"] and not summary["errors"] and not summary["applied"]
    assert bool(summary.get("repair_evidence")) is not no_update
    return out


def _fake(monkeypatch, mode, change=None):
    reply = {}
    calls = mock_provider(monkeypatch, "openai", reply)
    send = requests.Session.post

    def post(session, url, **kwargs):
        response = send(session, url, **kwargs)
        batch = json.loads(kwargs["json"]["input"])
        if change:
            change()
        if mode == "timeout":
            raise requests.Timeout(SECRET)
        order = [{"id": c["id"], "evidence_id": c["evidence_id"]} for c in reversed(batch["candidates"])]
        reply.update(batch_id=batch["batch_id"], order=order, next_check="investigate_tests")
        if mode == "abstain":
            reply.update(order=[], next_check="abstain")
        elif mode == "authorize":
            reply.update(apply_eligible=True, command=SECRET)
        elif mode == "cross_scope":
            reply.update(next_check="inspect_call_path")
        elif mode == "fabricated":
            order[0]["id"] = "c50"
        elif mode == "mismatch":
            order[0]["evidence_id"] = order[1]["evidence_id"]
        return response

    monkeypatch.setattr(requests.Session, "post", post)
    return calls


def _compare(tmp_path, monkeypatch, runs, *options, name="rank", expected=0):
    before = [snapshot(root) for root in runs]
    flags = [value for root in runs[1:] for value in ("--compare-run", str(root))]
    output, page = tmp_path / (name + ".json"), tmp_path / (name + ".html")
    assert _invoke(runs[0], monkeypatch, output, page, "--repairs", *flags, *options) == expected
    assert [snapshot(root) for root in runs] == before
    if expected:
        assert not output.exists() and not page.exists()
        return
    data = read(output)
    html = page.read_text(encoding="utf-8")
    assert "default-src 'none'" in html and "<script" not in html.lower()
    assert data["format"] == "depreach.rank" and data["scope"] == "repair_priority"
    assert data["advisory_only"] and data["scan_unchanged"] and data["includes_code"] is False
    assert data["scan_exit_codes"] == [read(root / "summary.json")["exit_code"] for root in runs]
    assert data["scan_exit_code"] == data["scan_exit_codes"][0]
    for private in (SECRET, KEY, "demo==", "pkg:", "private-", "TEST-1", "CVE-2000", "requirements.txt",
                    "registry.invalid", "1.3.0", "apply_eligible", "trusted-docker"):
        assert private not in html + json.dumps(data)
    if data["status"] != "completed":
        assert data["baseline_order"] == data["proposed_order"] and not data["positions_changed"]
    return data


def test_repair_baseline_preserves_both_tests_and_all_scan_exits(tmp_path, monkeypatch):
    runs = [_scan(tmp_path / str(i), monkeypatch, codes=codes)
            for i, codes in enumerate(([0, 1], None, [0, 0], [1], [0, 125]))]
    runs.append(_scan(tmp_path / "policy", monkeypatch, policy=("--fail-on", "any")))
    data = _compare(tmp_path, monkeypatch, runs)
    assert data["status"] == "preview" and data["requests"] == 0
    assert data["scan_exit_codes"] == [3, 0, 0, 3, 3, 1]
    assert [c["run_index"] for c in data["candidates"]] == [3, 2, 6, 1, 4, 5]
    packet = json.loads(data["body"]["input"])
    assert packet["candidates"] == [{k: c[k] for k in ("id", "evidence_id", "features")} for c in data["candidates"]]
    for candidate, pair in zip(data["candidates"], [
            ("passed", "passed"), ("not_run", "not_run"), ("not_run", "not_run"),
            ("passed", "failed"), ("failed", "not_run"), ("passed", "blocked")]):
        assert candidate["features"] == {"before": pair[0], "after": pair[1], "ecosystem": "python",
                                         "changes": 1, "instances": 1, "removed": 1, "high": 1,
                                         "transitive": False, "joint": False, "remaining": 0}
    assert _compare(tmp_path, monkeypatch, runs, "--dry-run", name="again")["input_sha256"] == data["input_sha256"]


@pytest.mark.parametrize("mode,status", [
    ("reverse", "completed"), ("authorize", "error"), ("abstain", "abstained"), ("timeout", "error"),
    ("cross_scope", "error"), ("fabricated", "error"), ("mismatch", "error"), ("missing", "error"),
])
def test_model_can_only_suggest_an_order(tmp_path, monkeypatch, mode, status):
    runs = [_scan(tmp_path / str(i), monkeypatch, codes=codes) for i, codes in enumerate(([0, 0], [0, 1]))]
    calls = [] if mode == "missing" else _fake(monkeypatch, mode)
    result = _compare(tmp_path, monkeypatch, runs, *_LIVE)
    assert result["status"] == status and len(calls) == int(mode != "missing")
    if mode == "reverse":
        assert result["proposed_order"] == ["c2", "c1"] and result["positions_changed"] == 2
        assert result["candidates"][1]["features"]["after"] == "failed"
        assert result["scan_exit_codes"] == [0, 3]


def test_tested_together_and_display_limit_are_independent(tmp_path, monkeypatch):
    out = _scan(tmp_path / "joint", monkeypatch, projects=3, codes=[0, 0])
    data = _compare(tmp_path, monkeypatch, [out], "--limit", "2")
    assert [c["project_index"] for c in data["candidates"]] == [1, 2]
    assert all(c["features"]["joint"] for c in data["candidates"]) and data["omitted"] == {"limit": 1}
    calls = _fake(monkeypatch, "reverse")
    path = out / "project-0003/proposed-sbom.json"
    write(path, {})
    _compare(tmp_path, monkeypatch, [out], "--limit", "2", *_LIVE, name="stale", expected=4)
    assert not calls


@pytest.mark.parametrize("args,expected", [
    (("--max-input-chars", "1"), "input_budget"), (("--max-total-tokens", "1"), "output_budget"),
    (("--limit", "1"), "single_candidate"),
])
def test_limits_block_before_provider(tmp_path, monkeypatch, args, expected):
    runs = [_scan(tmp_path / "joint", monkeypatch, projects=2)]
    calls = _fake(monkeypatch, "reverse")
    data = _compare(tmp_path, monkeypatch, runs, *_LIVE, *args)
    assert data["status"] == "skipped" and data["reason"] == expected and not calls


def test_no_proposal_stays_visible_without_a_model_call(tmp_path, monkeypatch):
    out = _scan(tmp_path / "unfixed", monkeypatch, no_update=True)
    data = _compare(tmp_path, monkeypatch, [out], *_LIVE)
    assert data["status"] == "skipped" and data["reason"] == "no_candidates"
    assert data["omitted"] == {"no_proposal": 1}


def _remaining(root):
    root.mkdir()
    source = repo.__wrapped__(root)
    (source / "requirements.txt").write_bytes(b"demo==1.2.0\nother==2.0\n")
    unfixed = advisory(name="other")
    unfixed.update(id="TEST-Other", aliases=[])
    unfixed["affected"][0].update(versions=["2.0"], ranges=[])
    other = release("2.0")
    other["info"]["name"] = "other"
    other["urls"][0]["filename"] = "other-2.0-py3-none-any.whl"
    write(root / "db.json", [advisory(), unfixed])
    write(root / "releases.json", [release(), other])
    return run(source, "--releases", str(root / "releases.json"))[1]


def test_remaining_findings_break_priority_ties(tmp_path, monkeypatch):
    runs = [_remaining(tmp_path / "partial"), _scan(tmp_path / "full", monkeypatch)]
    data = _compare(tmp_path, monkeypatch, runs)
    first, second = data["candidates"]
    assert first["run_index"] == 2 and first["features"]["remaining"] == 0
    assert second["run_index"] == 1 and second["features"]["remaining"] == 1
    assert second["features"]["removed"] == 1


def _examples(root, monkeypatch):
    examples = [_remaining(root / "partial"), _scan(root / "tested", monkeypatch, codes=[0, 0]),
                _scan(root / "regression", monkeypatch, codes=[0, 1])]
    for kind in ("npm", "cargo", "composer"):
        folder = root / kind
        folder.mkdir()
        with monkeypatch.context() as patch:
            if kind == "npm":
                out, _ = npm.scan(npm.repo.__wrapped__(folder, patch))
            elif kind == "cargo":
                out, _ = cargo._scan(cargo.repo.__wrapped__(folder, patch))
            else:
                checks = composer.checker.__wrapped__(folder, patch)
                out, _ = composer._scan(composer.case.__wrapped__(folder, checks))
        examples.append(out)
    return examples


@pytest.mark.parametrize("provider", ["openai", "deepseek", "claude"])
def test_offline_comparison_across_real_proposals(tmp_path, monkeypatch, provider):
    runs = _examples(tmp_path, monkeypatch)
    result = _compare(tmp_path, monkeypatch, runs, "--provider", provider)
    assert result["status"] == "preview" and result["requests"] == 0
    flags = {c["run_index"]: c["features"] for c in result["candidates"]}
    assert len(flags) == 6 and not result["omitted"]
    assert flags[1]["remaining"] == 1 and flags[2]["after"] == "passed" and flags[3]["after"] == "failed"
    assert flags[4]["ecosystem"] == "npm" and flags[4]["instances"] == 2
    assert flags[5]["ecosystem"] == "cargo" and flags[5]["transitive"]
    assert flags[6]["ecosystem"] == "composer" and flags[6]["transitive"]
    assert [result["candidates"][i]["run_index"] for i in (0, -1)] == [2, 3]
    for item in result["candidates"]:
        assert item["binding_sha256"] not in json.dumps(result["body"])


def test_offline_review_assignments_distinguish_priority_from_validity(tmp_path, monkeypatch):
    """A valid permutation may prioritize a different investigation from the one requested."""
    partial, tested, failed, copies, cargo_run, composer_run = _examples(tmp_path, monkeypatch)
    tasks = [
        ("tested-change", [partial, tested], tested),
        ("remaining-finding", [partial, composer_run], partial),
        ("regression", [failed, tested], failed),
        ("duplicate-install", [copies, cargo_run], copies),
        ("fewer-open-findings", [partial, cargo_run], cargo_run),
        ("high-severity", [copies, composer_run], composer_run),
    ]
    correct = {"baseline_order": [], "proposed_order": []}
    for label, inputs, wanted in tasks:
        with monkeypatch.context() as patch:
            calls = _fake(patch, "reverse")
            data = _compare(tmp_path, patch, inputs, *_LIVE, name=label)
        assert data["status"] == "completed" and len(calls) == 1
        candidates = {c["id"]: inputs[c["run_index"] - 1] for c in data["candidates"]}
        for key in correct:
            if candidates[data[key][0]] == wanted:
                correct[key].append(label)
    assert correct == {
        "baseline_order": ["tested-change", "fewer-open-findings", "high-severity"],
        "proposed_order": ["remaining-finding", "regression", "duplicate-install"],
    }


@pytest.mark.parametrize("damage", ["hide_one", "hide_all", "drop", "hints", "mode", "records", "missing", "environment",
                                    "version", "remaining", "check", "policy", "count", "baseline"])
def test_rehashed_contradictions_are_refused(tmp_path, monkeypatch, damage):
    saved = _scan(tmp_path / "joint", monkeypatch, projects=2, codes=[0, 0])
    report = read(saved / "summary.json")
    if damage.startswith("hide"):
        for project in report["projects"][1 if damage == "hide_one" else 0:]:
            project["update"] = "not_requested"
    elif damage in {"drop", "hints"}:
        if damage == "drop":
            report["projects"].pop()
            report["projects_scanned"] = report["versions_checked"] = report["findings"] = 1
            rows = read(saved / "project-0001/findings.json")
        else:
            rows = read(saved / "findings.json")
            rows[0]["source_records"][0]["matched"] = False
            write(saved / "project-0001/findings.json", rows[:1])
        report["findings_sha256"] = hashlib.sha256(write(saved / "findings.json", rows).read_bytes()).hexdigest()
    elif damage == "mode":
        report["releases"]["pypi"] = {"source": "pypi", "mode": "disabled"}
    elif damage == "missing":
        del report["releases"]
    elif damage == "records":
        report["releases"]["pypi"]["records"] = 0
    elif damage == "environment":
        report["python_version"] = "3.99.0"
    elif damage in {"version", "remaining"}:
        path = saved / "project-0001/proposal.json"
        proposal = read(path)
        if damage == "version":
            proposal["actions"][0]["target_purl"] = "pkg:pypi/demo@1.2.0"
        else:
            proposal["rescan"]["remaining"] = list(proposal["rescan"]["removed"])
        write(path, proposal)
    elif damage in {"check", "baseline"}:
        path = saved / "verification.json"
        checks = read(path)
        checks["before" if damage == "baseline" else "after"]["exit_code"] = 1
        write(path, checks)
    elif damage == "count":
        report["projects_scanned"] += 1
    else:
        report["exit_code"] = 3
    report.pop("repair_evidence")
    repair_rank.record(saved, report)
    write(saved / "summary.json", report)
    calls = _fake(monkeypatch, "reverse")
    _compare(tmp_path, monkeypatch, [saved], *_LIVE, expected=4)
    assert not calls


def test_reformatted_summary_does_not_create_an_independent_run(tmp_path, monkeypatch):
    first = _scan(tmp_path / "run", monkeypatch)
    second = shutil.copytree(first, tmp_path / "copy")
    summary = second / "summary.json"
    summary.write_bytes(summary.read_bytes() + b"\n")
    _compare(tmp_path, monkeypatch, [first, second], expected=4)


@pytest.mark.parametrize("name", ["summary", "verification", "plan", "findings", "sbom", "proposal", "proposed-sbom"])
def test_changed_artifacts_on_any_run_block_before_a_request(tmp_path, monkeypatch, name):
    runs = [_scan(tmp_path / "a", monkeypatch), _scan(tmp_path / "b", monkeypatch, codes=[0, 0])]
    path = runs[1] / ("" if name in {"summary", "verification"} else "project-0001") / (name + ".json")
    if name == "summary":
        summary = read(path)
        summary["repair_evidence"]["sha256"] = "1" * 64
        write(path, summary)
    else:
        path.write_bytes(path.read_bytes() + b" ")
    calls = _fake(monkeypatch, "reverse")
    _compare(tmp_path, monkeypatch, runs, *_LIVE, expected=4)
    assert not calls


@pytest.mark.parametrize("mode", ["reverse", "timeout"])
def test_provider_cannot_race_a_second_saved_input(tmp_path, monkeypatch, mode):
    first = _scan(tmp_path / "a", monkeypatch)
    second = _scan(tmp_path / "b", monkeypatch, codes=[0, 0])
    edited = second / "project-0001/plan.json"
    calls = _fake(monkeypatch, mode, lambda: write(edited, {}))
    output, page = tmp_path / "out.json", tmp_path / "out.html"
    assert _invoke(first, monkeypatch, output, page, "--repairs", "--compare-run", str(second), *_LIVE) == 4
    assert len(calls) == 1 and not output.exists() and not page.exists()


def test_no_writes_inside_any_input_and_no_duplicate_runs(tmp_path, monkeypatch):
    first = _scan(tmp_path / "a", monkeypatch)
    second = _scan(tmp_path / "b", monkeypatch, codes=[0, 0])
    calls = _fake(monkeypatch, "reverse")
    for destination in (first, second):
        assert _invoke(first, monkeypatch, destination / "out.json", tmp_path / "out.html",
                       "--repairs", "--compare-run", str(second), *_LIVE) == 4
        assert not (destination / "out.json").exists()
    _compare(tmp_path, monkeypatch, [first, first], *_LIVE, expected=4)
    assert not calls


@pytest.mark.parametrize("flags", [["--catalog", "unused", "--repairs"], ["--compare-run", "other", "--catalog", "x"],
                                    ["--repairs", *(["--compare-run", "other"] * 16)]])
def test_scope_conflicts_are_usage_errors(flags):
    with pytest.raises(SystemExit) as exc:
        shadow.main(["unused", "-o", "ignored.json", *flags])
    assert exc.value.code == 2


@pytest.mark.parametrize("applied", [None, {}, False, 0, "", ["requirements.txt"], pytest.param(..., id="absent")])
def test_repair_rank_requires_empty_applied_list_even_with_fresh_receipt(tmp_path, monkeypatch, applied):
    saved = _scan(tmp_path / "run", monkeypatch)
    summary = read(saved / "summary.json")
    original = summary.pop("repair_evidence")
    repair_rank.record(saved, summary)
    assert summary["applied"] == [] and summary.pop("repair_evidence") == original
    if applied is ...:
        del summary["applied"]
    else:
        summary["applied"] = applied
    repair_rank.record(saved, summary)
    assert "repair_evidence" not in summary
    # Rebuild the correct digest independently of the producer's admission check.
    summary["repair_evidence"] = repair_rank._receipt(
        saved, summary, lambda path: hashlib.sha256(path.read_bytes()).hexdigest())
    assert summary["repair_evidence"] != original
    write(saved / "summary.json", summary)
    _compare(tmp_path, monkeypatch, [saved], expected=4)
