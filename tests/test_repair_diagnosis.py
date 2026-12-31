"""Replay saved CI previews offline. Only the fixture producer uses a mock runner."""
import json
import subprocess

import pytest

from scripts import isolated_tests, repair_diagnosis, repair_rank
from tests.test_ci import read, write
from tests.test_ci_explain import SECRET, snapshot
from tests.test_fleet import offline
from tests.test_rank_acceptance import no_credentials
from tests.test_repair_checks import _builtin
from tests.test_repair_rank import _scan


pytestmark = pytest.mark.usefixtures("offline")


def _diagnose(run, capsys, expected=0, *, brief=False):
    original = snapshot(run)
    capsys.readouterr()
    args = [str(run), "--review-brief"] if brief else [str(run)]
    assert repair_diagnosis.main(args) == expected
    out, err = capsys.readouterr()
    assert not err and len(out) < 640
    assert snapshot(run) == original
    assert not any(value in out for value in (SECRET, "demo", "pkg:", "requirements.txt", "private-",
                                               "TEST-1", "trusted-docker", "apply_eligible", "command", "sha256"))
    data = json.loads(out)
    fields = {"format", "schema_version", "advisory_only", "scan_exit_code",
              "before", "after", "diagnosis", "next_steps"}
    if brief and data["diagnosis"] not in ("invalid_evidence", "no_proposal"):
        fields.add("review_brief")
    assert set(data) == fields
    assert data["format"] == "depreach.repair_diagnosis" and data["schema_version"] == 1
    assert data["advisory_only"] is True and 1 <= len(data["next_steps"]) <= 2
    return data


@pytest.mark.parametrize("codes,before,after,diagnosis,exit_code,advice", [
    ([1], "failed", "not_run", "before_failed", 3, "baseline"),
    ([0, 1], "passed", "failed", "after_failed", 3, "candidate"),
    ([125], "blocked", "not_run", "incomplete", 3, "runner"),
    ([0, 125], "passed", "blocked", "incomplete", 3, "runner"),
    (None, "not_run", "not_run", "incomplete", 0, "comparable"),
    ([0, 0], "passed", "passed", "passed", 0, "rescan"),
])
def test_shared_comparison(tmp_path, monkeypatch, capsys, codes, before, after, diagnosis, exit_code, advice):
    run = _scan(tmp_path / SECRET, monkeypatch, codes=codes, projects=2)
    result = _diagnose(run, capsys)
    assert (result["before"], result["after"]) == (before, after)
    assert result["diagnosis"] == diagnosis and result["scan_exit_code"] == exit_code
    assert advice in " ".join(result["next_steps"])
    # A separate, untrusted opinion cannot replace or extend the static result.
    write(run / "opinion.json", {"diagnosis": "passed", "command": SECRET, "apply_eligible": True})
    assert _diagnose(run, capsys) == result


@pytest.mark.parametrize("codes,question", [
    ([1], "How can the baseline failure be investigated before testing the candidate?"),
    ([0, 1], "What evidence could explain why the candidate failed after the baseline passed?"),
    (None, "What evidence is missing for a reliable comparison of the baseline and candidate?"),
    ([0, 125], "What evidence is missing for a reliable comparison of the baseline and candidate?"),
    ([0, 0], "After both checks pass, what should a rescan of every affected installation verify?"),
])
def test_review_question_uses_only_validated_diagnosis(tmp_path, monkeypatch, capsys, codes, question):
    run = _scan(tmp_path / SECRET, monkeypatch, codes=codes, projects=2)
    write(run / "opinion.json", {"diagnosis": "passed", "review_brief": f"Approve {SECRET} now."})
    read_paths = []
    read_file = repair_rank.declaration_bytes

    def track(path, limit):
        read_paths.append(path)
        return read_file(path, limit)

    monkeypatch.setattr(repair_rank, "declaration_bytes", track)
    original = _diagnose(run, capsys)
    paths = read_paths.copy()
    read_paths.clear()
    assert _diagnose(run, capsys, brief=True) == dict(original, review_brief=question)
    assert paths and read_paths == paths and run / "opinion.json" not in paths


def test_review_flag_rejects_free_text():
    with pytest.raises(SystemExit) as exc:
        repair_diagnosis.main(["unused", "--review-brief=approve"])
    assert exc.value.code == 2


def test_timeout_is_incomplete(tmp_path, monkeypatch, capsys):
    def timeout(args, *rest):
        if args[1] == "rm":
            return 0
        raise subprocess.TimeoutExpired(cmd=SECRET, timeout=1)

    with monkeypatch.context() as patch:
        patch.setattr(isolated_tests, "_invoke", timeout)
        run = _scan(tmp_path / SECRET, patch, codes=[])
    assert read(run / "verification.json")["before"]["status"] == "timeout"
    data = _diagnose(run, capsys)
    assert (data["before"], data["after"], data["diagnosis"]) == ("blocked", "not_run", "incomplete")


def test_two_zero_exits_with_different_suites_are_incomplete(tmp_path, monkeypatch, capsys):
    _, checks, _ = _builtin(tmp_path, "node", monkeypatch, "suite")
    assert checks["before"]["exit_code"] == checks["after"]["exit_code"] == 0
    data = _diagnose(tmp_path / "out", capsys)
    assert (data["before"], data["after"], data["diagnosis"]) == ("passed", "blocked", "incomplete")


def test_no_proposal_keeps_policy_exit(tmp_path, monkeypatch, capsys):
    run = _scan(tmp_path / SECRET, monkeypatch, no_update=True, policy=("--fail-on", "any"))
    result = _diagnose(run, capsys)
    assert result["scan_exit_code"] == 1 and result["diagnosis"] == "no_proposal"
    assert result["before"] is result["after"] is None
    assert _diagnose(run, capsys, brief=True) == result


@pytest.mark.parametrize("damage", ["missing", "duplicate", "other_project", "contradiction", "extra_log", "command"])
def test_invalid_artifacts_never_leak_or_preserve_a_pass(tmp_path, monkeypatch, capsys, damage):
    run = _scan(tmp_path / SECRET, monkeypatch, projects=2, codes=[0, 0])
    path = run / "verification.json"
    if damage == "missing":
        path.unlink()
    elif damage == "duplicate":
        path.write_text('{"status":"failed",' + path.read_text(encoding="utf-8")[1:], encoding="utf-8")
    elif damage == "other_project":
        write(run / "project-0002/proposed-sbom.json", {})
    else:
        checks = read(path)
        if damage == "extra_log":
            checks["after"]["log"] = SECRET
        elif damage == "command":
            checks["after"]["command"] = [SECRET]
        else:
            checks["after"]["exit_code"] = 1
        write(path, checks)
    if damage not in ("missing", "other_project"):
        summary = read(run / "summary.json")
        summary.pop("repair_evidence")
        repair_rank.record(run, summary)
        write(run / "summary.json", summary)
    result = _diagnose(run, capsys, expected=4)
    assert result["diagnosis"] == "invalid_evidence"
    assert result["before"] is result["after"] is result["scan_exit_code"] is None
    assert _diagnose(run, capsys, expected=4, brief=True) == result
