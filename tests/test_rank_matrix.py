"""Verify that the offline comparison scores only complete, validated orders."""
from collections import Counter
import json
import os
from pathlib import Path

import pytest

from scripts import ai_review, shadow
from tests import rank_matrix


def _read(directory):
    return {p.name: p.read_bytes() for p in directory.iterdir()}


def test_offline_matrix_scores_scripted_priorities_and_is_reproducible(tmp_path, monkeypatch):
    for _, variable in ai_review.PROVIDERS.values():
        monkeypatch.setenv(variable, "private fixture value")
    requests = []
    original = shadow.shadow_provider.ask

    def observe(provider, body, packet, timeout):
        assert all(variable not in os.environ for _, variable in ai_review.PROVIDERS.values())
        requests.append(packet)
        return original(provider, body, packet, timeout)

    monkeypatch.setattr(shadow.shadow_provider, "ask", observe)
    first, second = tmp_path / "first", tmp_path / "second"
    assert rank_matrix.main(["--output", str(first)]) == 0
    files = _read(first)
    assert set(files) == {"summary.json", "summary.md"}
    assert len(requests) == 22
    report = json.loads(files["summary.json"])
    assert report["passed"] is True and report["live_requests"] == 0
    cases, totals = report["cases"], report["totals"]
    assert totals == {
        "denominator": 24, "paired": 12, "baseline_correct": 6, "baseline_incorrect": 6,
        "suggested_correct": 6, "suggested_incorrect": 6, "abstentions": 3,
        "invalid": 3, "technical_errors": 4, "skipped": 2, "failed": 0,
    }
    assert len(cases) == totals["denominator"]
    counts = Counter(row["outcome"] for row in cases)
    assert all(totals[key] == count for key, count in counts.items())
    paired = [row for row in cases if row["outcome"] == "paired"]
    assert {row["profile"] for row in paired} == {
        "dart", "swift", "typescript", "gradle", "maven", "go", "npm", "python", "dotnet", "rust", "php", "ruby",
    }
    assert {row["scan_exit_code"] for row in cases} == {0, 1, 3}
    for field in ("baseline", "suggested"):
        assert sum(row[field] == row["reference"] for row in paired) == totals[field + "_correct"]
        assert sum(row[field] != row["reference"] for row in paired) == totals[field + "_incorrect"]
        assert all(field not in row for row in cases if row["outcome"] != "paired")
    for content in files.values():
        assert b"private" not in content and b"batch_id" not in content and b"binding_sha256" not in content
    assert b"No model was called" in files["summary.md"]
    with pytest.raises(SystemExit) as exc:
        rank_matrix.main(["--output", str(first)])
    assert exc.value.code == 2 and _read(first) == files and len(requests) == 22
    assert rank_matrix.main(["--output", str(second)]) == 0 and _read(second) == files


@pytest.mark.parametrize("damage", ["order", "exit", "scan", "missing_case"])
def test_regressions_and_missing_controls_return_nonzero(tmp_path, monkeypatch, damage):
    original = shadow.main

    def change(argv):
        code = original(argv)
        path = Path(argv[-1])
        report = json.loads(path.read_bytes())
        if damage == "order" and report["status"] == "abstained":
            report["proposed_order"].reverse()
        elif damage == "exit":
            report["scan_exit_code"] = 4
        elif damage == "scan":
            (Path(argv[0]) / "summary.json").write_text("changed", encoding="utf-8")
        path.write_text(json.dumps(report), encoding="utf-8")
        return code

    if damage == "missing_case":
        monkeypatch.setattr(rank_matrix, "_CASES", rank_matrix._CASES[:-1])
    else:
        monkeypatch.setattr(shadow, "main", change)
    target = tmp_path / "output"
    assert rank_matrix.main(["--output", str(target)]) == 1
    report = json.loads((target / "summary.json").read_bytes())
    assert report["passed"] is False
    if damage == "missing_case":
        assert report["totals"]["denominator"] == 22
    else:
        assert report["totals"]["failed"] == (3 if damage == "order" else 24)
