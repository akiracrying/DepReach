"""Exercise the documented argv and count shared work on one authored classpath."""
from collections import Counter
import json
from pathlib import Path
import shlex

import pytest

from scripts import ci, spring_auto_review as auto
from tests.test_ci import read
from tests.test_fleet import offline
from tests.test_spring_auto import _mixed

pytestmark = pytest.mark.usefixtures("offline")


@pytest.mark.parametrize("gradle", [False, True])
def test_walkthrough_without_method_or_fingerprint(tmp_path, capsys, gradle):
    args, _ = _mixed(tmp_path, gradle=gradle)
    doc = Path(__file__).resolve().parents[1] / "docs/SPRING_ENTRY_REVIEW.md"
    name = "Gradle" if gradle else "Maven"
    section = doc.read_text(encoding="utf-8").split(f"### {name} batch")[1].split("### ")[0]
    section = section.replace("$WORK", tmp_path.as_posix()).replace("$INPUT_SHA256", args["project"]["input_sha256"])
    section = section.replace("$REVIEW_SHA256", args["project"]["jvm_calls"]["review_sha256"])
    scan, inspect = [shlex.split(block.split("~~~")[0].replace("\\\n", " ")) for block in section.split("~~~bash")[1:]]
    assert scan[:2] == ["depreach", "ci"] and inspect[:3] == ["python", "-m", "scripts.spring_auto_review"]
    assert ci.main(scan[2:]) == 1
    summary = read(tmp_path / (name.lower() + "-report") / "summary.json")
    assert summary["exit_code"] == 1 and summary["policy"]["triggered"]
    capsys.readouterr()
    assert auto.main(inspect[3:]) == 0
    text = capsys.readouterr().out
    assert "Findings 3 | eligible 2 | ambiguous 0 | unavailable 1" in text
    assert text.count("Conditional path ") == 2
    assert auto.main(inspect[3:-1]) == 0
    assert json.loads(capsys.readouterr().out) == summary["spring_auto_review"]


@pytest.mark.parametrize("extra", [0, 20, 36])
def test_capture_and_walk_counts_for_one_handler(tmp_path, monkeypatch, extra):
    args, _ = _mixed(tmp_path, extra=extra)
    calls = Counter()

    def count(owner, name):
        original = getattr(owner, name)

        def wrapped(*args, **kwargs):
            calls[name] += 1
            return original(*args, **kwargs)

        monkeypatch.setattr(owner, name, wrapped)

    count(auto.jvm_review.Review, "__init__")
    count(auto.jvm_review.Review, "traverse")
    count(auto.spring_entries, "_discover")
    result = auto.review(**args)
    assert result["totals"]["total"] == 3 + extra
    assert result["totals"]["handler_reviews"] == min(32, 2 + extra)
    # One Main replay and one conditional traversal, regardless of the number of matches here.
    assert calls == {"__init__": 1, "_discover": 1, "traverse": 2}
