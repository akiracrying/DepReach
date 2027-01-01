"""Regression controls for the offline selected JVM entry corpus."""
import json

import pytest

from scripts import evaluate_jvm_entries as corpus
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")


def test_offline_maven_gradle_and_gap(capsys):
    assert corpus.main([]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["counts"] == dict(denominator=3, correct_decisions=2, expected_uncertainty=1,
                                    errors=0, abstentions=0, skips=0)


@pytest.mark.parametrize("change", ["descriptor", "installation", "target"])
def test_negative_controls(change):
    data = json.loads(corpus.DEFAULT_CASES.read_bytes())
    case = data["cases"][1]
    if change == "descriptor":
        case["pin"]["descriptor"] = "(J)V"
    elif change == "installation":
        case["expected"]["component_ref"] = "depreach:gradle:2"
    else:
        case["expected"]["target"][2] = "(J)V"
    data["cases"] = [case]
    assert corpus.evaluate(data)["counts"]["errors"] == 1


def test_inconclusive_and_skipped(monkeypatch):
    data = json.loads(corpus.DEFAULT_CASES.read_bytes())
    data["cases"][2]["expected"]["status"] = "path_found"
    data["cases"] = data["cases"][2:]
    assert corpus.evaluate(data)["counts"]["abstentions"] == 1

    def unavailable(case):
        raise OSError

    monkeypatch.setattr(corpus, "_run", unavailable)
    assert corpus.evaluate(data)["counts"]["skips"] == 1
