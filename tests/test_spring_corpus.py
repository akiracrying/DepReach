"""Count every Spring case and challenge both positive and negative controls."""
import json

import pytest

from scripts import evaluate_spring_entries as corpus
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")


def test_spring_corpus(capsys):
    assert corpus.main([]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["counts"] == dict(denominator=7, correct_decisions=5, expected_uncertainty=1,
                                    unsupported=1, errors=0, abstentions=0, skips=0)
    assert "private-route" not in repr(report)


def test_wrong_descriptor_and_unexpected_abstention():
    data = json.loads(corpus.DEFAULT_CASES.read_bytes())
    data["cases"][0]["expected"]["descriptor"] = "(I)V"
    data["cases"][5]["expected"]["status"] = "path_found"
    counts = corpus.evaluate(data)["counts"]
    assert counts["errors"] == counts["abstentions"] == 1


def test_bad_input_and_skip_are_not_unsupported(monkeypatch):
    data = json.loads(corpus.DEFAULT_CASES.read_bytes())
    data["component_ref"] = "other"
    assert corpus.evaluate(data)["counts"]["errors"] == 7

    def unavailable(data):
        raise OSError

    monkeypatch.setattr(corpus, "_run", unavailable)
    assert corpus.evaluate(data)["counts"]["skips"] == 7
