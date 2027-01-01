"""Check the Go corpus oracle against changed evidence."""
import json

import pytest

from scripts import evaluate_go_entries as corpus
from tests.test_ci_go_list import offline

pytestmark = pytest.mark.usefixtures("offline")


def test_offline_corpus(capsys):
    assert corpus.main([]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["counts"] == dict(denominator=3, correct_decisions=2, expected_uncertainty=1,
                                    incorrect_conclusions=0, abstentions=0, skips=0)


@pytest.mark.parametrize("field", ["target", "entry", "build", "component_ref"])
def test_changed_expectation_fails(field):
    data = json.loads(corpus.DEFAULT_CASES.read_bytes())
    expected = data["cases"][0]["expected"]
    if field == "component_ref":
        expected[field] = "go-import:example.org/other"
    else:
        expected[field][{"target": "symbol", "entry": "sha256", "build": "goarch"}[field]] = "other"
    assert corpus.evaluate(data)["counts"]["incorrect_conclusions"] == 1


def test_stale_capture_rejects_batch():
    data = json.loads(corpus.DEFAULT_CASES.read_bytes())
    data["calls"]["files"][0]["sha256"] = "0" * 64
    assert corpus.evaluate(data)["counts"]["incorrect_conclusions"] == 3


def test_abstention_and_skip_stay_in_denominator(monkeypatch):
    data = json.loads(corpus.DEFAULT_CASES.read_bytes())
    original = corpus._run

    def incomplete(*args):
        rows = original(*args)
        rows[0].update(status="unknown", witnesses=[], reasons=["reflection"])
        return rows

    def unavailable(*args):
        raise OSError

    monkeypatch.setattr(corpus, "_run", incomplete)
    assert corpus.evaluate(data)["counts"]["abstentions"] == 1
    monkeypatch.setattr(corpus, "_run", unavailable)
    counts = corpus.evaluate(data)["counts"]
    assert counts["skips"] == counts["denominator"] == 3
