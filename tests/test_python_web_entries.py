import pytest

from scripts import evaluate_python_web_entries as corpus
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")


def test_corpus():
    report = corpus.evaluate()
    outcomes = report.pop("decisions")
    assert report == dict(version=1, denominator=16, correct=16, expected_uncertainty=9,
                          abstentions=8, false_conclusions=[], errors=[], skips=[])
    assert len(outcomes) == 16
    for name in ("reassigned", "conditional", "multiple", "dynamic"):
        row = outcomes["factory-" + name]
        assert row["status"] == "unknown" and not row["registrations"] and row["gaps"]


def test_wrong_method(monkeypatch):
    discover = corpus.flask_entries.discover

    def changed(*args):
        report = discover(*args)
        for row in report["entries"]:
            row["verb"] = "WRONG"
        return report

    monkeypatch.setattr(corpus.flask_entries, "discover", changed)
    assert corpus.evaluate()["false_conclusions"] == ["flask-direct", "flask-blueprint", "flask-factory"]
