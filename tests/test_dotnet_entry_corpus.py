"""Keep rejected overloads distinct from broken control captures."""
import json

import pytest

from scripts import evaluate_dotnet_entries as corpus
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")


def test_offline_corpus(capsys):
    assert corpus.main([]) == 0
    assert json.loads(capsys.readouterr().out)["counts"] == dict(
        denominator=3, correct_decisions=1, expected_uncertainty=1, unsupported=1,
        errors=0, abstentions=0, skips=0)


@pytest.mark.parametrize("case", ["changed_control", "wrong_installation", "abstention", "skip"])
def test_accounting(case, monkeypatch):
    data = json.loads(corpus.DEFAULT_CASES.read_bytes())
    outcome = "errors"
    if case == "changed_control":
        data["inputs"]["copies"]["pin"]["sha256"] = "0" * 64
        data["cases"] = [data["cases"][1]]
    elif case == "wrong_installation":
        data["cases"] = data["cases"][:1]
        data["cases"][0]["expected"]["component_ref"] = "other"
    else:
        data["cases"] = data["cases"][2:]
        if case == "abstention":
            data["cases"][0]["expected"]["status"] = "path_found"
            outcome = "abstentions"
        else:
            def unavailable(*args):
                raise OSError
            monkeypatch.setattr(corpus, "_run", unavailable)
            outcome = "skips"
    totals = corpus.evaluate(data)["counts"]
    assert totals["denominator"] == totals[outcome] == 1
