import json

import pytest

from scripts import evaluate_fastapi as corpus


def test_reference_corpus(capsys):
    assert corpus.main([]) == 0
    output = capsys.readouterr().out
    assert corpus.main([]) == 0
    assert capsys.readouterr().out == output
    report = json.loads(output)
    assert report["version"] == 1
    assert report["counts"] == dict(denominator=6, correct_decisions=3, incorrect_conclusions=0,
                                    abstentions=0, expected_uncertainty=3, skips=0)
    cases = {item["id"]: item["actual"] for item in report["results"]}
    provider = cases["cross-file-provider"]
    assert provider["injection_review"]["handler"] == "api.submit"
    assert provider["provider_path_review"]["path"] == ["api.validate", "helper.parse"]
    assert "path_review" not in provider
    for name in ("ambiguous", "unrelated", "dynamic"):
        assert not cases[name]["provider_path_review"]["path"]


@pytest.mark.parametrize("change,outcome", [
    ("path", "incorrect_conclusions"), ("registration", "incorrect_conclusions"),
    ("unsupported", "abstentions"), ("io", "skips"),
])
def test_mismatches_and_skips_fail(tmp_path, capsys, monkeypatch, change, outcome):
    data = json.loads(corpus.DEFAULT_CASES.read_text(encoding="utf-8"))
    case = next(row for row in data["cases"] if row["id"] == "cross-file-provider")
    data["cases"] = [case]
    if change == "path":
        case["expected"]["provider_path_review"]["path"].insert(0, "api.submit")
    elif change == "registration":
        case["expected"]["injection_review"]["providers"][0]["line"] += 1
    elif change == "unsupported":
        case["selection"]["provider"] = "api.unregistered"
    else:
        def unavailable():
            raise OSError("private path")

        monkeypatch.setattr(corpus, "TemporaryDirectory", unavailable)
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert corpus.main(["--cases", str(path)]) == 1
    output = capsys.readouterr().out
    assert "private path" not in output
    counts = json.loads(output)["counts"]
    assert counts["denominator"] == counts[outcome] == 1
    assert counts["correct_decisions"] == counts["expected_uncertainty"] == 0


@pytest.mark.parametrize("bad", [{"version": 1, "cases": []}, {"version": 2, "cases": [{}]}])
def test_reject_invalid_corpus(bad):
    with pytest.raises(ValueError):
        corpus.evaluate(bad)


def test_invalid_selection_returns_usage_error(tmp_path, capsys):
    data = json.loads(corpus.DEFAULT_CASES.read_text(encoding="utf-8"))
    data["cases"][0]["selection"] = ["handler", "target"]
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        corpus.main(["--cases", str(path)])
    assert exc.value.code == 2
    assert "Cannot load a valid FastAPI corpus" in capsys.readouterr().err
