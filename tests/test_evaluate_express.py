"""Exercise the Express corpus driver without a runtime or external services."""
from copy import deepcopy
import json

import pytest

from scripts import evaluate_express as corpus


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network or project execution")
    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)


def manifest():
    return json.loads(corpus.DEFAULT_CASES.read_bytes())


def test_repeatable_reference(capsys):
    assert corpus.main([]) == 0
    output = capsys.readouterr().out
    assert corpus.main([]) == 0
    assert capsys.readouterr().out == output
    report = json.loads(output)
    counts = dict(denominator=9, correct_decisions=4, incorrect_conclusions=0,
                  expected_uncertainty=5, abstentions=0, skips=0)
    assert report["version"] == 1
    assert report["languages"] == {"javascript": counts, "typescript": counts}
    assert report["counts"] == {key: value * 2 for key, value in counts.items()}
    cases = {item["id"]: item["actual"] for item in report["results"]}
    for language in ("js", "ts"):
        witness = cases[language + "-helper-namespace"]
        assert [edge[2] for edge in witness["calls"]] == ["prepare", "codec.parse"]
        assert witness["component_ref"] == "npm-instance:node_modules/demo"
        assert cases[language + "-wrong-copy"]["status"] == "unknown"
        assert cases[language + "-commonjs"]["status"] == "unsupported"


@pytest.mark.parametrize("change,outcome", [
    ("component", "incorrect_conclusions"), ("call", "incorrect_conclusions"),
    ("path", "incorrect_conclusions"), ("edge_ref", "incorrect_conclusions"),
    ("stale", "abstentions"), ("io", "skips"),
])
def test_failure_accounting(tmp_path, capsys, monkeypatch, change, outcome):
    case = next(row for row in manifest()["cases"] if row["id"] == "ts-helper-named")
    other = "npm-instance:node_modules/parent/node_modules/demo"
    if change == "component":
        case["expected"]["component_ref"] = other
    elif change == "call":
        case["expected"]["calls"][1][-1] += 1
    elif change == "path":
        case["expected"]["path"].reverse()
    elif change == "edge_ref":
        run = corpus._run

        def wrong_copy(selection):
            result = run(selection)
            result["calls"][-1]["component_ref"] = other
            return result
        monkeypatch.setattr(corpus, "_run", wrong_copy)
    elif change == "stale":
        case["capture"] = "stale"
    else:
        def unavailable():
            raise OSError("private path")
        monkeypatch.setattr(corpus, "TemporaryDirectory", unavailable)
    path = tmp_path / "cases.json"
    path.write_text(json.dumps(dict(version=1, cases=[case])), encoding="utf-8")
    assert corpus.main(["--cases", str(path)]) == 1
    output = capsys.readouterr().out
    assert "private path" not in output
    report = json.loads(output)
    assert report["languages"]["javascript"]["denominator"] == 0
    assert report["languages"]["typescript"] == report["counts"]
    assert report["counts"]["denominator"] == report["counts"][outcome] == 1


@pytest.mark.parametrize("change", ["duplicate", "version", "language", "empty"])
def test_invalid_manifest(change):
    data = manifest()
    if change == "duplicate":
        data["cases"] = [data["cases"][0], deepcopy(data["cases"][0])]
    elif change == "version":
        data["version"] = True
    elif change == "language":
        data["cases"][0]["language"] = "../invalid"
    else:
        data["cases"] = []
    with pytest.raises(ValueError):
        corpus.evaluate(data)
