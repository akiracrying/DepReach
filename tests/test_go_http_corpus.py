from scripts import evaluate_go_http as corpus
from tests.test_go_http_entries import helper


def test_corpus(helper):
    binary, version = helper
    if version != "go1.27.5":
        import pytest
        pytest.skip("Synthetic capture requires Go 1.27.5")
    assert corpus.evaluate(binary) == dict(version=1, denominator=10, correct=10, expected_uncertainty=3,
                                           extraction_errors=[], false_conclusions=[], unknown_paths=1, skips=[])


def test_missing_parser(tmp_path):
    result = corpus.evaluate(tmp_path / "missing.exe")
    assert len(result["extraction_errors"]) == result["denominator"]
    assert not result["unknown_paths"] and not result["skips"]
