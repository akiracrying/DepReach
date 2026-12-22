import json
import socket
from pathlib import Path

import pytest
import requests

from scripts import evaluate_ci


@pytest.fixture(autouse=True)
def forbid_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The synthetic corpus must not contact a provider")

    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)


def _read(path):
    return json.loads(path.read_bytes())


def test_frozen_corpus_runs_every_project_in_a_fresh_directory(tmp_path, monkeypatch):
    output = tmp_path / "evaluation"
    original = evaluate_ci.ci.main
    inputs = []

    def verify(argv):
        assert "--offline" in argv and "--advisories" in argv and "--apply" not in argv
        root = Path(argv[0])
        assert root.is_dir() and not root.is_relative_to(evaluate_ci.CORPUS)
        assert root not in inputs
        inputs.append(root)
        return original(argv)

    monkeypatch.setattr(evaluate_ci.ci, "main", verify)
    assert evaluate_ci.main(["--output", str(output)]) == 0
    result = _read(output / "summary.json")
    assert result["corpus_sha256"] == "7915ae6a4ed88f94bce75c113901ea8c9025237ef7fbe83c401ebb042a1e9827"
    assert result["passed"] and result["projects"] == len(inputs) == 14
    assert not any(path.exists() for path in inputs)
    assert result["skipped_projects"] == result["incorrect_projects"] == 0
    expected = {"inventory": (14, 0), "coverage": (14, 0), "advisories": (12, 2),
                "paths": (6, 4), "reachability": (0, 10)}
    for category, (correct, unknown) in expected.items():
        assert result["categories"][category] == {
            "denominator": correct + unknown, "correct": correct, "abstentions": unknown,
            "incorrect": 0, "skipped": 0,
        }
    duplicate, = _read(output / "runs" / "npm-duplicate" / "findings.json")
    assert len(duplicate["installation_paths"]) == len(duplicate["component_refs"]) == 2
    assert _read(output / "runs" / "py-range-gap" / "summary.json")["exit_code"] == 3


def test_output_corruption_and_skipped_runs_are_counted_separately(tmp_path, monkeypatch):
    original = evaluate_ci.ci.main

    def corrupt(argv):
        directory = Path(argv[argv.index("--output") + 1])
        if directory.name == "py-fixed":
            raise RuntimeError("unavailable synthetic input")
        code = original(argv)
        filename = directory / "findings.json"
        rows = _read(filename)
        if directory.name == "npm-duplicate":
            rows[0]["installation_paths"].pop()
        if directory.name == "py-chain":
            rows[0]["dependency_paths"][0].update(status="unknown", steps=[], reasons=["no_dependency_path_from_root"])
        if directory.name == "py-conflict":
            rows[0]["reachability"].update(status="reachable", is_reachable=True)
        if directory.name == "npm-alias-gap":
            rows[0]["aliases"] = []
        filename.write_text(json.dumps(rows), encoding="utf-8")
        return code

    monkeypatch.setattr(evaluate_ci.ci, "main", corrupt)
    output = tmp_path / "regression"
    assert evaluate_ci.main(["--output", str(output)]) == 1
    result = _read(output / "summary.json")
    assert not result["passed"] and result["incorrect_projects"] == 4 and result["skipped_projects"] == 1
    assert result["categories"]["inventory"]["skipped"] == 1
    assert result["categories"]["paths"]["incorrect"] == 2
    assert result["categories"]["paths"]["abstentions"] == 4
    assert result["categories"]["reachability"]["incorrect"] == 1
    assert result["categories"]["advisories"]["incorrect"] == 1
    details = {r["project"]: r for r in result["results"]}
    assert details["py-fixed"]["scan_error"] == "RuntimeError"
    assert details["npm-duplicate"]["differences"]["paths"]["actual"] == ["invalid_instance_set"]
    assert details["py-chain"]["differences"]["paths"]["actual"] == ["no_dependency_path_from_root"]


def test_evaluation_never_reuses_existing_output(tmp_path):
    target = tmp_path / "summary.json"
    target.write_bytes(b"existing")
    with pytest.raises(SystemExit, match="2"):
        evaluate_ci.main(["--output", str(tmp_path)])
    assert target.read_bytes() == b"existing"


def test_corpus_rejects_missing_expectations_and_external_files(tmp_path, monkeypatch):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "projects.json").write_text(json.dumps({"py-sample": {"../file": []}}))
    (fixtures / "expectations.json").write_text("{}")
    monkeypatch.setattr(evaluate_ci, "CORPUS", fixtures)
    with pytest.raises(ValueError, match="corpus case"):
        evaluate_ci.evaluate(tmp_path / "output")
    with pytest.raises(ValueError, match="fixture files"):
        evaluate_ci._inputs(fixtures, {"../file": []})
    assert not (tmp_path / "file").exists()
