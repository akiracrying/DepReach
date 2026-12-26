"""Use a real coverage.py collector on one tiny, test-authored module only."""
import importlib.util
import sys

import pytest

from tests.test_ci import read
from tests.test_ci_python_review import project
from tests.test_python_coverage_ci import _BODY, _RELATIVE, _check, _inputs


@pytest.mark.parametrize("call", [False, True], ids=["import-only", "body-called"])
def test_real_coverage_json_disambiguates_import_from_execution(project, monkeypatch, call):
    coverage = pytest.importorskip("coverage", minversion="7.18.0")
    root, report = _inputs(project)
    leaf = root / _RELATIVE
    # This source is written directly by the fixture. Never load the
    # application, install or extract a wheel, or run a discovery command.
    assert leaf.read_bytes() == b"def run(value):\n    return value  # private-inner-source\n"
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    spec = importlib.util.spec_from_file_location("_depreach_synthetic_leaf", leaf)
    module = importlib.util.module_from_spec(spec)
    collector = coverage.Coverage(config_file=False, data_file=None, include=[str(leaf)])
    collector.start()
    try:
        spec.loader.exec_module(module)
        if call:
            assert module.run(42) == 42
    finally:
        collector.stop()
    collector.json_report(morfs=[str(leaf)], outfile=str(report))
    data = read(report)
    assert data["meta"]["format"] == 3
    measured, = data["files"].values()
    assert measured["executed_lines"] == ([1, 2] if call else [1])
    assert measured["functions"]["run"]["executed_lines"] == ([2] if call else [])
    assert not list(root.rglob("__pycache__"))
    _check(project, root, report, status=_BODY if call else "not_observed")
