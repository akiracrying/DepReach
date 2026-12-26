"""Constrain attribution even when a reviewed record names more than one candidate."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scripts import python_test_evidence as evidence
from tests.test_ci import read, write
from tests.test_ci_python_review import _INNER, _sha, project
from tests.test_python_coverage_ci import _capture, _check


@pytest.mark.parametrize("case,reason", [
    ("conflicting_symbols", "ambiguous_reviewed_target"),
    ("advisory_and_alias", "ambiguous_reviewed_target"),
    ("wrong_module", "reviewed_python_module_mismatch"),
    ("overspent", "test_evidence_limit"),
])
def test_preconditions_before_binding_a_hit(project, case, reason, monkeypatch):
    root, report = _capture(project)
    path = project.parent / "catalog.json"
    catalog = read(path)
    target, = catalog["targets"]
    if case == "conflicting_symbols":
        catalog["targets"].append(dict(target, qualified_name="inner.core.other"))
    elif case == "advisory_and_alias":
        db, = read(project.parent / "db.json")
        catalog["targets"].append(dict(target, advisory=db["id"]))
    elif case == "wrong_module":
        target["qualified_name"] = "other.core.run"
    else:
        monkeypatch.setattr(evidence, "_MAX_ANALYSIS", len(_INNER) - 1)
    write(path, catalog)
    _check(project, root, report, status="unknown", reason=reason)


@pytest.mark.parametrize("change", ["different_version", "two_refs", "missing_version", "none"])
def test_match_one_version_and_charge_only_once_per_definition(tmp_path, change):
    url = "pkg:pypi/inner@1.0.0"
    row = {"component_refs": ["one"], "purl": url, "installed_version": "1.0.0"}
    if change == "different_version":
        row["installed_version"] = "1.0.1"
    if change == "two_refs":
        row["component_refs"].append("two")
    if change == "missing_version":
        del row["installed_version"]
    rows = [dict(row), dict(row)]
    target = {"purl": url, "qualified_name": "inner.core.run", "relative_file": "inner/core.py",
              "module_source_sha256": _sha(_INNER), "line": 1}
    matches = [[dict(target, advisory=key)] for key in ("TEST-1", "TEST-2")]
    wheels = {url: SimpleNamespace(root=tmp_path, files=[(tmp_path / "inner/core.py", _INNER)])}
    catalog = SimpleNamespace(sha256="2" * 64, wheels={url: ("placeholder", "a" * 64)})
    snapshot = SimpleNamespace(sha256="3" * 64, get=Mock(return_value=(None, "source_mismatch")))
    summary = evidence.correlate(rows, matches, wheels, catalog, snapshot, {})
    assert summary["counts"] == {"unknown": 2}
    assert summary["status"] == "incomplete"
    expected = "source_mismatch" if change == "none" else "finding_version_mismatch"
    assert all(row["test_evidence"]["reason"] == expected for row in rows)
    assert snapshot.get.call_count == int(change == "none")
