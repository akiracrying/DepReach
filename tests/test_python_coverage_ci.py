"""Replay a supplied coverage.py capture without executing the application or its wheels."""
import json

import pytest

from scripts import ci, watch
from tests.test_ci import advisory, read, write
from tests.test_ci_python_review import _args, _INNER, _private_data_absent, _scan, _sha, project


_RELATIVE = "inner/core.py"
_BODY = "body_line_reported"


def _inputs(project):
    root = project.parent / "private-installed-source"
    source = root / _RELATIVE
    source.parent.mkdir(parents=True)
    source.write_bytes(_INNER)
    return root, project.parent / "private-coverage.json"


def _capture(project, *, called=True, relative=False):
    root, report = _inputs(project)
    key = _RELATIVE if relative else str(root / _RELATIVE)
    lines, missing = ([2], []) if called else ([], [2])
    region = {"start_line": 1, "executed_lines": lines, "missing_lines": missing, "excluded_lines": []}
    record = {"executed_lines": [1, *lines], "missing_lines": missing, "excluded_lines": [],
              "contexts": {"1": ["private-test-context"]}, "functions": {"run": region}}
    write(report, {"meta": {"format": 3, "version": "7.18.0", "show_contexts": True},
                   "files": {key: record}})
    return root, report


def _options(root, report):
    return ["--python-coverage", str(report), "--python-coverage-root", str(root)]


def _check(project, root, report, *, status, reason=None, threshold="never"):
    output = project.parent / "report"
    digest = _sha(report.read_bytes())
    code = ci.main([*_args(project, output, threshold=threshold), *_options(root, report)])
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == (1 if threshold == "high" else 0), summary
    assert summary["findings"] == 1 and not summary["errors"] and not summary["applied"]
    service, = summary["projects"]
    evidence = service["test_evidence"]
    assert evidence["report_sha256"] == digest == _sha(report.read_bytes())
    assert evidence["counts"] == {status: 1}
    row, = read(output / "findings.json")
    assert read(output / service["artifacts"] / "findings.json") == [row]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    test = row["test_evidence"]
    assert test["status"] == status and test["reason"] == reason, test
    catalog = project.parent / "catalog.json"
    for level in (test, evidence):
        assert level["report_sha256"] == digest and level["catalog_sha256"] == _sha(catalog.read_bytes())
        assert level["is_reachable"] is None and level["runtime_proven"] is False
        assert level["conditions_evaluated"] is False and level["build_identity_verified"] is False
    assert test["first_line"] == (2 if status == _BODY else None)
    assert type(test["lines_reported"]) is int and test["lines_reported"] == (1 if status == _BODY else 0)
    if status in (_BODY, "not_observed"):
        assert test["module_source_sha256"] == _sha(_INNER)
        assert test["wheel_sha256"] == read(catalog)["wheels"][1]["sha256"]
        assert test["qualified_name"] == "inner.core.run" and test["definition_line"] == 1
    result, = read(output / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["test_evidence"] == test and "codeFlows" not in result
    assert result["properties"]["reviewedStaticEvidence"] == row["reviewed_static_evidence"]
    assert result["properties"]["isReachable"] is None
    assert "Test evidence" in (output / "index.html").read_text(encoding="utf-8")
    _private_data_absent(output)
    for path in output.rglob("*"):
        if path.is_file():
            assert not any(token in path.read_bytes() for token in (
                b"private-test-context", b"private-installed-source", b"private-coverage.json", b"private-stale"))
    return row


@pytest.mark.parametrize("relative", [True, False])
@pytest.mark.parametrize("called", [True, False])
def test_body_and_definition_have_distinct_evidence_but_identical_policy(project, called, relative):
    root, report = _capture(project, called=called, relative=relative)
    baseline, _ = _scan(project, "plain", threshold="high")
    assert "test_evidence" not in baseline
    current = _check(project, root, report, status=_BODY if called else "not_observed", threshold="high")
    assert current["reviewed_static_evidence"]["status"] == "reviewed_static_path"
    assert {k: v for k, v in current.items() if k != "test_evidence"} == baseline
    before, after = (read(project.parent / run / "summary.json") for run in ("plain", "report"))
    for key in ("coverage", "policy", "status", "exit_code", "versions_checked", "findings"):
        assert before[key] == after[key]


def test_reported_test_lines_do_not_require_a_static_call_from_the_checkout(project):
    (project / "app.py").write_bytes(b"def main():\n    return 0\n")
    row = _check(project, *_capture(project), status=_BODY)
    assert not row["reviewed_static_evidence"]["witnesses"]


def test_body_evidence_belongs_only_to_the_reviewed_advisory_on_a_shared_package(project):
    root, report = _capture(project)
    db = project.parent / "db.json"
    write(db, read(db) + [{**advisory(name="inner"), "id": "TEST-2", "aliases": ["CVE-2099-7777"]}])
    output = project.parent / "two-advisories"
    assert ci.main([*_args(project, output), *_options(root, report)]) == 0
    rows = read(output / "findings.json")
    assert len(rows) == 2 and len({row["purl"] for row in rows}) == 1
    assert {row["cve"]: row["test_evidence"]["status"] for row in rows} == {
        "CVE-2099-1111": _BODY, "CVE-2099-7777": "unsupported"}
    project_summary, = read(output / "summary.json")["projects"]
    assert project_summary["test_evidence"]["counts"] == {_BODY: 1, "unsupported": 1}
    _private_data_absent(output)


@pytest.mark.parametrize("change,status,reason", [
    ("stale", "unknown", "source_mismatch"),
    ("missing_source", "unknown", "source_missing"),
    ("no_files", "unknown", "coverage_file_missing"),
    ("wrong_prefix", "unknown", "coverage_file_missing"),
    ("ambiguous", "unknown", "ambiguous_coverage_file"),
    ("wheel_removed", "unknown", "reviewed_python_wheel_unverified"),
    ("incomplete", "unknown", "reviewed_python_incomplete_wheel_set"),
    ("catalog_hash", "unknown", "reviewed_python_module_mismatch"),
    ("unreviewed", "unsupported", "no_reviewed_target_for_advisory_version"),
])
def test_missing_or_unbound_capture_cannot_claim_a_body_line(project, change, status, reason):
    root, report = _capture(project, relative=True)
    source = root / _RELATIVE
    if change == "stale":
        source.write_bytes(_INNER.replace(b"private-inner-source", b"private-stale"))
    elif change == "missing_source":
        source.unlink()
    elif change in ("no_files", "wrong_prefix", "ambiguous"):
        data = read(report)
        files = data["files"]
        if change == "no_files":
            files.clear()
        elif change == "wrong_prefix":
            files["other/" + _RELATIVE] = files.pop(_RELATIVE)
        else:
            files[str(source)] = files[_RELATIVE]
        write(report, data)
    else:
        path = project.parent / "catalog.json"
        catalog = read(path)
        if change == "wheel_removed":
            (project.parent / "trusted-wheels" / catalog["wheels"][1]["filename"]).unlink()
        elif change == "incomplete":
            catalog["wheels"].pop(0)
        elif change == "catalog_hash":
            catalog["targets"][0]["module_source_sha256"] = "a" * 64
        else:
            catalog["targets"][0]["advisory"] = "CVE-2099-9999"
        write(path, catalog)
    row = _check(project, root, report, status=status, reason=reason)
    if change in ("stale", "missing_source", "no_files", "wrong_prefix", "ambiguous"):
        assert row["reviewed_static_evidence"]["status"] == "reviewed_static_path"


def test_saved_inventory_recheck_cannot_replay_project_test_evidence(project):
    _check(project, *_capture(project), status=_BODY)
    saved = project.parent / "report"
    output = project.parent / "watch"
    project.rename(project.parent / "retired")
    assert watch.main([str(saved), "--offline", "--advisories", str(saved.parent / "db.json"), "-o", str(output)]) == 0
    assert read(output / "summary.json")["inventory_reused"]
    for name in ("summary.json", "watch.json", "findings.json", "project-0001/findings.json", "results.sarif"):
        assert "test_evidence" not in json.dumps(read(output / name))
    assert "Test evidence" not in (output / "index.html").read_text(encoding="utf-8")
    assert read(saved / "findings.json")[0]["test_evidence"]["status"] == _BODY


@pytest.mark.parametrize("case", ["missing_report", "missing_root", "no_review", "comparison", "apply", "verify"])
def test_explicit_coverage_only_accepts_a_full_single_review(project, case):
    output = project.parent / "bad-options"
    options = _options(*_capture(project))
    if case == "missing_report":
        options = options[2:]
    elif case == "missing_root":
        options = options[:2]
    elif case == "comparison":
        base = project.parent / "base"
        base.mkdir()
        options.extend(["--base-root", str(base)])
    elif case in ("apply", "verify"):
        options.extend(["--releases", str(write(project.parent / "releases.json", []))])
        options.extend(["--apply"] if case == "apply" else ["--verify-image", "example/check@sha256:" + "a" * 64])
    with pytest.raises(SystemExit) as exc:
        ci.main([*_args(project, output, review=case != "no_review"), *options])
    assert exc.value.code == 2 and not output.exists()


@pytest.mark.parametrize("case", ["report_in_checkout", "source_in_checkout", "multiple", "nested", "malformed"])
def test_invalid_capture_or_scope_fails_before_evidence_is_published(project, case):
    root, report = _capture(project)
    if case == "report_in_checkout":
        report = report.rename(project / report.name)
    elif case == "source_in_checkout":
        root = root.rename(project / root.name)
    elif case in ("nested", "multiple"):
        child = project / "nested"
        child.mkdir()
        (child / "requirements.txt").write_bytes((project / "requirements.txt").read_bytes())
        if case == "nested":
            (project / "requirements.txt").unlink()
    else:
        report.write_bytes(b'{"meta":{"format":3},"files":"private-test-context"')
    output = project.parent / "invalid"
    assert ci.main([*_args(project, output), *_options(root, report)]) == 4
    summary = read(output / "summary.json")
    assert summary["status"] == "error" and summary["errors"]
    assert "private-test-context" not in str(summary)
    _private_data_absent(output)
