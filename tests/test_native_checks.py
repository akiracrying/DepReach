"""Verify the native suite gate without requiring any external tools."""
from collections import Counter
import json
import os
from pathlib import Path
import re
import sys
from types import SimpleNamespace

import pytest
import yaml

from tests import native_checks as native


def _result(directory, key="uv_smoke", **changes):
    body = dict(native._header(key), passed=native.SUITES[key], failed=0, skipped=0, errors=0)
    body.update(changes)
    path = directory / f"{key}.json"
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def test_missing_suites_are_explicit_and_never_credited(tmp_path):
    missing = native.summarize(None)
    assert missing == native.summarize(tmp_path)
    assert missing.keys() == native.SUITES.keys()
    assert all(row == dict(status="missing", platform=None, passed=0, failed=0, errors=0, skipped=0)
               for row in missing.values())
    with pytest.raises(ValueError):
        native.summarize(None, require_all=True)
    for key in native.SUITES:
        _result(tmp_path, key)
    result = native.summarize(tmp_path, require_all=True)
    assert {k: row["passed"] for k, row in result.items()} == native.SUITES
    assert all(row["status"] == "passed" and row["platform"] == sys.platform for row in result.values())
    assert str(tmp_path) not in json.dumps(result)
    (tmp_path / "uv_smoke.json").unlink()
    with pytest.raises(ValueError):
        native.summarize(tmp_path, require_all=True)


@pytest.mark.parametrize("change,status", [("failed", "failed"), ("skipped", "incomplete"), ("errors", "failed")])
def test_one_missing_result_fails_the_gate(tmp_path, change, status):
    for key in native.SUITES:
        _result(tmp_path, key)
    _result(tmp_path, "native_exports", passed=1, **{change: 1})
    row = native.summarize(tmp_path)["native_exports"]
    assert row["status"] == status and row["passed"] == row[change] == 1
    with pytest.raises(ValueError):
        native.summarize(tmp_path, require_all=True)


@pytest.mark.parametrize("damage", [
    {"passed": 0}, {"passed": False}, {"failed": True}, {"passed": 1.0}, {"passed": -1, "failed": 2},
    {"skipped": 1}, {"errors": "0"}, {"suite": "ruby_inputs"}, {"secret": "hidden"},
    {"platform": "other"}, {"test_sha256": "1" * 64}, {"schema": True}, {"schema": 2},
])
def test_invalid_or_stale_result_rejected(tmp_path, damage):
    _result(tmp_path, **damage)
    with pytest.raises(ValueError, match="Invalid native test evidence"):
        native.summarize(tmp_path)


@pytest.mark.parametrize("damage", [
    b"[]", b"null", b"{", b"\xff", b" " * 1025, b'{"a":1,"a":2}', b'{"schema":1,"schema":1}',
])
def test_raw_data_is_bounded_strict_json(tmp_path, damage):
    _result(tmp_path).write_bytes(damage)
    with pytest.raises(ValueError):
        native.summarize(tmp_path)


def test_duplicate_field_rejected_even_with_the_original_value(tmp_path):
    path = _result(tmp_path)
    text = path.read_text(encoding="utf-8")
    path.write_text('{"schema":1,' + text[1:], encoding="utf-8")
    with pytest.raises(ValueError):
        native.summarize(tmp_path)


@pytest.mark.parametrize("name", ["other.json", "uv_smoke.JSON", "uv_smoke.json.bak", "unknown"])
def test_foreign_file_rejected(tmp_path, name):
    _result(tmp_path).rename(tmp_path / name)
    with pytest.raises(ValueError):
        native.summarize(tmp_path)


@pytest.mark.parametrize("kind", ["file", "directory", "hardlink", "symlink", "fifo", "parent"])
def test_non_regular_files_and_traversal_rejected(tmp_path, kind):
    folder = tmp_path / "data"
    folder.mkdir()
    path = folder / "uv_smoke.json"
    target = _result(tmp_path)
    try:
        if kind == "file":
            folder = target
        elif kind == "directory":
            path.mkdir()
        elif kind == "hardlink":
            os.link(target, path)
        elif kind == "symlink":
            path.symlink_to(target)
        elif kind == "fifo":
            if not hasattr(os, "mkfifo"):
                pytest.skip("FIFO unavailable")
            os.mkfifo(path)
        else:
            folder = folder / ".." / "data"
    except OSError:
        pytest.skip("Link creation unavailable")
    with pytest.raises(ValueError):
        native.summarize(folder)


def _session(*nodes, collect=False):
    items = [SimpleNamespace(nodeid=node, path=native._ROOT / node.partition("::")[0]) for node in nodes]
    return SimpleNamespace(items=items, config=SimpleNamespace(option=SimpleNamespace(collectonly=collect)))


_UV = "tests/test_uv_smoke.py::test_real_offline_uv_lock_and_exact_upgrade"
_NUGET = "tests/test_native_version_order.py::test_nuget_version_release"
_MAVEN = "tests/test_native_version_order.py::test_maven_comparable_version"


@pytest.mark.parametrize("nodes", [(), (_NUGET,), (_NUGET, _NUGET),
                                   ("tests/test_go_native.py::test_local_go_proxy_is_self_contained",),
                                   ("tests/test_rebar_native.py::test_alias_keyed_hashes_and_git_boundary[literal]",)])
def test_partial_or_repeated_selection_cannot_certify_a_suite(tmp_path, nodes):
    with pytest.raises(pytest.UsageError):
        native._Recorder(tmp_path).pytest_collection_finish(_session(*nodes))
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("phases,status", [
    ("ppp", "passed"), ("s-p", "skipped"), ("psp", "skipped"), ("pfp", "failed"),
    ("f-p", "errors"), ("ppf", "errors"), ("---", "errors"), ("p-p", "errors"),
    ("pxp", "errors"), ("prp", "errors"), ("pp-", "errors"),
])
def test_selection_requires_all_three_phases_and_preserves_existing_files(tmp_path, phases, status):
    session = _session(_UV)
    recorder = native._Recorder(tmp_path)
    recorder.pytest_collection_finish(session)
    outcomes = {"p": "passed", "s": "skipped", "f": "failed", "x": "skipped", "r": "passed"}
    for when, code in zip(("setup", "call", "teardown"), phases):
        if code == "-":
            continue
        report = SimpleNamespace(when=when, outcome=outcomes[code], nodeid=_UV)
        if code == "x":
            report.wasxfail = "expected failure"
        recorder.pytest_runtest_logreport(report)
        if code == "r":
            recorder.pytest_runtest_logreport(report)
    recorder.pytest_sessionfinish(session, 0)
    path = tmp_path / "uv_smoke.json"
    raw = path.read_bytes()
    assert native.summarize(tmp_path)["uv_smoke"][status] == 1
    with pytest.raises(pytest.UsageError):
        native._Recorder(tmp_path).pytest_collection_finish(session)
    with pytest.raises(pytest.UsageError):
        recorder.pytest_sessionfinish(session, 0)
    assert raw == path.read_bytes()


@pytest.mark.parametrize("status,collect", [(0, True), (2, False), (3, False), (4, False), (5, False)])
def test_collection_and_interruption_are_not_executions(tmp_path, status, collect):
    session = _session(_MAVEN, _NUGET, collect=collect)
    recorder = native._Recorder(tmp_path)
    recorder.pytest_collection_finish(session)
    recorder.pytest_sessionfinish(session, status)
    assert not list(tmp_path.iterdir())


def test_ubuntu_runner_records_all_designated_suites_once_before_the_gate():
    workflow = yaml.safe_load((native._ROOT / ".github/workflows/tests.yml").read_bytes())
    job = workflow["jobs"]["tests"]
    assert job["runs-on"] == "ubuntu-latest"
    assert job.get("permissions", workflow["permissions"]) == {"contents": "read"}
    recorded = Counter()
    gate = False
    for step in job["steps"]:
        script = step.get("run", "").replace("\\\n", " ")
        for line in script.splitlines():
            if "python -m tests.inventory_matrix" in line:
                assert not gate and recorded == Counter(native._FILES.keys())
                assert step["if"] == "matrix.python == '3.11'"
                assert '--native-results "$RUNNER_TEMP/depreach-native" --require-native' in line
                assert "--include-calls" in line
                assert 'cat reports/inventory-matrix/summary.md >> "$GITHUB_STEP_SUMMARY"' in script
                gate = True
            if "python -m pytest" not in line:
                continue
            files = re.findall(r"tests/test_[a-z0-9_]+\.py", line)
            if "--native-output" not in line:
                assert not any(file.endswith("_native.py") for file in files)
                continue
            assert not gate and step["if"] == "matrix.python == '3.11'"
            assert '-p tests.native_checks --native-output "$RUNNER_TEMP/depreach-native"' in line
            assert all(file in native._FILES for file in files if file.endswith("_native.py"))
            recorded.update(file for file in files if file in native._FILES)
    assert gate


def test_ci_shares_only_the_three_authored_report_files_on_test_and_main_pushes():
    workflow = yaml.safe_load((native._ROOT / ".github/workflows/tests.yml").read_bytes())
    upload, = [step for step in workflow["jobs"]["tests"]["steps"]
               if step.get("with", {}).get("name", "").startswith("depreach-inventory-matrix-")]
    assert "github.event_name == 'push'" in upload["if"]
    assert "github.event.repository.default_branch" in upload["if"] and "'codex/ci-'" in upload["if"]
    assert re.fullmatch("actions/upload-artifact@[0-9a-f]{40}", upload["uses"])
    assert upload["with"]["path"].splitlines() == [
        "reports/inventory-matrix/" + name for name in ("index.html", "summary.json", "summary.md")]
    assert upload["with"]["retention-days"] == 7
