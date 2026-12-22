"""Offline first-run contract. No project code or live registry lookups."""
import json
import sys
import platform

import pytest

from scripts import doctor
from tests.test_ci import write
from tests.test_ci_profile import _npm, _python


@pytest.fixture
def repo(tmp_path, monkeypatch):
    platform.python_version()
    from packaging.markers import default_environment
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or subprocess may run")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setenv("VDB_HOME", str(tmp_path / "missing"))
    root = tmp_path / "private-name"
    root.mkdir()
    _python(root, pins="demo==1.0\nleaf==2.0\n")
    write(tmp_path / "alerts.json", [{"id": "TEST-1",
          "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"}, "versions": ["0.9"]}]}])
    write(tmp_path / "releases.json", [
        {"info": {"name": "demo", "version": "1.0", "requires_dist": ["leaf>=1"]}},
        {"info": {"name": "leaf", "version": "2.0", "requires_dist": []}}])
    return root


def test_doctor_explains_unsupported_pytest_search_path(repo, capsys):
    (repo / "pyproject.toml").write_text('[tool.pytest.ini_options]\npythonpath=["../private-dir"]\n')
    report = _check(repo, capsys, "--require-autofix", status=3)
    assert report["autofix"]["reason"] == "unsupported_python_path"
    assert any("pythonpath" in hint for hint in report["hints"])
    assert "../private-dir" not in json.dumps(report)


def _check(repo, capsys, *args, status=0, version="3.11", snapshot=True):
    flags = ["--advisories", str(repo.parent / "alerts.json")] if snapshot else []
    assert doctor.main([str(repo), "--json", "--python-version", version, *flags, *args]) == status
    capture = capsys.readouterr()
    assert not capture.err and "private-name" not in capture.out and "private-secret" not in capture.out
    report = json.loads(capture.out)
    assert report["exit_code"] == status
    assert report["autofix"]["checks"] == "not_run"
    return report


def test_go_guidance_distinguishes_declared_modules_from_imported_packages(repo, capsys):
    from tests.test_ci_go_list import _records, _save, _API
    (repo / "go.mod").write_text("module example.org/app\nrequire example.org/bridge v1.0.0\n")
    report = _check(repo, capsys)
    assert any("go-deps.json" in hint for hint in report["hints"])
    _save(repo, _records())
    report = _check(repo, capsys)
    graph, = [p for p in report["projects"] if p.get("provider") == "go-list"]
    assert graph["go_imports"]["connected_packages"] == 2 and graph["completeness"] == "complete"
    assert doctor.main([str(repo), "--advisories", str(repo.parent / "alerts.json")]) == 0
    assert "Go imports · 2 of 2 packages linked" in capsys.readouterr().out
    _save(repo, [p for p in _records() if p["ImportPath"] != _API])
    assert any("missing imports" in hint for hint in _check(repo, capsys)["hints"])


def test_missing_local_vdb_in_empty_home_is_actionable(repo, capsys):
    report = _check(repo, capsys, status=3, snapshot=False)
    assert not report["offline_scan_ready"]
    assert report["source"]["status"] == "missing"
    assert "--advisories" in " ".join(report["hints"])
    assert not (repo.parent / "missing").exists()


def test_doctor_dispatch_with_valid_snapshot_preserves_project(repo, monkeypatch, capsys):
    import depreach
    before = {p: p.read_bytes() for p in repo.rglob("*") if p.is_file()}
    monkeypatch.setattr(sys, "argv", ["depreach", "doctor", str(repo), "--advisories",
                                      str(repo.parent / "alerts.json"), "--python-version", "3.11"])
    assert depreach.main() == 0
    out = capsys.readouterr()
    assert "Offline scan   ready" in out.out and "tests not run" in out.out
    assert "unittest" in out.out and "partial" in out.out and not out.err
    assert {p: p.read_bytes() for p in repo.rglob("*") if p.is_file()} == before


def test_graph_status_explains_optional_metadata(repo, capsys):
    (repo / "requirements.in").write_text("demo>=1")
    report = _check(repo, capsys, "--require-autofix")
    assert report["offline_scan_ready"] and report["autofix"]["profile"] == "unittest"
    assert report["projects"][0]["pin_graph"]["status"] == "not_requested"
    assert "--releases" in " ".join(report["hints"])
    report = _check(repo, capsys, "--require-autofix", "--releases", str(repo.parent / "releases.json"))
    assert report["projects"][0]["pin_graph"]["status"] == "resolved"
    assert report["projects"][0]["versions"] == report["releases"]["records"] == 2


def test_bad_root_prevents_automatic_writes_but_preserves_scan(repo, capsys):
    (repo / "requirements.in").write_text("demo>=2")
    report = _check(repo, capsys, "--require-autofix", status=3)
    assert report["offline_scan_ready"] and report["autofix"]["reason"] == "unsupported_python_roots"
    report = _check(repo, capsys, "--releases", str(repo.parent / "releases.json"))
    assert report["projects"][0]["pin_graph"]["status"] == "incomplete"
    assert report["autofix"]["reason"] == "incomplete_pin_graph"


def test_target_outside_builtin_checker(repo, capsys):
    assert _check(repo, capsys, version="3.12")["autofix"]["profile"] is None
    assert _check(repo, capsys, "--require-autofix", status=3, version="3.12")["offline_scan_ready"]


def test_multiple_projects_still_allow_read_only_scan(repo, capsys):
    _npm(repo / "private-secret")
    result = _check(repo, capsys)
    assert len(result["projects"]) == 2
    assert result["autofix"]["reason"] == "multiple_projects"
    assert {p["provider"] for p in result["projects"]} == {"npm", "pinned_requirements"}


def test_node_checker(repo, capsys):
    target = repo.parent / "node"
    _npm(target)
    result = _check(target, capsys, "--require-autofix")
    assert result["autofix"]["profile"] == "node:test"


def test_sibling_checkout_has_the_same_checker_profile(repo, monkeypatch, capsys):
    sibling = repo.parent / "consumer"
    sibling.mkdir()
    monkeypatch.chdir(sibling)
    assert doctor.main(["../private-name", "--advisories", str(repo.parent / "alerts.json"), "--json",
                        "--python-version", "3.11", "--require-autofix"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["autofix"]["profile"] == "unittest"


def test_absent_tests_and_no_files_are_distinct(repo, capsys):
    root = repo.parent / "empty"
    root.mkdir()
    assert _check(root, capsys, status=3)["discovery"]["status"] == "empty"
    (root / "requirements.txt").write_text("demo==1.0")
    assert _check(root, capsys)["autofix"]["reason"] == "no_supported_tests"
    (root / "Cargo.toml").write_text("")
    assert _check(root, capsys, status=3)["discovery"]["skipped"] == {"unsupported_or_missing_lock": 1}


def test_missing_root_is_a_local_input_error(repo, capsys):
    assert _check(repo.parent / "not-found", capsys, status=4)["discovery"]["status"] == "invalid"


@pytest.mark.parametrize("filename", ["alerts.json", "releases.json", "package-lock.json"])
def test_malformed_inputs_never_leak_details(repo, capsys, filename):
    location = repo if filename == "package-lock.json" else repo.parent
    (location / filename).write_text("{private-secret")
    flags = ["--releases", str(location / filename)] if filename == "releases.json" else []
    report = _check(repo, capsys, *flags, status=4)
    assert not report["offline_scan_ready"]


def test_empty_snapshot_is_reported(repo, capsys):
    write(repo.parent / "alerts.json", [])
    assert _check(repo, capsys, status=3)["source"]["status"] == "empty"


@pytest.mark.parametrize("flags", [["--allow-pypi"], ["--write"], ["--source", "osv"],
                                    ["--python-version", "3.1\u0661"], ["--python-version", "bad"]])
def test_no_online_or_write_options(repo, flags):
    with pytest.raises(SystemExit) as exc:
        doctor.main([str(repo), *flags])
    assert exc.value.code == 2
