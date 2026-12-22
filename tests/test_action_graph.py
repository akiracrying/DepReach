"""Exercise the prepared Action argv against the real offline CLI on a synthetic checkout."""
import hashlib
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from scripts import ci_setup
from tests.test_action import IMAGE, PREPARE, SETUP, SPEC, run_step, runner
from tests.test_ci import read, write


_SNAPSHOT = ".github/data/pypi-releases_1.json"


def _block_before_install(monkeypatch, changes):
    for key, value in changes.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr("subprocess.run", lambda *a, **k: pytest.fail("No child process expected"))
    with pytest.raises(SystemExit) as exc:
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
    summary = Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert "Blocked" in summary and "confidential" not in summary + str(exc.value)
    assert not Path(os.environ["GITHUB_OUTPUT"]).exists()


def test_default_action_keeps_the_scanner_runtime_and_does_not_opt_in(runner, monkeypatch):
    assert SETUP["with"]["python-version"] == "3.11"
    assert SPEC["inputs"]["python-version"]["default"] == SPEC["inputs"]["pypi-releases"]["default"] == ""
    command, _ = run_step(monkeypatch)
    assert not {"--python-version", "--releases", "--allow-pypi"} & set(command)


@pytest.mark.parametrize("version,local,active", [
    ("3.12", True, True), ("3.12.10", True, True), ("3.11.9", True, False), ("3.12", False, False),
])
def test_read_only_action_uses_explicit_python_target_and_local_paired_graph(
        runner, monkeypatch, capsys, version, local, active):
    def offline(*args, **kwargs):
        pytest.fail("Unexpected network access")

    monkeypatch.setattr("requests.Session.request", offline)
    monkeypatch.setattr("socket.socket.connect", offline)
    roots = b'outer>=1; python_version >= "3.12"  # confidential-comment\n'
    pins = b"outer==1.0\nleaf==2.0\n"
    (runner / "requirements.in").write_bytes(roots)
    (runner / "requirements.txt").write_bytes(pins)
    snapshot = write(runner / _SNAPSHOT, [
        {"info": {"name": "outer", "version": "1.0", "yanked": False, "requires_dist": ["leaf>=2"]}},
        {"info": {"name": "leaf", "version": "2.0", "yanked": False, "requires_dist": []}},
    ])
    advisory = write(runner.parent / "osv.json", [
        {"id": "TEST-LEAF", "affected": [{"package": {"name": "leaf", "ecosystem": "PyPI"}, "versions": ["2.0"]}]},
    ])
    options = ["--pypi-releases", _SNAPSHOT] if local else []
    assert ci_setup.main([str(runner), "--action-sha", "a" * 40, "--python-version", version, *options]) == 0
    flow = yaml.safe_load(capsys.readouterr().out)
    assert flow["permissions"] == {"contents": "read"}
    inputs = flow["jobs"]["scan"]["steps"][-1]["with"]
    assert inputs["python-version"] == version
    assert inputs.get("pypi-releases") == (_SNAPSHOT if local else None)
    for key, value in inputs.items():
        assert key in SPEC["inputs"] and key not in {"github-token", "github-draft"}
        monkeypatch.setenv(key.replace("-", "_").upper(), value)
    monkeypatch.setenv("ADVISORIES", str(advisory))
    command, outputs = run_step(monkeypatch, real_scan=True, token="draft-test-token")
    assert "--offline" in command
    assert not {"--allow-pypi", "--source", "--github-draft", "--verify-image", "--apply"} & set(command)
    assert command.count("--python-version") == 1 and command[command.index("--python-version") + 1] == version
    assert outputs["status"] == "0"
    report = Path(outputs["report"])
    summary = read(report / "summary.json")
    assert summary["python_version"] == version
    project, = summary["projects"]
    assert project["manifest_sha256"] == hashlib.sha256(roots).hexdigest()
    source = summary["releases"]["pypi"]
    if local:
        assert command.count("--releases") == 1 and command[command.index("--releases") + 1] == str(snapshot)
        assert source["mode"] == "snapshot" and source["sha256"] == hashlib.sha256(snapshot.read_bytes()).hexdigest()
        assert project["pin_graph"]["status"] == ("resolved" if active else "incomplete")
    else:
        assert "--releases" not in command and source["mode"] == "disabled"
        assert project["pin_graph"]["status"] == "not_requested"
    finding, = read(report / "findings.json")
    path, = finding["dependency_paths"]
    if active:
        assert path["status"] == "resolved"
        assert [step["purl"] for step in path["steps"]] == ["pkg:pypi/outer@1.0", "pkg:pypi/leaf@2.0"]
    else:
        assert path["status"] == "unknown" and not path["steps"]
    assert (runner / "requirements.txt").read_bytes() == pins and (runner / "requirements.in").read_bytes() == roots
    assert "confidential" not in capsys.readouterr().out
    for path in report.rglob("*"):
        if path.is_file():
            assert b"confidential" not in path.read_bytes()


def test_invalid_local_snapshot_fails_without_online_fallback(runner, monkeypatch):
    (runner / "requirements.in").write_bytes(b"demo>=1\n")
    (runner / "requirements.txt").write_bytes(b"demo==1.0\n")
    write(runner / _SNAPSHOT, [{"info": {"name": "confidential-no-version"}}])
    monkeypatch.setenv("ADVISORIES", str(write(runner.parent / "osv.json", [])))
    monkeypatch.setenv("PYPI_RELEASES", _SNAPSHOT)
    monkeypatch.setattr("requests.Session.request", lambda *a, **k: pytest.fail("No network fallback"))
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert "--offline" in command and "--allow-pypi" not in command
    assert outputs["status"] == "4"
    report = Path(outputs["report"])
    summary = read(report / "summary.json")
    assert summary["errors"] == [{"stage": "releases", "kind": "ValueError"}]
    assert "confidential" not in str(summary)


@pytest.mark.parametrize("version", [
    "3", "0.11", "03.12", "3.123", "3.11.", "3.12.1234", "3.12rc1", "--apply", "3.12 --allow-pypi",
    "3.12\n--apply", "3.12\n", "$(confidential)", "3.12;confidential", "3.\uFF11\uFF12", "3.11.\uFF10",
])
def test_bad_python_version_stops_before_installation(runner, monkeypatch, version):
    _block_before_install(monkeypatch, {"PYTHON_VERSION": version})


@pytest.mark.parametrize("version", ["3.11", "3.11.10", "3.12", "3.10.11"])
def test_python_draft_rejects_conflicting_marker_environment(runner, monkeypatch, version):
    config = {"PYTHON_VERSION": version, "GITHUB_EVENT_NAME": "workflow_dispatch", "REQUEST_DRAFT": "true",
              "ALLOW_PYPI": "true", "VERIFY_PYTHON": "unittest", "DOWNLOAD_WHEELS": "true", "VERIFY_IMAGE": IMAGE}
    if not version.startswith("3.11"):
        _block_before_install(monkeypatch, config)
        return
    for key, value in config.items():
        monkeypatch.setenv(key, value)
    command, _ = run_step(monkeypatch, token="draft-test-token")
    assert command[command.index("--python-version") + 1] == version
    assert {"--github-draft", "--allow-pypi", "--verify-python"} <= set(command)


@pytest.mark.parametrize("setting", [
    "not-present.json", "empty.json", "data", "data/", "data//release.json", "data/./release.json",
    "./release.json", "../release.json", "data/../release.json", "data/../../release.json",
    "/release.json", r"data\release.json", "C:/data/release.json", "https://confidential.invalid/index.json",
    "--allow-pypi", "data/--apply", "$(confidential)", "data/\nconfidential", "release.json --apply",
    "data/%2e%2e/release.json", "data/\r\n--apply", "data/../", ".", "..",
])
def test_invalid_snapshot_stops_before_installation(runner, monkeypatch, setting):
    for path in (runner / "data/release.json", runner / "release.json", runner.parent / "release.json",
                 runner / "--allow-pypi", runner / "data/--apply", runner / "$(confidential)"):
        write(path, [])
    (runner / "empty.json").write_bytes(b"")
    _block_before_install(monkeypatch, {"PYPI_RELEASES": setting})


def test_absolute_snapshot_is_disallowed_even_inside_the_workspace(runner, monkeypatch):
    snapshot = write(runner / _SNAPSHOT, [])
    _block_before_install(monkeypatch, {"PYPI_RELEASES": str(snapshot)})


@pytest.mark.parametrize("case", ["workspace", "parent", "file", "hardlink", "reparse", "oversize"])
def test_snapshot_must_be_an_unlinked_regular_file(runner, monkeypatch, case):
    snapshot = write(runner / _SNAPSHOT, [])
    target = {"workspace": runner, "parent": snapshot.parent, "reparse": snapshot.parent}.get(case, snapshot)
    original = Path.lstat

    def info(path):
        if path != target:
            return original(path)
        if case == "reparse":
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        if case in {"hardlink", "oversize"}:
            return SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2 if case == "hardlink" else 1,
                                   st_size=2 if case == "hardlink" else 128 * 1024 * 1024 + 1)
        return SimpleNamespace(st_mode=stat.S_IFLNK)

    monkeypatch.setattr(Path, "lstat", info)
    _block_before_install(monkeypatch, {"PYPI_RELEASES": _SNAPSHOT})


@pytest.mark.parametrize("conflict", [
    {"ALLOW_PYPI": "true"},
    {"REQUEST_DRAFT": "true", "GITHUB_EVENT_NAME": "schedule", "ALLOW_NPM": "true", "VERIFY_IMAGE": IMAGE},
    {"SEARCH_ALTERNATIVES": "true"},
])
def test_snapshot_never_enables_online_search_or_draft_delivery(runner, monkeypatch, conflict):
    write(runner / _SNAPSHOT, [])
    _block_before_install(monkeypatch, {"PYPI_RELEASES": _SNAPSHOT, **conflict})
