"""Replay a trusted, read-only mitigation scan through two daily rechecks."""
import os
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest
from packaging.markers import default_environment

from scripts import watch
from tests.test_action import IMAGE, PREPARE, SCAN, SPEC, run_step, runner
from tests.test_watch import read, write
from tests.test_watch_events import GHSA, PURL, _day, _policy, _severity, _verify_digests


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package installations or external tools in Action tests")

    for api in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo", "subprocess.Popen"):
        monkeypatch.setattr(api, forbidden)


@pytest.fixture
def policy(runner, monkeypatch):
    temp = Path(os.environ["RUNNER_TEMP"])
    folder = temp / "approved records"
    folder.mkdir()
    path = write(folder / "service policy.json", _policy())
    snapshot = write(temp / "advisories.json", [_severity("HIGH", aliases=[GHSA])])
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    monkeypatch.setenv("MITIGATIONS", str(path))
    monkeypatch.setenv("ADVISORIES", str(snapshot))
    return path


def test_policy_is_optional_and_never_requests_a_draft_credential():
    assert SPEC["inputs"]["mitigations"]["default"] == ""
    assert PREPARE["env"]["MITIGATIONS"] == "${{ inputs.mitigations }}"
    assert "inputs.mitigations == ''" in SCAN["env"]["DRAFT_TOKEN"]


def _check_open(folder, policy, expected):
    _verify_digests(folder, policy)
    row, = read(folder / "findings.json")
    risk, = read(folder / "project-0001/open-risks.json")
    assert row["purl"] == risk["purl"] == PURL
    assert read(folder / "summary.json")["findings"] == 1
    assert len(read(folder / "results.sarif")["runs"][0]["results"]) == 1
    assert risk["status"] == "open" and risk["mitigation_status"] == expected
    if expected == "active":
        assert risk["next_action"]["kind"] == "verify_mitigation"
        assert risk["mitigation"]["measures"] == ["private-measure"]
    else:
        assert risk["next_action"]["kind"] == "review_expired_mitigation"


@pytest.mark.parametrize("event,threshold,status", [("schedule", "never", "0"), ("workflow_dispatch", "any", "1")])
def test_action_seeds_open_risk_expiry_without_suppressing_findings(
        runner, policy, monkeypatch, capsys, event, threshold, status):
    _day(monkeypatch, 1)
    pins = runner / "requirements.txt"
    pins.write_bytes(b"demo==1.0\n")
    original = policy.read_bytes().ljust(32 * 1024)
    policy.write_bytes(original)
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("FAIL_ON", threshold)
    command, outputs = run_step(monkeypatch, real_scan=True, token="draft-test-token")
    assert outputs["status"] == status
    assert command.count("--mitigations") == 1
    assert command[command.index("--mitigations") + 1] == str(policy)
    assert {"--offline", "--advisories"} <= set(command)
    assert not {"--apply", "--github-draft", "--mitigation-rule", "--source"} & set(command)
    report = Path(outputs["report"])
    _check_open(report, policy, "active")
    assert pins.read_bytes() == b"demo==1.0\n"
    log = (report.parent / "scan.log").read_text(encoding="utf-8")
    summary = Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    runner.rename(runner.parent / "unavailable checkout")
    for day, expected in ((2, 1), (3, 0)):
        _day(monkeypatch, day)
        out = policy.parent.parent / f"day-{day}"
        code = watch.main([str(report), "--offline", "--advisories", os.environ["ADVISORIES"],
                           "--mitigations", str(policy), "--fail-on-event", "mitigation_expired",
                           "--output", str(out)])
        state = read(out / "watch.json")
        assert code == state["exit_code"] == expected
        assert [row["kind"] for row in state["events"]] == ["mitigation_expired"] * expected
        assert state["event_policy"]["matched"] == ({"mitigation_expired": 1} if expected else {})
        _check_open(out, policy, "expired")
        report = out
    assert policy.read_bytes() == original
    stdout, stderr = capsys.readouterr()
    for marker in ("private-owner", "private-measure", "private-link.invalid", "draft-test-token"):
        assert marker not in log + stdout + stderr + summary + str(command) + str(outputs)


@pytest.fixture
def blocked(policy, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("Unsafe mitigations must be rejected before creating a venv or installing the Action")

    monkeypatch.setattr("subprocess.run", forbidden)

    def check():
        with pytest.raises(SystemExit) as exc:
            exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})
        summary = Path(os.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
        assert "Blocked" in summary
        assert not Path(os.environ["GITHUB_OUTPUT"]).exists()
        stdout, stderr = capsys.readouterr()
        for marker in ("private-owner", "private-measure", "private-link.invalid", str(policy)):
            assert marker not in stdout + stderr + summary + str(exc.value)

    return check


@pytest.mark.parametrize("key,value", [
    ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_EVENT_NAME", "pull_request_target"),
    ("GITHUB_EVENT_NAME", "workflow_run"), ("GITHUB_EVENT_NAME", "push"), ("GITHUB_EVENT_NAME", ""),
    ("GITHUB_REF_TYPE", "tag"), ("GITHUB_REF_NAME", "feature"), ("DEFAULT_BRANCH", ""),
    ("GITHUB_SERVER_URL", "https://github.com.invalid"), ("GITHUB_ACTIONS", "false"), ("RUNNER_OS", "Windows"),
])
def test_policy_requires_trusted_default_branch_job(blocked, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    blocked()


@pytest.mark.parametrize("settings", [
    {"AUTOFIX": "true"}, {"ALLOW_PYPI": "true"}, {"ALLOW_NPM": "true"}, {"ALLOW_CARGO": "true"},
    {"PYPI_RELEASES": "releases.json"}, {"OMIT_DEV": "true"}, {"SCAN_DIRECTORY": "service"},
    {"ALLOW_NPM": "true", "VERIFY_IMAGE": IMAGE},
    {"ALLOW_PYPI": "true", "VERIFY_IMAGE": IMAGE, "REQUEST_DRAFT": "true"},
    {"ALLOW_NPM": "true", "VERIFY_IMAGE": IMAGE, "VERIFY_NODE": "true", "DOWNLOAD_NPM_ARCHIVES": "true",
     "REQUEST_DRAFT": "true", "PROJECT_DIRECTORY": "service"},
    {"ALLOW_PYPI": "true", "VERIFY_IMAGE": IMAGE, "VERIFY_PYTHON": "unittest", "DOWNLOAD_WHEELS": "true"},
    {"REVIEWED_EVIDENCE": "evidence.json"}, {"BASE_ROOT": "base"},
])
def test_policy_requires_a_full_read_only_scan(runner, blocked, monkeypatch, settings):
    write(runner / "releases.json", [])
    for key, value in settings.items():
        if key in {"BASE_ROOT", "REVIEWED_EVIDENCE"}:
            value = str(runner.parent / value)
        monkeypatch.setenv(key, value)
    blocked()


@pytest.mark.parametrize("case", [
    "relative", "outside", "inside_checkout", "workspace_under_temp", "traversal", "control", "missing",
    "empty", "large", "directory", "wrong_suffix", "hardlink", "file_symlink", "folder_symlink",
])
def test_path_is_a_bounded_private_json_under_runner_temp(runner, policy, blocked, monkeypatch, case):
    path = policy
    if case == "relative":
        path = policy.name
    elif case == "outside":
        path = write(runner.parent / "outside.json", _policy())
    elif case == "inside_checkout":
        path = write(runner / "policy.json", _policy())
    elif case == "workspace_under_temp":
        monkeypatch.setenv("GITHUB_WORKSPACE", str(policy.parent))
    elif case == "traversal":
        path = policy.parent / ".." / policy.parent.name / policy.name
    elif case == "control":
        path = policy.parent / "injected\nvalue.json"
        if os.name != "nt":
            path.write_bytes(policy.read_bytes())
    elif case == "missing":
        path = policy.parent / "missing.json"
    elif case == "empty":
        path.write_bytes(b"")
    elif case == "large":
        path.write_bytes(policy.read_bytes().ljust(32 * 1024 + 1))
    elif case == "directory":
        path = policy.parent / "folder.json"
        path.mkdir()
    elif case == "wrong_suffix":
        path = write(policy.parent / "policy.txt", _policy())
    else:
        _link_or_simulate(policy, case, monkeypatch)
    monkeypatch.setenv("MITIGATIONS", str(path))
    blocked()


def _link_or_simulate(policy, case, monkeypatch):
    target = policy.parent if case == "folder_symlink" else policy
    other = target.with_name("original")
    try:
        if case == "hardlink":
            os.link(policy, other)
        else:
            target.rename(other)
            target.symlink_to(other, target_is_directory=case == "folder_symlink")
    except OSError:
        if os.name != "nt":
            raise
        if not target.exists():
            other.rename(target)
        lstat = Path.lstat

        def linked(candidate):
            info = lstat(candidate)
            if candidate != target:
                return info
            mode = info.st_mode if case == "hardlink" else stat.S_IFLNK
            return SimpleNamespace(st_mode=mode, st_size=info.st_size, st_nlink=2 if case == "hardlink" else 1)

        monkeypatch.setattr(Path, "lstat", linked)
