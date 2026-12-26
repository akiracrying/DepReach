"""Generate read-only PR policy steps and replay their arguments on synthetic lockfiles."""
from pathlib import Path

import pytest
import yaml
from packaging.markers import default_environment

from scripts import ci_setup
from tests.test_action import SPEC, run_step, runner
from tests.test_ci import advisory, read, write
from tests.test_ci_autofix import node_project
from tests.test_ci_risk import _project
from tests.test_ci_setup import ACTION, CHECKOUT, GH, GH_PATH, GL, IMAGE, preview


_FLAG = "--fail-on-supply-chain"
_BASE = "${{ github.workspace }}/.depreach-base"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    # Windows marker defaults can probe the OS version in a child process.
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("Setup and scan cannot install dependencies, execute project code or use the network")

    for operation in ("socket.socket.connect", "socket.getaddrinfo", "requests.Session.request", "subprocess.Popen"):
        monkeypatch.setattr(operation, forbidden)


@pytest.mark.parametrize("new_only", [False, True])
@pytest.mark.parametrize("daily", [False, True])
def test_supply_comparison_only_uses_the_pull_request_base(tmp_path, capsys, daily, new_only):
    args = [*GH, _FLAG, "--fail-on", "critical", "--fetch-kev", "--fail-on-kev"]
    if daily:
        args.append("--daily")
    if new_only:
        args.append("--new-only")
    workflow, output = preview(tmp_path, capsys, *args)
    assert workflow["permissions"] == {"contents": "read"}
    assert set(workflow["on"]) == ({"workflow_dispatch", "pull_request"} | ({"schedule"} if daily else set()))
    head, guard, base, scan, full = workflow["jobs"]["scan"]["steps"]
    assert head == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
    assert guard["if"] == base["if"] == scan["if"] == "github.event_name == 'pull_request'"
    assert 'test ! -e "$GITHUB_WORKSPACE/.depreach-base"' in guard["run"]
    assert 'test ! -L "$GITHUB_WORKSPACE/.depreach-base"' in guard["run"]
    assert base["uses"] == CHECKOUT and base["with"] == {
        "ref": "${{ github.event.pull_request.base.sha }}", "path": ".depreach-base", "persist-credentials": False,
    }
    assert scan["uses"] == full["uses"] == ACTION
    assert full["if"] == ("(github.event_name == 'workflow_dispatch' || github.event_name == 'schedule')"
                          if daily else "github.event_name == 'workflow_dispatch'")
    common = {"fail-on": "critical", "fail-on-kev": "true", "fetch-kev": "true"}
    assert full["with"] == common
    assert scan["with"] == {**common, "base-root": _BASE, "fail-on-supply-chain": "true",
                            **({"new-only": "true"} if new_only else {})}
    assert scan["with"].keys() <= SPEC["inputs"].keys()
    assert not any(token in output.out for token in ("github-token", "pull_request_target", "--apply", "write"))
    assert ci_setup.main([str(tmp_path), *args, "--write"]) == 0
    assert (tmp_path / GH_PATH).read_text(encoding="utf-8") == output.out


@pytest.mark.parametrize("options", [GL, [*GH, "--cargo-draft", IMAGE], [*GH, "--draft-image", IMAGE],
                                     [*GH, "--node-draft"], [*GH, "--python-draft", "pytest"]])
def test_explicit_draft_and_gitlab_do_not_accept_a_pull_request_gate(tmp_path, capsys, options):
    with pytest.raises(SystemExit) as exc:
        ci_setup.main([str(tmp_path), *options, _FLAG, "--write"])
    assert exc.value.code == 2 and _FLAG in capsys.readouterr().err.splitlines()[-1]
    assert not list(tmp_path.iterdir())


def test_autofix_keeps_the_trusted_draft_identical_with_and_without_the_supply_gate(tmp_path, capsys):
    root = node_project(tmp_path, "ok")[0]
    args = [str(root), *GH, "--autofix", "--daily", "--fail-on", "high"]
    assert ci_setup.main(args) == 0
    _, default_draft = yaml.safe_load_all(capsys.readouterr().out)
    assert ci_setup.main([*args, _FLAG]) == 0
    scan, draft = yaml.safe_load_all(capsys.readouterr().out)
    assert draft == default_draft and set(draft["on"]) == {"workflow_dispatch", "schedule"}
    assert draft["jobs"]["propose"]["steps"][-1]["with"]["github-draft"] == "true"
    assert set(scan["on"]) == {"pull_request", "workflow_dispatch"}
    assert scan["permissions"] == {"contents": "read"}
    pr, manual = scan["jobs"]["scan"]["steps"][-2:]
    assert pr["with"] == {**manual["with"], "base-root": _BASE, "fail-on-supply-chain": "true"}
    assert pr["with"]["fail-on"] == "high" and "new-only" not in pr["with"]
    assert "base-root" not in manual["with"] and "fail-on-supply-chain" not in manual["with"]
    assert "github-token" not in str(scan)


@pytest.mark.parametrize("new_only,change,expected", [
    (False, False, 1), (True, False, 0), (False, True, 1), (True, True, 1),
])
def test_generated_pr_step_drives_the_real_ci_parser_and_independent_gates(
        runner, monkeypatch, capsys, new_only, change, expected):
    base = runner / ".depreach-base"
    _project(runner)
    _project(base)
    head = runner / "package-lock.json"
    if change:
        lock = read(head)
        lock["packages"]["node_modules/demo"]["hasInstallScript"] = True
        write(head, lock)
    original = head.read_bytes()
    snapshot = write(runner.parent / "db.json", [advisory("npm")])
    workflow, _ = preview(runner, capsys, *GH, _FLAG, "--fail-on", "high", *(["--new-only"] if new_only else []))
    inputs = workflow["jobs"]["scan"]["steps"][-2]["with"]
    for key, value in inputs.items():
        monkeypatch.setenv(key.replace("-", "_").upper(), str(base) if value == _BASE else value)
    monkeypatch.setenv("ADVISORIES", str(snapshot))
    command, outputs = run_step(monkeypatch, real_scan=True, token="draft-test-token")
    assert command[command.index("--base-root") + 1] == str(base)
    assert "--offline" in command and command.count(_FLAG) == 1 and ("--new-only" in command) == new_only
    report = Path(outputs["report"])
    summary = read(report / "summary.json")
    assert int(outputs["status"]) == summary["exit_code"] == expected
    assert summary["comparison"]["unchanged"] == 1 and summary["projects_scanned"] == 1
    assert summary["policy"]["new_only"] == new_only and summary["policy"]["fail_on"] == "high"
    assert summary["policy"]["triggered"] is (not new_only)
    supply = read(report / "supply-chain.json")
    assert supply["summary"] == summary["supply_chain"]
    assert supply["summary"]["fail_on"] and supply["summary"]["triggered"] is change
    assert supply["summary"]["counts"] == ({"install_script_added": 1} if change else {})
    assert not summary["applied"] and head.read_bytes() == original
