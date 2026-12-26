"""Verify the opt-in GitHub preset as data. Never execute a workflow or application."""
import pytest
import yaml

from scripts import action_pin, ci, ci_setup
from scripts.isolated_tests import NODE_IMAGE, PYTHON_IMAGE
from tests.test_ci import advisory, read, write
from tests.test_ci_profile import _PYTEST, _file, _npm, _python
from tests.test_ci_risk import _dist
from tests.test_ci_setup import ACTION, CHECKOUT, COMMIT, GH, GL, IMAGE
from tests.test_component_setup import (
    CRON, MANUAL, NODE, PR, SCAN, UPDATE, _preview, _scan_inputs, _snapshot, repo,
)
from tests.test_fleet import offline
from tests.test_mixed_setup import _MOD, _POM
from tests.test_pnpm_profile import _project as _pnpm


_MONITOR = ".github/workflows/depreach-watch.yml"
_AUTO = [".", *GH, "--autopilot"]
_READ = {"contents": "read"}
_WRITE = {"contents": "write", "pull-requests": "write"}
_DEFAULT = "github.ref_name == github.event.repository.default_branch"
_BASE = "$" + "{{ github.workspace }}/.depreach-base"


def _review(workflow, threshold, *, node=False, ai=False, supply=False):
    assert workflow["on"] == {"pull_request": {}, "workflow_dispatch": {}}
    comparison, manual = _scan_inputs(workflow)
    assert comparison["if"] == PR and manual["if"] == MANUAL
    expected = {"fail-on": threshold, **(NODE if node else {}), **({"ai-mode": "preview"} if ai else {})}
    assert manual["with"] == expected
    assert comparison["with"] == {
        **expected, "base-root": _BASE, "new-only": "true",
        **({"fail-on-supply-chain": "true"} if supply else {}),
        **({"ai-scope": "supply-chain"} if ai and supply else {}),
    }
    checkouts = [s for s in workflow["jobs"]["scan"]["steps"] if s.get("uses") == CHECKOUT]
    assert len(checkouts) == 2 and all(s["with"]["persist-credentials"] is False for s in checkouts)
    assert checkouts[1]["if"] == PR and checkouts[1]["with"]["path"] == ".depreach-base"
    assert checkouts[1]["with"]["ref"] == "$" + "{{ github.event.pull_request.base.sha }}"
    return comparison["with"]


def _monitor(workflow, threshold):
    assert set(workflow["on"]) == {"schedule", "workflow_dispatch"}
    assert workflow["on"]["schedule"] == [{"cron": "37 5 * * *"}]
    assert workflow["permissions"] == {"contents": "read", "actions": "read"}
    job, = workflow["jobs"].values()
    assert _DEFAULT in job["if"] and "github.ref_type == 'branch'" in job["if"]
    by_id = {s["id"]: s for s in job["steps"] if s.get("id")}
    assert by_id["history"]["uses"] == "akiracrying/DepReach/history@" + COMMIT
    assert by_id["scan"]["uses"] == ACTION and by_id["scan"]["with"] == {"fail-on": threshold}
    assert by_id["watch"]["uses"] == "akiracrying/DepReach/watch@" + COMMIT
    assert by_id["watch"]["with"] == {"fail-on-event": "new_advisory,severity_changed,fix_hints_changed",
                                       "previous": "$" + "{{ runner.temp }}/previous"}
    for forbidden in ("github-draft", "verify-image", "secrets.", "allow-", "download-wheels", "ai-mode",
                      "mitigations", "contents: write"):
        assert forbidden not in str(workflow)


def _drafts(workflow, profiles, *, ai=False, inventories=()):
    assert workflow["on"] == {"workflow_dispatch": {}, "schedule": CRON}
    assert workflow["permissions"] == _READ
    jobs = workflow["jobs"]
    assert ("overview" in jobs) == (len(profiles) + len(inventories) > 1)
    drafts, readonly = {}, set()
    for name, job in jobs.items():
        permissions = job.get("permissions", workflow["permissions"])
        assert _DEFAULT in job["if"] and "github.ref_type == 'branch'" in job["if"]
        if name == "overview":
            assert permissions == _READ and set(job["needs"]) == jobs.keys() - {"overview"}
            assert "github-token" not in str(job)
            continue
        assert job["steps"][0] == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
        action = job["steps"][-1]
        assert action["uses"] == ACTION
        inputs = action["with"]
        assert inputs["fail-on"] == "never"
        assert not inputs.keys() & {"new-only", "base-root", "fail-on-supply-chain"}
        assert inputs.get("ai-mode") == ("preview" if ai else None)
        if "scan-directory" in inputs:
            assert permissions == _READ
            assert not {"github-draft", "github-token", "verify-image"} & inputs.keys()
            readonly.add(inputs["scan-directory"])
            continue
        assert permissions == _WRITE
        assert inputs["github-token"] == "$" + "{{ github.token }}"
        assert inputs["github-draft"] == inputs["search-alternatives"] == "true"
        assert inputs["verify-image"] == "$" + "{{ env.CHECK_IMAGE }}"
        folder = inputs.get("project-directory", ".")
        assert folder not in drafts
        node = inputs.get("verify-node") == "true"
        drafts[folder] = "node" if node else inputs["verify-python"]
        assert job["env"]["CHECK_IMAGE"] == (NODE_IMAGE if node else PYTHON_IMAGE)
        assert [k for k in inputs if k.startswith("allow-")] == ["allow-npm" if node else "allow-pypi"]
    assert drafts == profiles and readonly == set(inventories)


def _write(repo, capsys, args, preview):
    names = [SCAN, _MONITOR, *([UPDATE] if len(preview) == 3 else [])]
    before = _snapshot(repo)
    assert ci_setup.main([*args, "--write"]) == 0
    assert capsys.readouterr().out.splitlines() == ["Created " + name for name in names]
    after = _snapshot(repo)
    assert after.keys() == before.keys() | set(names)
    assert all(after[path] == data for path, data in before.items())
    assert [yaml.safe_load(after[path]) for path in names] == preview
    assert ci_setup.main([*args, "--write"]) == 4
    assert _snapshot(repo) == after


@pytest.mark.parametrize("profile,threshold", [
    ("unittest", None), ("pytest", "never"), ("npm", "critical"), ("pnpm", "any"),
])
def test_one_command_matches_explicit_daily_drafts_and_separate_monitor(repo, capsys, profile, threshold):
    if profile == "pytest":
        _python(repo, "demo==1\npytest==8.4.0\n", source=_PYTEST)
    else:
        {"unittest": _python, "npm": _npm, "pnpm": _pnpm}[profile](repo)
    args = [*_AUTO, *(["--fail-on", threshold] if threshold else [])]
    docs, output = _preview(repo, capsys, args)
    scan, monitor, drafts = docs
    level = threshold or "high"
    explicit = [".", *GH, "--daily", "--fail-on", level]
    (manual_scan, manual_drafts), _ = _preview(repo, capsys, [*explicit, "--autofix", "--new-only"])
    (manual_watch,), _ = _preview(repo, capsys, [
        *explicit, "--watch", "new_advisory", "--watch", "severity_changed", "--watch", "fix_hints_changed"])
    # The preset grants write access to the named draft job only.
    manual_drafts["jobs"]["propose"]["permissions"] = manual_drafts["permissions"]
    manual_drafts["permissions"] = _READ
    assert docs == [manual_scan, manual_watch, manual_drafts]
    assert output.out.index(SCAN) < output.out.index(_MONITOR) < output.out.index(UPDATE)
    node = profile in ("npm", "pnpm")
    _review(scan, level, node=node)
    _monitor(monitor, level)
    _drafts(drafts, {".": "node" if node else profile})
    _write(repo, capsys, args, docs)


@pytest.mark.parametrize("base_pin,exit_code", [("1.2.0", 0), ("1.3.0", 1)])
def test_python_pr_gate_checks_only_new_high_findings_without_requiring_npm(repo, capsys, base_pin, exit_code):
    head = repo / "workspace"
    _python(head, pins="demo==1.2.0\n")
    docs, _ = _preview(repo, capsys, [str(head), *GH, "--autopilot"])
    config = _review(docs[0], "high")
    base = head / ".depreach-base"
    _python(base, pins=f"demo=={base_pin}\n")
    db = write(repo / "advisories.json", [advisory()])
    out = repo / "result"
    before = _snapshot(head)
    args = [str(head), "--base-root", str(base), "--offline", "--advisories", str(db),
            "--fail-on", config["fail-on"], "-o", str(out)]
    args.extend("--" + key for key in ("new-only", "fail-on-supply-chain") if config.get(key) == "true")
    assert ci.main(args) == exit_code
    data = read(out / "summary.json")
    assert data["comparison"]["new"] == exit_code and data["policy"]["triggered"] is bool(exit_code)
    assert data["findings"] == 1 and not data["applied"] and _snapshot(head) == before


@pytest.mark.parametrize("supply", [False, True])
def test_npm_integrity_change_is_reported_but_gating_is_explicit(repo, capsys, supply):
    head = repo / "workspace"
    _npm(head)
    flags = ["--fail-on-supply-chain"] if supply else []
    docs, _ = _preview(repo, capsys, [str(head), *GH, "--autopilot", *flags])
    config = _review(docs[0], "high", node=True, supply=supply)
    base = head / ".depreach-base"
    _npm(base, package={"integrity": _dist("demo", "1.0.1")["integrity"]})
    db = write(repo / "advisories.json", [])
    out = repo / "result"
    before = _snapshot(head)
    args = [str(head), "--base-root", str(base), "--offline", "--advisories", str(db),
            "--new-only", "--fail-on", config["fail-on"], "-o", str(out)]
    for key in NODE:
        args += ["--" + key, config[key]]
    if config.get("fail-on-supply-chain") == "true":
        args.append("--fail-on-supply-chain")
    assert ci.main(args) == int(supply)
    data = read(out / "summary.json")
    assert not data["findings"] and not data["applied"] and _snapshot(head) == before
    change = data["supply_chain"]
    assert change["events"] == 1 and change["fail_on"] is change["triggered"] is supply


def test_mixed_repository_limits_writes_to_tested_components_and_keeps_ai_in_preview(repo, capsys):
    _python(repo / "service/api")
    _npm(repo / "web")
    _file(repo, "worker/pom.xml", _POM)
    _file(repo, "parser/go.mod", _MOD)
    args = [*_AUTO, "--ai-preview", "--fail-on-supply-chain"]
    docs, output = _preview(repo, capsys, args)
    scan, monitor, drafts = docs
    assert "private-library" not in output.out + output.err and "private-service" not in output.out + output.err
    _review(scan, "high", node=True, ai=True, supply=True)
    _monitor(monitor, "high")
    assert drafts["permissions"] == _READ
    _drafts(drafts, {"service/api": "unittest", "web": "node"}, ai=True, inventories={"worker", "parser"})
    _write(repo, capsys, args, docs)


@pytest.mark.parametrize("layout", ["empty", "no_tests", "unsupported", "overlap"])
def test_without_a_reliable_profile_only_inventory_and_monitor_are_generated(repo, capsys, layout):
    if layout == "no_tests":
        _file(repo, "requirements.txt", "demo==1.0\n")
    elif layout == "unsupported":
        _file(repo, "go.mod", _MOD)
    elif layout == "overlap":
        _python(repo)
        _npm(repo / "nested")
    docs, _ = _preview(repo, capsys, _AUTO)
    scan, monitor = docs
    _review(scan, "high")
    _monitor(monitor, "high")
    assert "github-draft" not in str(docs) and "write" not in str(scan)
    _write(repo, capsys, _AUTO, docs)


@pytest.mark.parametrize("occupied", [SCAN, _MONITOR, UPDATE])
def test_occupied_target_prevents_even_earlier_writes(repo, capsys, occupied):
    _python(repo)
    _file(repo, occupied, "private-existing-workflow\n")
    before = _snapshot(repo)
    assert ci_setup.main([*_AUTO, "--write"]) == 4
    result = capsys.readouterr()
    assert _snapshot(repo) == before and not result.out
    assert "overwrite" in result.err and "private-existing-workflow" not in result.err


def test_read_only_fallback_cannot_leave_an_existing_draft_workflow_active_unnoticed(repo, capsys):
    _file(repo, "requirements.txt", "demo==1.0\n")
    _file(repo, UPDATE, "name: private-prior-drafts\npermissions:\n  contents: write\n")
    before = _snapshot(repo)
    assert ci_setup.main([*_AUTO, "--write"]) == 4
    result = capsys.readouterr()
    assert not result.out and result.err and "private-prior-drafts" not in result.err
    assert _snapshot(repo) == before


@pytest.mark.parametrize("other", [
    ["--autofix"], ["--daily"], ["--new-only"], ["--require-complete"], ["--watch", "any"],
    ["--watch-registry", "npm"], ["--watch-mitigations"], ["--ai-preview", "--fetch-kev"],
    ["--fetch-epss"], ["--fetch-kev", "--fail-on-kev"], ["--risk-max-age-days", "30"],
    ["--python-version", "3.11"], ["--node-version", "24.22.3"], ["--target-cpu", "x64"],
    ["--target-os", "linux"], ["--libc", "glibc"], ["--pypi-releases", "trusted.json"],
    ["--python-draft", "pytest"], ["--node-draft"], ["--draft-image", IMAGE], ["--cargo-draft", IMAGE], GL,
])
def test_autopilot_does_not_silently_discard_incompatible_options(repo, other):
    _python(repo)
    before = _snapshot(repo)
    args = ["--autopilot", "--write", *other, *([] if other == GL else GH)]
    with pytest.raises(SystemExit) as exc:
        ci_setup.main(args)
    assert exc.value.code == 2 and _snapshot(repo) == before


def test_installed_action_pin_keeps_the_no_arguments_preset_reproducible(repo, monkeypatch, capsys):
    _python(repo)
    monkeypatch.setattr(action_pin, "read_pin", lambda: COMMIT)
    docs, _ = _preview(repo, capsys, ["--autopilot"])
    assert docs == _preview(repo, capsys, _AUTO)[0]
    monkeypatch.setattr(action_pin, "read_pin", lambda: None)
    with pytest.raises(SystemExit) as exc:
        ci_setup.main(["--autopilot", "--write"])
    assert exc.value.code == 2 and not (repo / ".github").exists()
