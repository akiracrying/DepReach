"""Review the generated Go workflows as data. Never execute a checkout or its tests."""
import pytest

from scripts import ci_setup
from tests.test_autopilot import _AUTO, _READ, _WRITE, _monitor, _review, _write
from tests.test_ci_go_fix import case, offline
from tests.test_ci_profile import _npm, _python
from tests.test_ci_setup import ACTION, CHECKOUT, COMMIT, GH, GL, IMAGE
from tests.test_component_setup import CRON, MANUAL, UPDATE, _preview, _scan_inputs, _snapshot
from tests.test_go_profile import add_test


_GO = "--allow-go"
_WATCH = "akiracrying/DepReach/watch@" + COMMIT


@pytest.fixture
def project(case, monkeypatch):
    add_test(case.root)
    monkeypatch.chdir(case.root)
    return case.root


def _trusted(update, *, daily, osv=False, ai=False):
    assert update["on"] == {"workflow_dispatch": {}, **({"schedule": CRON} if daily else {})}
    assert update["permissions"] == _READ and set(update["jobs"]) == {"propose"}
    job = update["jobs"]["propose"]
    assert job["permissions"] == _WRITE and job["runs-on"] == "ubuntu-latest"
    assert "env" not in job and "env" not in update
    trigger = f"({MANUAL} || github.event_name == 'schedule')" if daily else MANUAL
    assert job["if"] == (
        trigger + " && github.server_url == 'https://github.com' && github.ref_type == 'branch' && "
        "github.ref_name == github.event.repository.default_branch && github.event.repository.fork == false"
    )
    checkout, select = job["steps"]
    assert checkout == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
    assert select == {"uses": ACTION, "with": {
        "autofix": "true", "allow-go": "true", "github-token": "$" + "{{ github.token }}",
        "fail-on": "never", **({"source": "osv"} if osv else {}), **({"ai-mode": "preview"} if ai else {}),
    }}


@pytest.mark.parametrize("osv,ai", [(False, False), (True, False), (False, True), (True, True)])
def test_go_downloads_are_limited_to_the_scheduled_or_manual_update_workflow(project, capsys, osv, ai):
    flags = [*_AUTO, *(["--source", "osv"] if osv else []), *(["--ai-preview"] if ai else [])]
    readonly, _ = _preview(project, capsys, flags)
    args = [*flags, _GO]
    docs, output = _preview(project, capsys, args)
    scan, monitor, drafts = docs
    assert [scan, monitor] == readonly
    assert all(host in output.err for host in ("proxy.golang.org", "sum.golang.org"))
    assert not any(name in output.out + output.err for name in ("example.org/", "private-go-receipt"))
    assert "allow-go" not in str(readonly) and "autofix" not in str(readonly)
    assert "github-token" not in str(scan) and scan["permissions"] == _READ
    assert monitor["permissions"] == {"contents": "read", "actions": "read"}
    if osv:
        for comparison in _scan_inputs(scan):
            assert comparison["with"]["source"] == "osv"
            assert comparison["with"].get("ai-mode") == ("preview" if ai else None)
        recheck, = [s for s in monitor["jobs"]["monitor"]["steps"] if s.get("uses") == _WATCH]
        assert recheck["with"]["source"] == "osv" and "ai-mode" not in recheck["with"]
        assert recheck["with"]["fail-on-event"] == "new_advisory,severity_changed,fix_hints_changed,go_import_match"
    else:
        _review(scan, "high", ai=ai)
        _monitor(monitor, "high")
    _trusted(drafts, daily=True, osv=osv, ai=ai)
    _write(project, capsys, args, docs)


@pytest.mark.parametrize("daily", [False, True])
def test_explicit_autofix_obeys_schedule_and_never_grants_write_to_pr_job(project, capsys, daily):
    args = [".", *GH, "--autofix", _GO, *(["--daily"] if daily else [])]
    (scan, draft), _ = _preview(project, capsys, args)
    assert scan["on"] == {"pull_request": {}, "workflow_dispatch": {}}
    step, = _scan_inputs(scan)
    assert step["with"] == {"fail-on": "never"}
    _trusted(draft, daily=daily)


@pytest.mark.parametrize("kind", ["python", "npm", "nested", "no_tests", "multiple", "workspace"])
def test_go_opt_in_cannot_fall_back_to_another_checker_or_a_component_draft(
        project, capsys, monkeypatch, kind):
    if kind in ("python", "npm", "nested"):
        root = project.parent / "other"
        root.mkdir()
        if kind == "nested":
            child = root / "service"
            child.mkdir()
            for item in project.iterdir():
                (child / item.name).write_bytes(item.read_bytes())
        else:
            (_python if kind == "python" else _npm)(root)
        project = root
        monkeypatch.chdir(root)
    elif kind == "no_tests":
        (project / "app_test.go").unlink()
    elif kind == "multiple":
        _python(project / "api")
    else:
        (project / "go.work").write_bytes(b"go 1.22.0\nuse .\n")
    args = [*_AUTO, _GO]
    docs, _ = _preview(project, capsys, args)
    review, watch = docs
    _scan_inputs(review)
    _monitor(watch, "high")
    assert not any(item in str(docs) for item in ("allow-go", "allow-pypi", "allow-npm", "github-draft"))
    _write(project, capsys, args, docs)
    assert not (project / UPDATE).exists()


@pytest.mark.parametrize("options", [[], ["--daily"], ["--new-only"], ["--watch", "any"], ["--node-draft"],
                                    ["--python-draft", "pytest"], ["--cargo-draft", IMAGE],
                                    ["--draft-image", IMAGE], GL])
def test_allow_go_alone_or_in_unrelated_workflow_modes_fails_before_writing(project, options):
    args = [".", *([] if options == GL else GH), *options, _GO, "--write"]
    before = _snapshot(project)
    with pytest.raises(SystemExit) as exc:
        ci_setup.main(args)
    assert exc.value.code == 2 and _snapshot(project) == before
