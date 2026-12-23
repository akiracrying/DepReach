"""Independent, read-only Bun services beside eligible drafts or other Bun services."""
import json
from pathlib import Path
import shutil

import pytest

from scripts import ci, fleet, watch
from tests.test_action import run_step, runner
from tests.test_autopilot import _drafts
from tests.test_bun_ci import _BRIDGE, _DEV, _LEAF, _UNVERIFIED, _advisory, _project, _registry, _save
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_profile import _python, forbid_side_effects
from tests.test_ci_setup import ACTION, CHECKOUT, GH
from tests.test_component_setup import _preview
from tests.test_doctor import _check
from tests.test_fleet import offline
from tests.test_fleet_setup import _expected, _overview
from tests.test_watch_bun import _edit


_BUN = "services/store"
_API = "services/api"
_OTHER = "services/search"
_READ = {"contents": "read"}


def _forbidden(*args, **kwargs):
    pytest.fail("A scoped inventory must not run this operation")


@pytest.fixture(autouse=True)
def isolated(monkeypatch, offline, forbid_side_effects):
    for operation in ("scripts.ci_data.NpmReleases.lookup", "scripts.ci_data.Releases.lookup",
                      "scripts.github_pr.submit", "scripts.isolated_tests.run_checks"):
        monkeypatch.setattr(operation, _forbidden)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "source"
    _project(root / _BUN)
    write(tmp_path / "alerts.json", [_advisory()])
    return root


def _workflows(root, capsys, mode="--autopilot"):
    flags = ["--daily"] if mode == "--autofix" else []
    return _preview(root, capsys, [str(root), *GH, mode, *flags])[0]


def _scan(root, service, out, *options, code=0):
    before = snapshot(root)
    result = ci.main([str(root), "--scan-directory", service, "--offline",
                      "--advisories", str(root.parent / "alerts.json"), "-o", str(out), *options])
    report = read(out / "summary.json")
    assert result == report["exit_code"] == code, report
    assert not report["applied"] and not any(k in report for k in ("delivery", "verified_inputs", "verification"))
    assert not list(out.rglob("proposal.json")) and not (out / "delivery.json").exists()
    assert snapshot(root) == before
    return report


def _service_report(out, service, *, omit=False):
    report = read(out / "summary.json")
    assert report["project_directory"] == service and report["projects_scanned"] == 1
    assert report["coverage"] == "partial" and report["include_dev"] is not omit
    assert not report["applied"] and not report["skipped"] and "delivery" not in report
    project, = report["projects"]
    assert project["provider"] == "bun" and project["manifest"] == "bun.lock"
    assert project["inventory_reasons"] == [_UNVERIFIED] and project["update"] == "not_requested"
    assert set(project["packages"]) == ({_BRIDGE, _LEAF} if omit else {_BRIDGE, _LEAF, _DEV})
    finding, = read(out / "findings.json")
    assert finding["purl"] == _LEAF and finding["manifest"] == "bun.lock"
    assert finding["reachability"]["is_reachable"] is None
    route, = finding["dependency_paths"]
    assert route["status"] == "resolved" and [step["purl"] for step in route["steps"]] == [_BRIDGE, _LEAF]
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == service + "/bun.lock"
    assert result["properties"]["dependency_paths"] == [route]
    assert service in (out / "index.html").read_text(encoding="utf-8")
    return project["manifest_sha256"], project["bun_graph_sha256"], result["partialFingerprints"]


def _jobs(workflow, scans, *, python):
    profiles = {_API: "unittest"} if python else {}
    _drafts(workflow, profiles, inventories=scans)
    jobs = workflow["jobs"]
    expected = _expected(set(scans) | profiles.keys())
    assert jobs.keys() == expected.keys() | {"overview"}
    _overview(jobs["overview"], expected, jobs[next(iter(expected))]["if"])
    for key, (folder, _) in expected.items():
        if folder in scans:
            job = jobs[key]
            assert job["permissions"] == _READ and "env" not in job
            checkout, step = job["steps"]
            assert checkout == {"uses": CHECKOUT, "with": {"persist-credentials": False}}
            assert step == {"id": "scan", "uses": ACTION, "with": {"scan-directory": folder, "fail-on": "never"}}
            assert job["outputs"] == {"artifact": "$" + "{{ steps.scan.outputs.artifact-name }}"}
    return {folder: label for folder, label in expected.values()}


@pytest.mark.parametrize("mode", ["--autopilot", "--autofix"])
@pytest.mark.parametrize("count", [1, 7])
def test_only_the_python_job_may_request_a_verified_draft(repo, capsys, mode, count):
    _python(repo / _API)
    scans = [_BUN, *(f"extra/site{i}" for i in range(1, count))]
    for service in scans[1:]:
        _project(repo / service)
    report = _check(repo, capsys, "--require-autofix", status=3)
    assert report["offline_scan_ready"] and report["discovery"]["inputs"] == 1 + count
    assert report["autofix"] == {"profile": "components", "reason": "mixed_component_profiles",
                                 "checks": "not_run", "profiles": {"unittest": 1}, "drafts": 1, "read_only": count}
    docs = _workflows(repo, capsys, mode)
    assert len(docs) == (3 if mode == "--autopilot" else 2)
    assert "scan-directory" not in str(docs[:-1]) and "github-draft" not in str(docs[:-1])
    _jobs(docs[-1], scans, python=True)


@pytest.mark.parametrize("count", [1, 2, 8, 9])
def test_read_only_group_requires_autopilot_and_two_to_eight_services(repo, capsys, count):
    services = [_BUN, *(f"apps/site{i}" for i in range(1, count))]
    for service in services[1:]:
        _project(repo / service)
    assert len(_workflows(repo, capsys, "--autofix")) == 1
    docs = _workflows(repo, capsys)
    assert "write" not in str(docs) and "allow-npm" not in str(docs)
    if 2 <= count <= 8:
        assert len(docs) == 3
        _jobs(docs[-1], services, python=False)
    else:
        assert len(docs) == 2 and "scan-directory" not in str(docs)


@pytest.mark.parametrize("omit", [False, True])
def test_scan_only_artifacts_remain_separate_when_watch_and_fleet_reuse_the_same_purl(repo, capsys, omit):
    _project(repo / _OTHER)
    _, _, workflow = _workflows(repo, capsys)
    labels = _jobs(workflow, [_BUN, _OTHER], python=False)
    reports, rechecks = repo.parent / "runs", repo.parent / "rechecks"
    options = ["--omit-dev"] if omit else []
    saved = {}
    for service, label in labels.items():
        _scan(repo, service, reports / label, *options)
        saved[label] = _service_report(reports / label, service, omit=omit)
    assert len({json.dumps(item[-1]) for item in saved.values()}) == 2
    repo.rename(repo.parent / "retired")
    initial = snapshot(reports)
    for service, label in labels.items():
        out = rechecks / label
        assert watch.main([str(reports / label), "--offline", "--advisories", str(repo.parent / "alerts.json"),
                           "-o", str(out)]) == 0
        state = read(out / "watch.json")
        assert state["project_directory"] == service and not state["events"]
        assert _service_report(out, service, omit=omit) == saved[label]
    assert snapshot(reports) == initial
    roster = json.loads(workflow["jobs"]["overview"]["steps"][-1]["with"]["services"])
    for source, folder in (("ci", reports), ("watch", rechecks)):
        view = repo.parent / ("view-" + source)
        expected = [item for label in roster for item in ("--expect-service", label)]
        assert fleet.main([str(folder), "--fail-on", "any", "-o", str(view), *expected]) == 1
        data = read(view / "fleet.json")
        assert data["counts"]["available"] == data["counts"]["partial"] == data["counts"]["findings"] == 2
        assert all(service["source"] == source for service in data["services"])
        group, = data["groups"]
        assert group["purl"] == _LEAF and set(group["services"]) == set(labels.values())
        assert {(r["service"], r["manifest"], r["instances"]) for r in group["occurrences"]} == {
            (label, "bun.lock", 1) for label in labels.values()}


def test_action_replays_a_read_only_service_beside_python_without_a_token(runner, monkeypatch):
    _python(runner / _API)
    _project(runner / _BUN)
    db = write(runner.parent / "alerts.json", [_advisory(), _advisory("fixture")])
    before = snapshot(runner)
    monkeypatch.setenv("SCAN_DIRECTORY", _BUN)
    monkeypatch.setenv("ADVISORIES", str(db))
    monkeypatch.setenv("OMIT_DEV", "true")
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert outputs["status"] == "0" and command[command.index("--scan-directory") + 1] == _BUN
    assert "--omit-dev" in command and "--offline" in command
    assert not set(command) & {"--apply", "--github-draft", "--allow-npm", "--project-directory", "--verify-node"}
    assert snapshot(runner) == before
    _service_report(Path(outputs["report"]), _BUN, omit=True)


def _invalidate(root, case):
    path = root / "package.json"
    manifest = read(path)
    if case == "missing":
        path.unlink()
    elif case == "manifest":
        # A compatible range is still a different declaration.
        manifest["dependencies"]["bridge"] = "^1.1.0"
        write(path, manifest)
    elif case == "workspace":
        write(path, {**manifest, "workspaces": ["apps/*"]})
    elif case == "local":
        _project(root, local="file:../private-secret")
    elif case == "overlap":
        _python(root / "nested")
    else:
        packages = {"bridge": _registry("bridge", "1.2.3", dependencies={"leaf": "^2" if case == "range" else "1"}),
                    "leaf": _registry("leaf", "1.2.3"), "fixture": _registry("fixture", "2.0.0")}
        if case == "missing_child":
            del packages["leaf"]
        elif case == "ambiguous_dev":
            packages["fixture"] = _registry("fixture", "2.0.0", os=["linux"])
        else:
            assert case == "range"
        _save(root, manifest, packages)


@pytest.mark.parametrize("case", ["missing", "manifest", "workspace", "local", "overlap", "range",
                                  "missing_child", "ambiguous_dev", "broken_sibling"])
def test_unconfirmed_service_cancels_the_set_before_advisory_access(repo, capsys, monkeypatch, case):
    _python(repo / _API)
    if case == "broken_sibling":
        _project(repo / _OTHER)
        _invalidate(repo / _OTHER, "manifest")
    else:
        _invalidate(repo / _BUN, case)
    docs = _workflows(repo, capsys)
    assert len(docs) == 2 and "write" not in str(docs) and "scan-directory" not in str(docs)
    monkeypatch.setattr(ci, "Advisories", _forbidden)
    report = _scan(repo, _BUN, repo.parent / "out", code=4)
    assert report["errors"][0]["stage"] == "project_directory" and not report["projects"]


def test_a_development_only_service_cannot_make_an_empty_production_claim(repo, monkeypatch):
    _python(repo / _API)
    directory = repo / _BUN
    manifest = {"name": "dev-only", "devDependencies": {"fixture": "^2.0.0"}}
    write(directory / "package.json", manifest)
    _save(directory, manifest, {"fixture": _registry("fixture", "2.0.0")})
    write(repo.parent / "alerts.json", [_advisory("fixture")])
    report = _scan(repo, _BUN, repo.parent / "full")
    assert report["projects"][0]["packages"] == [_DEV] and report["findings"] == 1
    monkeypatch.setattr(ci.Advisories, "prefetch", _forbidden)
    monkeypatch.setattr(ci.Advisories, "lookup", _forbidden)
    report = _scan(repo, _BUN, repo.parent / "production", "--omit-dev", code=4)
    assert report["errors"] and not report["versions_checked"]


@pytest.mark.parametrize("omit", [False, True])
def test_manifest_changed_after_service_selection_is_blocked_before_lookup(repo, monkeypatch, omit):
    _python(repo / _API)
    original, reads = ci.load_inventory, []

    def changed(path, **options):
        assert path == repo / _BUN / "bun.lock"
        reads.append(path)
        _invalidate(path.parent, "manifest")
        return original(path, **options)

    monkeypatch.setattr(ci, "load_inventory", changed)
    monkeypatch.setattr(ci.Advisories, "prefetch", _forbidden)
    monkeypatch.setattr(ci.Advisories, "lookup", _forbidden)
    out = repo.parent / "changed"
    flags = ["--omit-dev"] if omit else []
    assert ci.main([str(repo), "--scan-directory", _BUN, "--offline", "--advisories",
                    str(repo.parent / "alerts.json"), *flags, "-o", str(out)]) == 4
    report = read(out / "summary.json")
    assert reads and report["errors"] and not report["applied"]


@pytest.mark.parametrize("option", ["--apply", "--github-draft", "--allow-npm", "--verify-node"])
def test_scoped_cli_rejects_all_update_options(repo, monkeypatch, option):
    _python(repo / _API)
    monkeypatch.setattr(ci, "_run", _forbidden)
    out = repo.parent / "out"
    with pytest.raises(SystemExit) as exc:
        ci.main([str(repo), "--scan-directory", _BUN, option, "-o", str(out)])
    assert exc.value.code == 2 and not out.exists()


def test_no_saved_service_can_lose_edges_or_scope_even_after_recomputing_projection_hashes(repo, monkeypatch):
    _project(repo / _OTHER)
    # No findings can expose a stale or disconnected component in these copies.
    db = write(repo.parent / "alerts.json", [])
    reports = repo.parent / "reports"
    good = reports / "healthy"
    _scan(repo, _BUN, good, "--omit-dev")

    def disconnect(summary, project, bom):
        bridge, = (c["bom-ref"] for c in bom["components"] if c["purl"] == _BRIDGE)
        bom["dependencies"] = [edge for edge in bom["dependencies"] if edge["ref"] != bridge]

    def uncertain(summary, project, bom):
        assert summary["include_dev"] is False
        project["inventory_reasons"].append("dev_scope_not_distinguishable")

    monkeypatch.setattr(watch, "Advisories", _forbidden)
    for change in (disconnect, uncertain):
        folder = shutil.copytree(good, reports / change.__name__)
        _edit(folder, change)
        out = repo.parent / "watch" / change.__name__
        assert watch.main([str(folder), "--offline", "--advisories", str(db), "-o", str(out)]) == 4
        state = read(out / "watch.json")
        assert state["error"]["stage"] == "previous_report" and not state["events"]
    view = repo.parent / "view"
    assert fleet.main([str(reports), "-o", str(view)]) == 4
    report = read(view / "fleet.json")
    assert report["counts"]["available"] == 1 and not report["groups"]
    assert {s["name"] for s in report["services"] if s["status"] == "unavailable"} == {"disconnect", "uncertain"}
