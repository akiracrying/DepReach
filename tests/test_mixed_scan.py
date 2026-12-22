"""Exercise the scoped, read-only path in the CLI and composite Action."""
from pathlib import Path

import pytest

from scripts import ci, fleet, watch
from tests.test_action import PREPARE, SCAN, runner, run_step
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_profile import _file, _python
from tests.test_fleet import offline
from tests.test_mixed_components import _GO, _MAVEN, _MOD, _POM


_SERVICES = {"pom.xml": (_POM, "maven"), "go.mod": (_MOD, "gomod"),
             "maven-deps.json": (_MAVEN, "maven-tree"), "go-deps.json": (_GO, "go-list")}
_DIRECTORY = "service/backend"


def _workspace(root, filename="pom.xml"):
    _python(root / "worker")
    _file(root / _DIRECTORY, filename, _SERVICES[filename][0])
    return write(root.parent / "trusted-advisories.json", [
        {"id": "TEST-MAVEN", "affected": [{"package": {"ecosystem": "Maven", "name": "org.example:demo"},
                                             "versions": ["1.0"]}]}
    ])


def _command(root, db, out, directory=_DIRECTORY):
    return [str(root), "--scan-directory", directory, "--offline", "--advisories", str(db), "-o", str(out)]


@pytest.mark.parametrize("filename", _SERVICES)
def test_scan_retains_scope_and_boundaries_across_artifacts(tmp_path, filename):
    root, out = tmp_path / "source", tmp_path / "services" / "backend"
    db = _workspace(root, filename)
    before = snapshot(root)
    assert ci.main(_command(root, db, out)) == 0
    summary = read(out / "summary.json")
    assert summary["project_directory"] == _DIRECTORY and summary["projects_scanned"] == 1
    assert summary["applied"] == [] and not (out / "delivery.json").exists()
    assert not list(out.rglob("proposal.json")) and not (out / "verification.json").exists()
    only, = summary["projects"]
    assert only["provider"] == _SERVICES[filename][1] and only["manifest"] == filename
    assert only["update"] == "not_requested"
    assert _DIRECTORY in (out / "summary.md").read_text(encoding="utf-8")
    page = (out / "index.html").read_text(encoding="utf-8")
    assert _DIRECTORY in page and "worker/requirements.txt" not in page
    assert fleet.main([str(out.parent), "-o", str(tmp_path / "fleet"), "--expect-service", "backend"]) == 0
    again = tmp_path / "recheck"
    assert watch.main([str(out), "--offline", "--advisories", str(db), "-o", str(again)]) == 0
    assert read(again / "summary.json")["project_directory"] == _DIRECTORY
    assert snapshot(root) == before


def test_composite_action_scans_one_read_only_service_without_a_draft_token(runner, monkeypatch):
    db = _workspace(runner)
    before = snapshot(runner)
    monkeypatch.setenv("SCAN_DIRECTORY", _DIRECTORY)
    monkeypatch.setenv("ADVISORIES", str(db))
    monkeypatch.setenv("FAIL_ON", "any")
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert command[command.index("--scan-directory") + 1] == _DIRECTORY
    assert "--offline" in command and "--github-draft" not in command and "--project-directory" not in command
    assert "inputs.scan-directory == ''" in SCAN["env"]["DRAFT_TOKEN"]
    out = Path(outputs["report"])
    assert outputs["status"] == "1"
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == _DIRECTORY + "/pom.xml"
    assert read(out / "summary.json")["project_directory"] == _DIRECTORY
    assert snapshot(runner) == before


@pytest.mark.parametrize("options", [
    ["--allow-pypi"], ["--allow-cargo"], ["--allow-npm"], ["--npm-releases", "npm.json"],
    ["--base-root", "previous"], ["--github-draft"], ["--apply"], ["--project-directory", "worker"],
    ["--go-proxy", "untrusted"], ["--go-releases", "releases.json"], ["--verify-image", "untrusted"],
    ["--python-migration", "rule.json"], ["--mitigation-rule", "rule.json"], ["--releases", "data.json"],
    ["--python-coverage", "data.json"], ["--verify-node"], ["--search-alternatives"],
    ["--scan-directory", "../source"], ["--scan-directory", "/absolute"], ["--scan-directory", "foo/.git"],
    ["--scan-directory", "x%2fy"], ["--scan-directory", "con"], ["--scan-directory", ""],
])
def test_cli_rejects_mixed_authority_before_any_io(tmp_path, options, monkeypatch):
    monkeypatch.setattr(ci, "_run", lambda *_: pytest.fail("unexpected scan"))
    out = tmp_path / "report"
    with pytest.raises(SystemExit) as exc:
        ci.main([str(tmp_path), "--scan-directory", _DIRECTORY, "-o", str(out), *options])
    assert exc.value.code == 2 and not out.exists()


@pytest.mark.parametrize("name,value", [
    ("ALLOW_PYPI", "true"), ("ALLOW_NPM", "true"), ("ALLOW_CARGO", "true"),
    ("REQUEST_DRAFT", "true"), ("VERIFY_IMAGE", "untrusted"), ("BASE_ROOT", "/untrusted"),
    ("PROJECT_DIRECTORY", "worker"), ("SCAN_DIRECTORY", "../source"), ("SCAN_DIRECTORY", "x\njob"),
    ("NODE_VERSION", "24.22.3"), ("TARGET_OS", "linux"), ("TARGET_CPU", "x64"), ("LIBC", "glibc"),
])
def test_action_rejects_mixed_authority_before_starting_children(runner, monkeypatch, name, value):
    monkeypatch.setenv("SCAN_DIRECTORY", _DIRECTORY)
    monkeypatch.setenv(name, value)
    monkeypatch.setattr("subprocess.run", lambda *a, **k: pytest.fail("unexpected subprocess"))
    with pytest.raises(SystemExit):
        exec(compile(PREPARE["run"], "action.yml:prepare", "exec"), {})


@pytest.mark.parametrize("case", ["missing", "draft_service", "wrong_manifest", "workspace", "change_during_scan"])
def test_scoped_service_revalidated_at_use(tmp_path, monkeypatch, case):
    root, out = tmp_path / "repo", tmp_path / "report"
    db = _workspace(root)
    directory = {"missing": "other", "draft_service": "worker"}.get(case, _DIRECTORY)
    if case == "wrong_manifest":
        _file(root / directory, "go.mod", _MOD)
    if case == "workspace":
        _file(root, "go.work", "go 1.24")
    if case == "change_during_scan":
        original = ci._scan_projects

        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            (root / directory / "pom.xml").write_text(_POM.replace("1.0", "2.0"), encoding="utf-8")
            return result
        monkeypatch.setattr(ci, "_scan_projects", changed)
    assert ci.main(_command(root, db, out, directory)) == 4
    report = read(out / "summary.json")
    assert report["errors"][0]["stage"] == "project_directory" and not report["applied"]
    assert not (out / "delivery.json").exists()


def test_implicit_output_cannot_land_inside_a_sibling_service(tmp_path, monkeypatch):
    root = tmp_path / "source"
    db = _workspace(root)
    monkeypatch.chdir(root / "worker")
    before = snapshot(root / "worker")
    assert ci.main([str(root), "--scan-directory", _DIRECTORY, "--offline", "--advisories", str(db)]) == 0
    assert snapshot(root / "worker") == before
    report, = (root / ".depreach-ci").glob("*/summary.json")
    assert read(report)["project_directory"] == _DIRECTORY



@pytest.mark.parametrize("filename,provider", [
    ("pom.xml", "maven-tree"), ("maven-deps.json", "maven"),
    ("go.mod", "go-list"), ("go-deps.json", "gomod"),
])
@pytest.mark.parametrize("case", ["changed_profile", "proposal", "applied", "delivery"])
def test_scoped_report_cannot_claim_a_different_provider_or_an_update(tmp_path, filename, provider, case):
    root, out = tmp_path / "source", tmp_path / "reports" / "backend"
    db = _workspace(root, filename)
    assert ci.main(_command(root, db, out)) == 0
    summary = read(out / "summary.json")
    project, = summary["projects"]
    if case == "changed_profile":
        project.update(provider=provider, manifest={
            "maven-tree": "maven-deps.json", "maven": "pom.xml", "go-list": "go-deps.json", "gomod": "go.mod",
        }[provider])
    elif case == "applied":
        summary["applied"] = [filename]
    elif case == "delivery":
        summary["delivery"] = {"status": "proposed"}
    else:
        project["update"] = "proposed"
    write(out / "summary.json", summary)
    again = tmp_path / "replay"
    assert watch.main([str(out), "--offline", "--advisories", str(db), "-o", str(again)]) == 4
    assert read(again / "watch.json")["error"]["stage"] == "previous_report"
    assert fleet.main([str(out.parent), "-o", str(tmp_path / "fleet"), "--expect-service", "backend"]) == 4
