"""Bind generated jobs to a single service with no Docker, registry or GitHub traffic."""
import hashlib
import json

import pytest
import yaml

from scripts import checked_wheels, ci, ci_data, ci_setup, github_pr, isolated_tests
from scripts.inventory import target_environment
from tests.test_action import run_step, runner
from tests.test_ci import advisory, read, release, write
from tests.test_ci_profile import _npm, _python
from tests.test_isolated_tests import _snapshot


_SERVICE = "services/api"
_FLAGS = ["--github-draft", "--allow-pypi", "--download-wheels", "--verify-python", "unittest"]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    # Windows may query its version through a child process on first access.
    target_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network, program or GitHub operation")

    for target in ("subprocess.Popen", "socket.getaddrinfo", "socket.socket.connect", "requests.Session.request",
                   "scripts.github_pr.submit"):
        monkeypatch.setattr(target, forbidden)


def _repo(root):
    _python(root / _SERVICE, pins="demo==1.2.0\n")
    _npm(root / "web")


@pytest.mark.parametrize("directory", [_SERVICE, "web"])
def test_scoped_jobs_keep_the_original_workspace_identity(runner, monkeypatch, capsys, directory):
    _repo(runner)
    assert ci_setup.main([str(runner), "--action-sha", "a" * 40, "--autofix", "--daily"]) == 0
    _, trusted = yaml.safe_load_all(capsys.readouterr().out)
    jobs = list(trusted["jobs"].values())
    job, = [j for j in jobs if j["steps"][-1]["with"].get("project-directory") == directory]
    for key, value in job["steps"][-1]["with"].items():
        if key == "github-token":
            continue
        env = "REQUEST_DRAFT" if key == "github-draft" else key.replace("-", "_").upper()
        monkeypatch.setenv(env, job["env"]["CHECK_IMAGE"] if key == "verify-image" else value)
    monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    command, _ = run_step(monkeypatch, token="draft-test-token")
    assert command[5] == str(runner) and "--github-draft" in command
    assert command[command.index("--project-directory") + 1] == directory
    assert ("--allow-pypi" in command) == (directory == _SERVICE)


@pytest.mark.parametrize("path", ["web", "../web", "/web", "web//app", "a/b/c/d/e", "a" * 64, "web\n", "a$()"])
def test_scope_is_rejected_without_a_trusted_draft_or_safe_path(runner, monkeypatch, path):
    monkeypatch.setenv("PROJECT_DIRECTORY", path)
    if path != "web":
        for key, value in {"GITHUB_EVENT_NAME": "workflow_dispatch", "VERIFY_IMAGE": isolated_tests.NODE_IMAGE,
                           "VERIFY_NODE": "true", "ALLOW_NPM": "true", "DOWNLOAD_NPM_ARCHIVES": "true",
                           "REQUEST_DRAFT": "true"}.items():
            monkeypatch.setenv(key, value)
    with pytest.raises(SystemExit, match="project-directory"):
        run_step(monkeypatch)


@pytest.mark.parametrize("args", [[], _FLAGS[1:], [*_FLAGS, "--allow-npm"], [*_FLAGS, "--verify-image", "sha256:" + "f" * 64],
                                  ["--github-draft", "--allow-pypi", "--verify-image", isolated_tests.PYTHON_IMAGE]])
def test_cli_scoped_delivery_cannot_use_an_unrelated_checker_or_registry(tmp_path, args):
    with pytest.raises(SystemExit) as exc:
        ci.main([str(tmp_path), "--project-directory", "api", *args])
    assert exc.value.code == 2


def test_scoped_report_cannot_add_inputs_to_its_own_workspace(tmp_path):
    root = tmp_path / "checkout"
    _repo(root)
    with pytest.raises(SystemExit) as exc:
        ci.main([str(root), "--project-directory", _SERVICE, *_FLAGS, "-o", str(root / "reports" / "test")])
    assert exc.value.code == 2 and not (root / "reports").exists()


@pytest.mark.parametrize("directory", ["web", "unknown", "services", "services/API"])
def test_wrong_profile_or_missing_component_fails_before_any_lookup(tmp_path, directory):
    root, output = tmp_path / "checkout", tmp_path / "out"
    _repo(root)
    assert ci.main([str(root), "--project-directory", directory, *_FLAGS, "-o", str(output)]) == 4
    report = read(output / "summary.json")
    assert report["errors"] == [{"stage": "project_directory", "kind": "ValueError"}]
    assert not report["projects"] and not report["applied"]


@pytest.mark.parametrize("change", ["none", "layout", "tests"])
def test_approved_scope_flows_through_scan_checks_and_delivery(tmp_path, monkeypatch, change):
    root, output = tmp_path / "checkout", tmp_path / "report"
    _repo(root)
    source = root / _SERVICE
    before = (source / "requirements.txt").read_bytes()
    db = write(tmp_path / "osv.json", [advisory(), advisory("npm", "demo")])
    snapshots, submissions = [], []

    def metadata(url):
        version = url.split("/")[-2]
        assert url == f"https://pypi.org/pypi/demo/{version}/json" and version in ("1.2.0", "1.3.0")
        row = release(version)
        file = row["urls"][0]
        file.update(digests={"sha256": hashlib.sha256(version.encode()).hexdigest()}, size=len(version),
                    url="https://files.pythonhosted.org/packages/aa/bb/" + "c" * 60 + "/" + file["filename"])
        return row

    def check(command, cwd, timeout, *, stdout):
        snapshot = _snapshot(command)
        assert not (snapshot / "web").exists() and not (snapshot / "services").exists()
        snapshots.append((snapshot / "requirements.txt").read_bytes())
        assert (snapshot / "tests/test_contract.py").is_file()
        stdout.write(json.dumps({"tests": 1, "suite_sha256": "f" * 64}).encode())
        return 0

    def submit(folder, proposals, report):
        assert folder == source and report["project_directory"] == _SERVICE
        assert report["python_checks"]["profile"] == "unittest"
        assert github_pr._component(folder, root, proposals, report) == _SERVICE
        assert github_pr._changes(folder, proposals, report) == {"requirements.txt": tuple(snapshots)}
        submissions.append(folder)
        return {"status": "created", "pull_request": 101}

    monkeypatch.setattr(ci_data, "_fetch_json", metadata)
    monkeypatch.setattr(checked_wheels, "_download", lambda wheel, *_: wheel.filename.split("-")[1].encode())
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fake-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", check)
    monkeypatch.setattr(github_pr, "submit", submit)
    confirm = isolated_tests.confirm

    def mutate(*args, **kwargs):
        verified = confirm(*args, **kwargs)
        if change == "layout":
            (root / "go.mod").write_text("module example.org/root\n", encoding="utf-8")
        elif change == "tests":
            (source / "tests/test_contract.py").write_text("# suite removed\n", encoding="utf-8")
        return verified

    monkeypatch.setattr(isolated_tests, "confirm", mutate)
    code = ci.main([str(root), *_FLAGS, "--project-directory", _SERVICE, "--advisories", str(db), "-o", str(output)])
    summary = read(output / "summary.json")
    assert code == (0 if change == "none" else 4), summary
    assert snapshots == [before, before.replace(b"1.2.0", b"1.3.0")], summary
    assert (source / "requirements.txt").read_bytes() == snapshots[0] and not summary["applied"]
    assert submissions == ([source] if change == "none" else [])
    assert summary["findings"] == 1 and summary["project_directory"] == _SERVICE
    assert _SERVICE in (output / "summary.md").read_text(encoding="utf-8")
    assert _SERVICE in (output / "index.html").read_text(encoding="utf-8")
    finding, = read(output / "findings.json")
    sarif, = read(output / "results.sarif")["runs"][0]["results"]
    assert sarif["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == _SERVICE + "/requirements.txt"
    assert finding["manifest"] == "requirements.txt"
    assert sarif["partialFingerprints"]["depreachFinding/v1"] != finding["fingerprint"]
