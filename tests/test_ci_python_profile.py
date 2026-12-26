"""Run the built-in profile end-to-end with a synthetic Docker transport."""
import hashlib
import json
from pathlib import Path

import pytest
import yaml

from scripts import ci, ci_setup, isolated_tests
from tests.test_action import runner, run_step
from tests.test_ci import read, release, repo, write

DIGEST = "4" * 64
IMAGE = isolated_tests.PYTHON_IMAGE


def test_manual_builtin_profile_pins_image_and_restricts_credentials(tmp_path, capsys):
    assert ci_setup.main([str(tmp_path), "--action-sha", "f" * 40, "--python-draft", "pytest"]) == 0
    flow = yaml.safe_load(capsys.readouterr().out)
    assert flow["on"] == {"workflow_dispatch": {}}
    job = flow["jobs"]["propose"]
    assert "default_branch" in job["if"] and job["env"]["CHECK_IMAGE"] == IMAGE
    assert IMAGE.split("@")[1] in (Path(__file__).parents[1] / "Dockerfile").read_text()
    inputs = job["steps"][-1]["with"]
    assert all(inputs[key] == "true" for key in ["download-wheels", "allow-pypi", "github-draft"])
    assert inputs["verify-python"] == "pytest" and "allow-npm" not in inputs
    assert inputs["github-token"] == "$" + "{{ github.token }}"


@pytest.mark.parametrize("event", ["pull_request", "workflow_dispatch", "push", "pull_request_target", "schedule"])
def test_profile_is_limited_to_trusted_default_branch_jobs(runner, monkeypatch, event):
    for key, value in {"GITHUB_EVENT_NAME": event, "VERIFY_IMAGE": IMAGE, "VERIFY_PYTHON": "unittest",
                       "DOWNLOAD_WHEELS": "true", "ALLOW_PYPI": "true"}.items():
        monkeypatch.setenv(key, value)
    if event not in {"workflow_dispatch", "schedule"}:
        with pytest.raises(SystemExit):
            run_step(monkeypatch)
        return
    command, _ = run_step(monkeypatch)
    assert command[command.index("--verify-python") + 1] == "unittest"
    assert command[command.index("--verify-image") + 1] == IMAGE
    assert "--download-wheels" in command


@pytest.mark.parametrize("args", [
    ["--download-wheels"], ["--wheelhouse", "cache"],
    ["--verify-python", "pytest", "--allow-pypi"],
    ["--verify-python", "pytest", "--download-wheels", "--releases", "local.json"],
    ["--verify-python", "unittest", "--download-wheels", "--allow-pypi", "--offline"],
    ["--verify-python", "unittest", "--download-wheels", "--allow-pypi", "--python-version", "3.10"],
    ["--verify-python", "unittest", "--wheelhouse", ".", "--allow-pypi"],
])
def test_preflight_guards(args):
    with pytest.raises(SystemExit) as exc:
        ci.main(args)
    assert exc.value.code == 2


def _setup(root):
    wheels = root.parent / "wheels"
    wheels.mkdir()
    metadata = []
    for version in ("1.2.0", "1.3.0"):
        row = release(version)
        data = version.encode()  # Inert bytes are sufficient for this transport double.
        file = row["urls"][0]
        file.update(digests={"sha256": hashlib.sha256(data).hexdigest()}, size=len(data))
        (wheels / file["filename"]).write_bytes(data)
        metadata.append(row)
    write(root.parent / "releases.json", metadata)
    return wheels


@pytest.mark.parametrize("failure", [
    "", "baseline", "regression", "empty", "wrong_type", "suite", "count", "too_long", "logs", "missing_wheel",
])
def test_verification_docker_request_and_verified_suite(repo, monkeypatch, failure):
    wheels = _setup(repo)
    if failure == "missing_wheel":
        next(wheels.glob("*.whl")).rename(wheels / "missing")
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fake-docker")
    monkeypatch.setattr("requests.Session.request", lambda *a, **k: pytest.fail("No network"))
    calls = []

    def invoke(args, cwd, timeout, *, stdout):
        assert args[:2] == ["fake-docker", "run"] and IMAGE in args
        assert args[-1] == "unittest" and "/checker/run.py" in args[-3]
        assert args[args.index("--network") + 1] == "none" and "--pull=never" in args
        assert "--read-only" in args and "--user=65534:65534" in args
        mounts = [args[i + 1] for i, a in enumerate(args) if a == "--mount"]
        assert len(mounts) == 3 and all(m.endswith(",readonly") for m in mounts)
        sources = {m.split("target=")[1].split(",")[0]: Path(m.split("source=")[1].split(",target=")[0])
                   for m in mounts}
        assert (sources["/checker"] / "run.py").read_bytes() == isolated_tests._CHECKER.read_bytes()
        expected = "1.2.0" if not calls else "1.3.0"
        assert expected in (sources["/input"] / "requirements.txt").read_text()
        assert expected in (sources["/wheels"] / "locked.txt").read_text()
        assert len(list(sources["/wheels"].glob("*.whl"))) == 1
        calls.append(sources)
        if failure == "baseline" or failure == "regression" and len(calls) == 2:
            return 1
        result = {"tests": 3, "suite_sha256": DIGEST}
        if failure == "empty":
            result["tests"] = 0
        if failure == "wrong_type":
            result["tests"] = True
        if failure == "logs":
            result["log"] = "private-token"
        if failure == "suite" and len(calls) == 2:
            result["suite_sha256"] = "0" * 64
        if failure == "count" and len(calls) == 2:
            result["tests"] += 1
        stdout.write(b"x" * 1025 if failure == "too_long" else json.dumps(result).encode() + b"\n")
        return 0

    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    out = repo.parent / "run"
    code = ci.main([str(repo), "--offline", "--advisories", str(repo.parent / "db.json"),
                    "--releases", str(repo.parent / "releases.json"), "--apply", "-o", str(out),
                    "--verify-python", "unittest", "--wheelhouse", str(wheels)])
    report, evidence = read(out / "summary.json"), read(out / "verification.json")
    assert code == (3 if failure else 0), (report, evidence)
    assert bool(report["applied"]) == (not failure) and (b"1.3.0" in (repo / "requirements.txt").read_bytes()) == (not failure)
    assert all(not path.exists() for call in calls for path in call.values())
    assert "private-token" not in str(evidence) and str(repo) not in str(evidence)
    assert len(calls) == (0 if failure == "missing_wheel" else 2 if failure in ("", "suite", "count", "regression") else 1)
    if not failure:
        proposal = read(out / "project-0001/proposal.json")
        assert proposal["verification"] == "verified_wheels" and proposal["project_tests"] == "passed"
        html = (out / "index.html").read_text(encoding="utf-8")
        assert "Verified wheel hashes" in html and "archives were not verified" not in html
        assert report["python_checks"] == {"profile": "unittest", "tests": 3, "suite_sha256": DIGEST}
        assert evidence["status"] == "passed" and evidence["wheel_preparation"]["source"] == "wheelhouse"
    elif failure in {"suite", "count"}:
        assert evidence["reasons"] == ["test_suite_changed"]
        assert report["verification_reasons"] == ["test_suite_changed"]
        assert "test_suite_changed" in (out / "summary.md").read_text(encoding="utf-8")
        html = (out / "index.html").read_text(encoding="utf-8")
        assert "Verification stopped" in html and "test suite changed" in html
    elif failure == "missing_wheel":
        assert evidence["reasons"] == ["wheel_preparation_failed"]
        assert "wheel_preparation_failed" in report["verification_reasons"]
        assert len(report["verification_reasons"]) == 2
        assert "verification.json" in (out / "summary.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("profile", ["off", "failed", "passed", "missing_pin", "policy_failed"])
def test_missing_metadata_requires_real_wheel_validation(repo, monkeypatch, profile):
    wheels = _setup(repo)
    metadata = read(repo.parent / "releases.json")
    metadata[-1]["info"]["requires_dist"] = ["missing>=2"] if profile == "missing_pin" else None
    write(repo.parent / "releases.json", metadata)
    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fake-docker")
    monkeypatch.setattr("requests.Session.request", lambda *a, **k: pytest.fail("No network"))
    calls = []

    def invoke(args, cwd, timeout, *, stdout):
        calls.append(args[-1])
        stdout.write(json.dumps({"tests": 3, "suite_sha256": DIGEST}).encode())
        return int(profile == "failed" and len(calls) == 2)

    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    out = repo.parent / "run"
    args = [str(repo), "--offline", "--advisories", str(repo.parent / "db.json"),
            "--releases", str(repo.parent / "releases.json"), "--apply", "-o", str(out)]
    if profile != "off":
        args += ["--verify-python", "unittest", "--wheelhouse", str(wheels)]
    if profile == "policy_failed":
        args += ["--fail-on", "any"]
    code = ci.main(args)
    report = read(out / "summary.json")
    evidence = read(out / "project-0001/proposal.json")
    assert code == {"failed": 3, "policy_failed": 1}.get(profile, 0), report
    assert len(calls) == (2 if profile in ("failed", "passed") else 0)
    assert bool(report["applied"]) == (profile == "passed") == evidence["apply_eligible"]
    assert (b"1.3.0" in (repo / "requirements.txt").read_bytes()) == (profile == "passed")
    if profile in ("passed", "failed"):
        assert evidence["project_tests"] == profile
        assert evidence["wheel_validation"] == ("passed" if profile == "passed" else "unconfirmed")
    else:
        assert evidence["project_tests"] == "not_run"
    assert report["projects"][0]["update"] == {
        "passed": "proposed", "policy_failed": "requires_wheel_validation"
    }.get(profile, "incomplete_constraints")


@pytest.mark.parametrize("body,expected", [
    ("[tool.pytest.ini_options]\ntestpaths=['tests']\n[tool.ruff]\n", False),
    ("[tool.coverage.run]\nbranch=true", False),
    ("[tool.poetry]\n", True), ("[tool.uv]\n", True), ("[tool.unknown]\n", True),
    ("[project]\ndependencies=['demo']\n", True), ("[build-system]\n", True),
    ("[dependency-groups]\n", True), ("[tool.pytest]\nx = ", True),
    ("[tool.pytest]\n#" + "x" * 262144, True),
])
def test_config_only_pyproject_does_not_hide_dependency_manifests(repo, body, expected):
    (repo / "pyproject.toml").write_text(body, encoding="utf-8")
    inputs, skipped = ci.discover(repo)
    assert inputs == [repo / "requirements.txt"]
    assert bool(skipped) is expected
    if skipped:
        assert skipped == [{"path": "pyproject.toml", "reason": "unsupported_or_missing_lock"}]
