"""Verify the image contract and run authored projects with independent OSV data."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT = ["/opt/depreach/bin/python", "-I", "-B", "-m", "depreach"]


def test_container_source_is_allowlisted_and_runtime_is_unprivileged():
    rules = [s for s in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
             if s and not s.startswith("#")]
    assert rules == ["**", "!pyproject.toml", "!README.md", "!LICENSE", "!MANIFEST.in", "!depreach.py",
                     "!scripts/", "scripts/**", "!scripts/*.py", "!scripts/npm_cli.cjs",
                     "!scripts/check_node.cjs", "!scripts/check_pnpm.cjs", "!scripts/check_go.go",
                     "!scripts/go_calls.go", "!scripts/gradle_capture.gradle",
                     "!scripts/il_capture.cs", "!scripts/il_capture.csproj.in",
                     "!scripts/vulnerability_models.json"]
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^FROM python:3\.11-slim-bookworm@sha256:[a-f0-9]{64} AS base$", text, re.M)
    assert "SETUPTOOLS_SCM_PRETEND_VERSION_FOR_DEPREACH=" in text
    assert ("COPY scripts/*.py scripts/npm_cli.cjs scripts/check_node.cjs scripts/check_pnpm.cjs "
            "scripts/check_go.go scripts/go_calls.go scripts/vulnerability_models.json ./scripts/") in text
    assert "pip check" in text
    assert "'.[node,rust,php,ruby]'" in text
    assert "COPY scripts/gradle_capture.gradle ./scripts/" in text
    assert 'files("scripts").joinpath("gradle_capture.gradle").read_bytes()' in text
    assert "COPY scripts/il_capture.cs scripts/il_capture.csproj.in ./scripts/" in text
    assert "COPY . " not in text and "ADD " not in text
    runtime = text.split("FROM base AS runtime\n")[1]
    assert "USER 10001:10001" in runtime and "WORKDIR /out" in runtime
    assert runtime.count("COPY ") == 1 and "COPY --from=build /opt/depreach /opt/depreach" in runtime
    assert "VDB_HOME=/cache/vdb" in runtime and "VDB_CACHE=/cache/vdb-cache" in runtime
    assert "ENTRYPOINT " + json.dumps(ENTRYPOINT) in runtime and 'CMD ["ci", "/workspace"]' in runtime


@pytest.fixture
def fixture(tmp_path):
    source, output, cache = (tmp_path / name for name in ("source", "out", "cache"))
    for path in (source, output, cache):
        path.mkdir()
    (source / "requirements.txt").write_bytes(b"fixture==1.0.0\n")
    # Neither a malicious PYTHONPATH nor a file in the source should shadow the installed CLI.
    for name in ("sitecustomize.py", "depreach.py", "scripts.py", "setup.py"):
        (source / name).write_bytes(b"raise SystemExit(90)\n")
    db = tmp_path / "advisories.json"
    db.write_text(json.dumps([{"id": "TEST-CONTAINER-1", "database_specific": {"severity": "HIGH"},
                              "affected": [{"package": {"ecosystem": "PyPI", "name": "fixture"},
                                            "versions": ["1.0.0"]}]}]), encoding="utf-8")
    return source, output, cache, db


def _snapshot(source):
    return {path.relative_to(source): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in source.rglob("*") if path.is_file()}


def _assert_scan(result, output):
    assert result.returncode == 1, (result.stdout, result.stderr)
    summary = json.loads((output / "run/summary.json").read_bytes())
    assert summary["exit_code"] == 1 and summary["policy"]["triggered"] is True
    assert summary["projects_scanned"] == 1 and summary["versions_checked"] == 1 and not summary["errors"]
    assert summary["advisories"]["mode"] == "snapshot"
    findings = json.loads((output / "run/findings.json").read_bytes())
    assert [row["cve"] for row in findings] == ["TEST-CONTAINER-1"]
    assert (output / "run/results.sarif").is_file()


def test_isolated_module_entrypoint_on_host(fixture):
    """Portable check of the installed command and fixture independent of Docker availability."""
    source, output, cache, db = fixture
    before = _snapshot(source)
    env = {**os.environ, "PYTHONPATH": str(source), "VDB_HOME": str(cache / "vdb"),
           "VDB_CACHE": str(cache / "vdb-cache")}
    command = [sys.executable, *ENTRYPOINT[1:], "ci", str(source), "--offline", "--advisories", str(db),
               "--fail-on", "high", "-o", str(output / "run")]
    result = subprocess.run(command, env=env, cwd=output, capture_output=True, timeout=90)
    _assert_scan(result, output)
    assert _snapshot(source) == before


def _offline_gitlab_script(preview):
    import yaml

    job = yaml.safe_load(preview)["depreach-sca"]
    assert job["allow_failure"] is False
    assert job["artifacts"]["when"] == "always" and job["artifacts"]["paths"] == [".depreach-ci/$CI_JOB_ID/"]
    script, = job["script"]
    # Preserve the packaged interpreter, shell logic and threshold. Only change the advisory source.
    scan = " ".join(ENTRYPOINT) + ' ci "$CI_PROJECT_DIR"'
    assert script.count(scan) == 1 and "--fail-on critical" in script
    return script.replace(scan, scan + " --offline --advisories /advisories.json")


def _assert_gitlab_gate(result, checkout, code):
    assert result.returncode == code, (result.stdout, result.stderr)
    assert (b"Release gate passed" in result.stdout.splitlines()) == (code == 0)
    assert f"DepReach scan exit {code}.".encode() in result.stdout
    assert b"DepReach next step: " in result.stdout
    assert b"TEST-IMAGE-GATE" not in result.stdout + result.stderr
    report = checkout / ".depreach-ci/42"
    for name in ("summary.json", "findings.json", "results.sarif", "index.html", "summary.md",
                 "sca-brief.json", "sca-brief.md", "sca-brief.html"):
        path = report / name
        assert path.is_file() and not path.is_symlink() and path.stat().st_size
    raw = (report / "summary.json").read_bytes()
    summary = json.loads(raw)
    brief = json.loads((report / "sca-brief.json").read_bytes())
    findings = json.loads((report / "findings.json").read_bytes())
    assert summary["advisories"]["mode"] == "snapshot"
    assert summary["exit_code"] == brief["scan_exit_code"] == code
    assert summary["policy"]["triggered"] is brief["policy_triggered"] is (code == 1)
    assert summary["coverage"] == brief["coverage"] == "complete_for_inputs"
    assert brief["summary_sha256"] == hashlib.sha256(raw).hexdigest()
    assert brief["application_calls"]["workflow_revision"] == "a" * 40
    assert not summary["applied"] and brief["delivery"] is None
    if code:
        row, = findings
        assert row["cve"] == "TEST-IMAGE-GATE" and row["severity"] == "CRITICAL" and not row["osv_fix_versions"]
        assert {entry["component_ref"] for entry in brief["entries"]} == set(row["component_refs"]) == {
            "npm-instance:node_modules/demo", "npm-instance:node_modules/wrapper/node_modules/demo"}
    else:
        assert not findings and not brief["entries"]


def _gitlab_image_smoke(sandbox, image, output):
    from tests.test_ci_risk import _project
    from tests.test_ci_setup import GL

    # GitLab writes reports into the checkout. Use disposable inputs on /out, keeping /workspace read-only.
    db = output.parent / "gate.json"
    db.write_text(json.dumps([{"id": "TEST-IMAGE-GATE", "database_specific": {"severity": "CRITICAL"},
                               "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
                                             "versions": ["1.0.0"]}]}]), encoding="utf-8")
    runner = [*sandbox, "--mount", f"type=bind,src={db},dst=/advisories.json,readonly"]
    preview = subprocess.run([*runner, image, "init", "/workspace", *GL, "--sca", "--application-calls"],
                             capture_output=True, check=True, timeout=60)
    script = _offline_gitlab_script(preview.stdout)
    for code, version in ((1, "1.0.0"), (0, "1.1.0")):
        checkout = output / f"gate-{code}"
        _project(checkout, version=version, nested=True)
        before = _snapshot(checkout)
        command = [
            *runner, "--env", f"CI_PROJECT_DIR=/out/{checkout.name}", "--env", "CI_JOB_ID=42",
            "--env", "CI_COMMIT_SHA=" + "a" * 40, "--entrypoint", "/bin/sh", image,
            "-c", 'sh -ec "$1" && echo "Release gate passed"', "gate", script,
        ]
        result = subprocess.run(command, capture_output=True, timeout=90)
        _assert_gitlab_gate(result, checkout, code)
        saved = _snapshot(checkout)
        assert {p: digest for p, digest in saved.items() if p.parts[0] != ".depreach-ci"} == before
        if code == 0:
            # A previous pass at the same job path must never satisfy a new scan.
            retry = subprocess.run(command, capture_output=True, timeout=90)
            assert retry.returncode == 4 and b"Release gate passed" not in retry.stdout
            assert b"DepReach scan failed (exit 4)" in retry.stderr and _snapshot(checkout) == saved


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv("DEPREACH_CLI_IMAGE"),
                    reason="requires an explicitly provisioned Linux DepReach CLI image")
def test_linux_cli_smoke(fixture):
    """Smoke-test a prebuilt local image by immutable ID without network access."""
    source, output, cache, db = fixture
    image = os.environ["DEPREACH_CLI_IMAGE"]
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", image)
    inspected = subprocess.run(["docker", "image", "inspect", image], check=True, capture_output=True, timeout=30)
    metadata, = json.loads(inspected.stdout)
    assert metadata["Id"] == image and metadata["Os"] == "linux" and metadata["Architecture"] == "amd64"
    assert metadata["Config"]["User"] == "10001:10001"
    assert metadata["Config"]["Entrypoint"] == ENTRYPOINT and metadata["Config"]["Cmd"] == ["ci", "/workspace"]
    assert os.getuid() != 0, "Use a non-root runner for bind mounts"
    before = _snapshot(source)
    sandbox = [
        "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=128", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=128m",
        "--user", f"{os.getuid()}:{os.getgid()}", "--env", "PYTHONPATH=/workspace",
        "--mount", f"type=bind,src={source},dst=/workspace,readonly",
        "--mount", f"type=bind,src={output},dst=/out",
        "--mount", f"type=bind,src={cache},dst=/cache",
    ]
    command = [
        *sandbox, "--mount", f"type=bind,src={db},dst=/advisories.json,readonly",
        image, "ci", "/workspace", "--offline", "--advisories", "/advisories.json", "--fail-on", "high",
        "-o", "/out/run",
    ]
    result = subprocess.run(command, capture_output=True, timeout=90)
    _assert_scan(result, output)
    _gitlab_image_smoke(sandbox, image, output)
    assert _snapshot(source) == before
