"""Verify the image contract and run one authored project with independent OSV data."""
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
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in source.iterdir()}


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
    command = [
        "docker", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=128", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=128m",
        "--user", f"{os.getuid()}:{os.getgid()}", "--env", "PYTHONPATH=/workspace",
        "--mount", f"type=bind,src={source},dst=/workspace,readonly",
        "--mount", f"type=bind,src={output},dst=/out",
        "--mount", f"type=bind,src={cache},dst=/cache",
        "--mount", f"type=bind,src={db},dst=/advisories.json,readonly",
        image, "ci", "/workspace", "--offline", "--advisories", "/advisories.json", "--fail-on", "high",
        "-o", "/out/run",
    ]
    result = subprocess.run(command, capture_output=True, timeout=90)
    _assert_scan(result, output)
    assert _snapshot(source) == before
