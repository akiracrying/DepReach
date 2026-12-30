"""Verify the image contract and run authored projects with independent OSV data."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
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
    # Both stages inherit the same inputs. No source tree or Git metadata enters the runtime.
    base, build = text.split("FROM base AS build\n")
    assert re.findall(r"^ARG (.+)$", text, re.M) == ["DEPREACH_VERSION=0.0.0.dev0", "DEPREACH_REVISION"]
    assert "ARG DEPREACH_VERSION=0.0.0.dev0\nARG DEPREACH_REVISION\n" in base
    assert 'assert version("depreach") == sys.argv[1]\' "$DEPREACH_VERSION"' in build
    assert "DEPREACH_REVISION" in build.split("COPY ", 1)[0]
    assert not re.search(r"^ENV .*DEPREACH_(VERSION|REVISION)", text, re.M)
    label, = re.findall(r"^LABEL (.+)$", runtime.replace("\\\n", ""), re.M)
    assert shlex.split(label) == [
        "org.opencontainers.image.source=https://github.com/akiracrying/DepReach",
        "org.opencontainers.image.version=$DEPREACH_VERSION",
        "org.opencontainers.image.revision=$DEPREACH_REVISION",
    ]


@pytest.mark.parametrize("revision", [
    None, "01" * 20, "", "0" * 40, "a" * 39, "a" * 41, "A" * 40, "g" * 40,
    "a" * 40 + "\n", " a" * 20, "v1.2.3", "private-sentinel",
])
def test_container_revision_guard(revision):
    # Exercise the actual pre-install guard without Docker, Git or a package install.
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8").replace("\\\n", "")
    guard, = re.findall(r"^RUN python -I -B -c (.+)$", text, re.M)
    code, = shlex.split(guard)
    env = {"SystemRoot": os.environ["SystemRoot"]} if sys.platform == "win32" else {}
    if revision is not None:
        env["DEPREACH_REVISION"] = revision
    result = subprocess.run([sys.executable, "-I", "-B", "-c", code], env=env, capture_output=True, timeout=15)
    assert not result.stdout
    if revision in (None, "01" * 20):
        assert result.returncode == 0 and not result.stderr
    else:
        assert result.returncode == 1 and result.stderr.strip() == b"Invalid DEPREACH_REVISION"


def _assert_image_provenance(labels, installed, expected_version=None, expected_revision=None):
    assert labels and labels.get("org.opencontainers.image.source") == "https://github.com/akiracrying/DepReach"
    version = labels.get("org.opencontainers.image.version")
    assert isinstance(version, str) and version and installed == (version + "\n").encode()
    if expected_version is not None:
        assert version == expected_version
    revision = labels.get("org.opencontainers.image.revision")
    if revision != "" or expected_revision is not None:
        assert isinstance(revision, str) and re.fullmatch("[0-9a-f]{40}", revision) and revision != "0" * 40
    if expected_revision is not None:
        assert revision == expected_revision


def test_container_provenance_requires_matching_release_inputs():
    version, revision = "1.2.3", "ab" * 20
    labels = {"org.opencontainers.image.source": "https://github.com/akiracrying/DepReach",
              "org.opencontainers.image.version": version, "org.opencontainers.image.revision": revision}
    installed = b"1.2.3\n"
    _assert_image_provenance(labels, installed, version, revision)
    for key in labels:
        with pytest.raises(AssertionError):
            _assert_image_provenance({k: v for k, v in labels.items() if k != key}, installed)
    for version_arg, revision_arg in (("1.2.4", revision), (version, "cd" * 20), (version, "")):
        with pytest.raises(AssertionError):
            _assert_image_provenance(labels, installed, version_arg, revision_arg)
    with pytest.raises(AssertionError):
        _assert_image_provenance(labels, b"1.2.4\n")
    for invalid in ("0" * 40, "bad", revision.upper(), None):
        with pytest.raises(AssertionError):
            _assert_image_provenance({**labels, "org.opencontainers.image.revision": invalid}, installed)
    labels.update({"org.opencontainers.image.version": "0.0.0.dev0", "org.opencontainers.image.revision": ""})
    _assert_image_provenance(labels, b"0.0.0.dev0\n")
    with pytest.raises(AssertionError):
        _assert_image_provenance(labels, b"0.0.0.dev0\n", expected_revision=revision)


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


def _offline_gitlab_script(preview, expected_pin):
    import yaml

    job = yaml.safe_load(preview)["depreach-sca"]
    assert job["image"]["name"] == expected_pin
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


def _gitlab_image_smoke(sandbox, image, output, pin):
    from tests.test_ci_risk import _project
    from tests.test_ci_setup import IMAGE

    # GitLab writes reports into the checkout. Use disposable inputs on /out, keeping /workspace read-only.
    db = output.parent / "gate.json"
    db.write_text(json.dumps([{"id": "TEST-IMAGE-GATE", "database_specific": {"severity": "CRITICAL"},
                               "affected": [{"package": {"ecosystem": "npm", "name": "demo"},
                                             "versions": ["1.0.0"]}]}]), encoding="utf-8")
    runner = [*sandbox, "--mount", f"type=bind,src={db},dst=/advisories.json,readonly"]
    reference = pin or IMAGE
    preview = subprocess.run([*runner, image, "init", "/workspace", "--platform", "gitlab", "--image", reference,
                              "--sca", "--application-calls"], capture_output=True, check=True, timeout=60)
    script = _offline_gitlab_script(preview.stdout, reference)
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


def _inspect_smoke_image(pin, version, revision, manifest, smoke_id):
    from scripts import verify_release_image as verifier

    def inspect(reference):
        return subprocess.run(["docker", "image", "inspect", reference], check=True,
                              capture_output=True, timeout=30).stdout

    local = os.getenv("DEPREACH_CLI_IMAGE")
    release = os.getenv("DEPREACH_CLI_RELEASE")
    extended = manifest is not None or smoke_id is not None
    # Presence, including an empty value, must never fall back to the optional local check.
    if release is not None or pin is not None or extended:
        if release != "1" or sys.platform != "linux":
            pytest.fail("Release smoke requires DEPREACH_CLI_RELEASE=1 on Linux.")
        if extended:
            if not manifest or not smoke_id:
                pytest.fail("Release manifest and pre-upload smoke ID must be supplied together.")
            metadata = verifier.verified_pull(manifest, pin, version, revision, smoke_id, inspect=inspect)
        else:
            verifier.validate_approval(pin, version, revision)
            metadata = verifier.verified_image(inspect(pin), pin, version, revision)
    else:
        if sys.platform != "linux" or not local:
            pytest.skip("requires an explicitly provisioned Linux DepReach CLI image")
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", local)
        metadata, = json.loads(inspect(local))
    if local is not None and metadata["Id"] != local:
        pytest.fail("Inspected image does not match the requested local ID.")
    return metadata


def test_linux_cli_smoke(fixture):
    """Use only the immutable ID from the same inspection that passed validation."""
    manifest = os.getenv("DEPREACH_CLI_MANIFEST")
    smoke_id = os.getenv("DEPREACH_CLI_SMOKE_ID")
    try:
        _run_linux_cli_smoke(fixture, manifest, smoke_id)
    except pytest.skip.Exception:
        if manifest is not None or smoke_id is not None:
            pytest.fail("The requested post-pull smoke test did not complete.")
        raise


def _run_linux_cli_smoke(fixture, manifest, smoke_id):
    source, output, cache, db = fixture
    pin = os.getenv("DEPREACH_CLI_PIN")
    version = os.getenv("DEPREACH_CLI_VERSION")
    revision = os.getenv("DEPREACH_CLI_REVISION")
    metadata = _inspect_smoke_image(pin, version, revision, manifest, smoke_id)
    image = metadata["Id"]
    assert metadata["Os"] == "linux" and metadata["Architecture"] == "amd64"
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
    installed = subprocess.run([
        *sandbox, "--entrypoint", ENTRYPOINT[0], image, "-I", "-B", "-c",
        'from importlib.metadata import version; print(version("depreach"))',
    ], check=True, capture_output=True, timeout=30)
    _assert_image_provenance(metadata["Config"].get("Labels"), installed.stdout, version, revision)
    command = [
        *sandbox, "--mount", f"type=bind,src={db},dst=/advisories.json,readonly",
        image, "ci", "/workspace", "--offline", "--advisories", "/advisories.json", "--fail-on", "high",
        "-o", "/out/run",
    ]
    result = subprocess.run(command, capture_output=True, timeout=90)
    _assert_scan(result, output)
    _gitlab_image_smoke(sandbox, image, output, pin)
    assert _snapshot(source) == before


_RELEASE_FILE = ROOT / "Dockerfile.release"
_INSTALL = 'offline_install._install(bundle, rows, Path("/opt/depreach"))'


def test_release_image_uses_only_validators_and_offline_bundle():
    text = _RELEASE_FILE.read_text(encoding="utf-8")
    rules = (ROOT / "Dockerfile.release.dockerignore").read_text(encoding="utf-8").splitlines()
    assert rules == [
        "**", "!scripts/", "scripts/**", "!scripts/offline_install.py", "!scripts/release_check.py",
        "!portable/", "portable/**", "!portable/install.py", "!portable/manifest.json",
        "!portable/wheels/", "portable/wheels/**", "!portable/wheels/*.whl",
    ]
    dev = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.findall("^FROM .*", text, re.M) == re.findall("^FROM .*", dev, re.M)
    assert re.findall("^ARG (.*)", text, re.M) == [
        "DEPREACH_VERSION", "DEPREACH_REVISION", "DEPREACH_WHEEL_SHA256", "DEPREACH_MANIFEST_SHA256",
    ]
    build, runtime = text.split("FROM base AS runtime\n")
    assert runtime.replace("RUN --network=none ", "RUN ") == dev.split("FROM base AS runtime\n")[1]
    assert re.findall("^COPY .*", build, re.M) == ["COPY scripts/offline_install.py scripts/release_check.py ./"]
    assert re.findall("^RUN .*", build, re.M) == [
        "RUN --network=none --mount=type=bind,target=/inputs python -I -S -B - /inputs/portable <<'PY'",
        "RUN --network=none chmod -R a+rX /opt/depreach",
        "RUN --network=none /opt/depreach/bin/python -I -B - <<'PY'",
    ]
    assert "ADD " not in build and "pip install" not in build and "SETUPTOOLS_SCM" not in build
    guard, installed = re.findall(r"<<'PY'\n(.*?)\nPY\n", build, re.S)
    assert guard.endswith(_INSTALL) and guard.count("_install(") == 1
    compile(guard, "release-check", "exec")
    compile(installed, "installed-check", "exec")
    for resource in ("vulnerability_models.json", "npm_cli.cjs", "check_node.cjs", "check_pnpm.cjs",
                     "check_go.go", "action_commit.json", "go_calls.go", "gradle_capture.gradle",
                     "il_capture.cs", "il_capture.csproj.in"):
        assert f'"{resource}"' in installed


@pytest.mark.parametrize("case", [
    "valid", "wrong_hash", "wrong_manifest", "wrong_revision", "wrong_version", "bad_revision",
    "missing_version", "missing_revision", "missing_hash", "missing_manifest_hash",
    "missing_stamp", "missing_wheel", "extra_wheel", "extra_dependency", "linked_wheel",
    "changed_wheel", "missing_manifest", "base_profile",
])
def test_release_image_preflight(tmp_path, monkeypatch, case):
    from scripts import offline_bundle
    from tests import test_release_check as artifacts
    from tests.test_offline_bundle_archive import _parsers

    # Exercise the Dockerfile's actual guard up to the installation boundary.
    # Only the reviewed validators are imported. The synthetic scanner raises if imported.
    text = _RELEASE_FILE.read_text(encoding="utf-8")
    guard = text.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    assert guard.endswith(_INSTALL)
    checks = tmp_path / "checks"
    checks.mkdir()
    for name in ("offline_install.py", "release_check.py"):
        (checks / name).write_bytes((ROOT / "scripts" / name).read_bytes())
    folder, bundle = tmp_path / "wheels", tmp_path / "portable"
    folder.mkdir()
    if case != "missing_stamp":
        monkeypatch.setitem(artifacts.FILES, artifacts.PIN, artifacts.STAMP)
    if case == "base_profile":
        artifacts.wheel(folder, extra={"scripts/offline_install.py": (checks / "offline_install.py").read_bytes()})
    else:
        _parsers(folder)
    digest = hashlib.sha256((folder / artifacts.WHEEL).read_bytes()).hexdigest()
    receipt = offline_bundle.build(folder, bundle, all_parsers=case != "base_profile")
    env = {"SystemRoot": os.environ["SystemRoot"]} if sys.platform == "win32" else {}
    env.update(DEPREACH_VERSION=artifacts.TAG[1:], DEPREACH_REVISION=artifacts.SHA,
               DEPREACH_WHEEL_SHA256=digest, DEPREACH_MANIFEST_SHA256=receipt["manifest_sha256"])
    wheel = bundle / "wheels" / artifacts.WHEEL
    if case == "wrong_hash":
        env["DEPREACH_WHEEL_SHA256"] = "b" * 64
    elif case == "wrong_manifest":
        env["DEPREACH_MANIFEST_SHA256"] = "c" * 64
    elif case == "wrong_revision":
        env["DEPREACH_REVISION"] = "d" * 40
    elif case == "bad_revision":
        env["DEPREACH_REVISION"] = "0" * 40
    elif case == "wrong_version":
        env["DEPREACH_VERSION"] = "1.2.4"
    elif case in ("missing_version", "missing_revision", "missing_hash", "missing_manifest_hash"):
        del env[{"missing_version": "DEPREACH_VERSION", "missing_revision": "DEPREACH_REVISION",
                 "missing_hash": "DEPREACH_WHEEL_SHA256", "missing_manifest_hash": "DEPREACH_MANIFEST_SHA256"}[case]]
    elif case == "missing_wheel":
        wheel.unlink()
    elif case == "missing_manifest":
        (bundle / "manifest.json").unlink()
    elif case in ("extra_wheel", "extra_dependency"):
        name = "depreach" if case == "extra_wheel" else "unexpected"
        wheel.with_name(f"{name}-1.2.4-py3-none-any.whl").write_bytes(wheel.read_bytes())
    elif case == "linked_wheel":
        os.link(wheel, tmp_path / "alias")
    elif case == "changed_wheel":
        wheel.write_bytes(wheel.read_bytes() + b"x")
    result = subprocess.run([sys.executable, "-I", "-S", "-B", "-", str(bundle)], cwd=checks, env=env,
                            input=guard.removesuffix(_INSTALL).encode(), capture_output=True, timeout=30)
    assert result.stdout == b""
    if case == "valid":
        assert result.returncode == 0 and not result.stderr, result.stderr
    else:
        assert result.returncode == 1 and result.stderr.strip() == b"Invalid DepReach release inputs"
