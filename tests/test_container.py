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


_KIT_LABEL = "io.github.akiracrying.depreach.kit-manifest-sha256"


def _require_kit(record, digest):
    labels = record.get("Config", {}).get("Labels")
    if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(labels, dict) or labels.get(_KIT_LABEL) != digest):
        raise ValueError("Release image does not match the offline kit manifest.")


def _inspect_smoke_image(pin, version, revision, manifest, smoke_id):
    from scripts import verify_release_image as verifier

    def inspect(reference):
        return subprocess.run(["docker", "image", "inspect", reference], check=True,
                              capture_output=True, timeout=30).stdout

    local = os.getenv("DEPREACH_CLI_IMAGE")
    release = os.getenv("DEPREACH_CLI_RELEASE")
    config = os.getenv("DEPREACH_CLI_OCI_CONFIG")
    extended = manifest is not None or smoke_id is not None or config is not None
    # Presence, including an empty value, must never fall back to the optional local check.
    if release is not None or pin is not None or extended:
        if release != "1" or sys.platform != "linux":
            pytest.fail("Release smoke requires DEPREACH_CLI_RELEASE=1 on Linux.")
        if extended:
            if not manifest or not smoke_id:
                pytest.fail("Release manifest and pre-upload smoke ID must be supplied together.")
            metadata = verifier.verified_pull(manifest, pin, version, revision, smoke_id,
                                              inspect=inspect, oci_config=config)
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
    wheel = os.getenv("DEPREACH_CLI_WHEEL_SHA256")
    kit = os.getenv("DEPREACH_CLI_KIT_MANIFEST_SHA256")
    if wheel is not None or kit is not None:
        if not wheel or not re.fullmatch(r"[0-9a-f]{64}", wheel):
            raise ValueError("Release kit smoke requires the matching wheel digest.")
        _require_kit(metadata, kit)
    return metadata


def _check_installed_wheel(image, version, revision, digest):
    """Check local pip provenance and the installed Action pin under the image's own user."""
    if not (re.fullmatch("[0-9a-f]{64}", digest) and version and revision):
        pytest.fail("Wheel smoke requires a SHA-256, version and revision.")
    command = ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
               "--cap-drop=ALL", "--security-opt=no-new-privileges", "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=128m"]
    probe = """import json, os
from importlib.metadata import distribution
from scripts.action_pin import read_pin
package = distribution("depreach")
archive = json.loads(package.read_text("direct_url.json"))["archive_info"]
print(json.dumps([os.getuid(), os.getgid(), package.version, read_pin(), archive["hashes"]["sha256"]]))
"""
    result = subprocess.run([*command, "--entrypoint", ENTRYPOINT[0], image, "-I", "-B", "-c", probe],
                            check=True, capture_output=True, timeout=30)
    assert json.loads(result.stdout) == [10001, 10001, version, revision, digest]
    subprocess.run([*command, image, "ci", "--help"], check=True, capture_output=True, timeout=30)
    subprocess.run([*command, "-i", "--entrypoint", ENTRYPOINT[0], image, "-I", "-B", "-"],
                   input=(ROOT / "tests/check_parser_kit.py").read_bytes(), check=True,
                   capture_output=True, timeout=30)


def test_linux_cli_smoke(fixture):
    """Use only the immutable ID from the same inspection that passed validation."""
    manifest = os.getenv("DEPREACH_CLI_MANIFEST")
    smoke_id = os.getenv("DEPREACH_CLI_SMOKE_ID")
    try:
        _run_linux_cli_smoke(fixture, manifest, smoke_id)
    except pytest.skip.Exception:
        if any(os.getenv("DEPREACH_CLI_" + key) is not None for key in ("WHEEL_SHA256", "KIT_MANIFEST_SHA256")):
            pytest.fail("The requested wheel smoke test did not complete.")
        if manifest is not None or smoke_id is not None or os.getenv("DEPREACH_CLI_OCI_CONFIG") is not None:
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
    wheel_sha = os.getenv("DEPREACH_CLI_WHEEL_SHA256")
    if wheel_sha is not None:
        _check_installed_wheel(image, version, revision, wheel_sha)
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
        "DEPREACH_VERSION", "DEPREACH_REVISION", "DEPREACH_MANIFEST_SHA256", "DEPREACH_WHEEL_SHA256",
    ]
    build, runtime = text.split("FROM base AS runtime\n")
    assert "ARG DEPREACH_MANIFEST_SHA256\n" in build.split("FROM base AS build\n")[0]
    label = f'LABEL {_KIT_LABEL}="$DEPREACH_MANIFEST_SHA256"\n'
    assert runtime.startswith(label) and _KIT_LABEL not in dev
    expected = dev.split("FROM base AS runtime\n")[1]
    assert runtime.removeprefix(label).replace("RUN --network=none ", "RUN ") == expected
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


_WHEEL_HELPER = "tests/containers/verify-wheel-image.sh"


def _wheel_image_step():
    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/tests.yml").read_bytes())
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["tests"]
    assert job["runs-on"] == "ubuntu-latest" and "permissions" not in job
    assert "3.11" in job["strategy"]["matrix"]["python"]
    steps = job["steps"]
    step, = (s for s in steps if _WHEEL_HELPER in s.get("run", ""))
    assert step["if"] == "matrix.python == '3.11'" and step["shell"] == "bash"
    assert not step.get("continue-on-error")
    assert not any(s.get("uses", "").startswith(("actions/upload-artifact@", "actions/cache"))
                   for s in steps[steps.index(step) + 1:])
    previous = steps[:steps.index(step)]
    assert any("depreach-cli:local" in s.get("run", "") for s in previous)
    checker, = (s for s in previous if "tests/autofix_image.py unittest" in s.get("run", ""))
    base = checker["env"]["PYTHON_IMAGE"]
    helper = (ROOT / _WHEEL_HELPER).read_text(encoding="utf-8")
    assert f"readonly PYTHON_IMAGE={base}\n" in helper
    assert base.split("@")[1] in _RELEASE_FILE.read_text(encoding="utf-8")
    return step


def test_wheel_image_job_uses_a_separate_pinned_context():
    step = _wheel_image_step()
    assert step["env"]["FIXTURE_VERSION"] == "0.0.1"
    script = step["run"]
    assert script.startswith("set -euo pipefail\n")
    assert 'git archive "$GITHUB_SHA"' in script and 'test "$(git rev-parse --verify HEAD)" = "$GITHUB_SHA"' in script
    assert 'SETUPTOOLS_SCM_PRETEND_VERSION_FOR_DEPREACH="$FIXTURE_VERSION"' in script
    assert 'sha256sum "$work/dist/$wheel"' in script
    assert 'mktemp -d "$RUNNER_TEMP/wheel-image.XXXXXXXX"' in script
    assert script.count(f"bash {_WHEEL_HELPER} ") == 1
    assert script.count("tests/containers/verify-image-export.py") == 1
    assert script.count("docker ") == 1 and "docker image inspect " in script
    assert "upload-artifact" not in script and "|| true" not in script
    script = (ROOT / _WHEEL_HELPER).read_text(encoding="utf-8")
    assert "set -euo pipefail" in script and 'test "$(git rev-parse --verify HEAD)" = "$revision"' in script
    assert not any(token in script for token in ("pip wheel", "git archive", "SETUPTOOLS_SCM", "FIXTURE_VERSION"))
    assert 'cp Dockerfile.release Dockerfile.release.dockerignore "$context/"' in script
    assert 'cp scripts/offline_install.py scripts/release_check.py "$context/scripts/"' in script
    build, smoke = script.split("DOCKER_BUILDKIT=1 docker build --platform linux/amd64 --network=none --pull=false")
    assert build.index("offline_install._verified(") < build.index("docker run")
    assert '--pull=never' in build and 'src=$work/dist,dst=/dist,readonly' in build
    assert '--network=none' in build and 'scripts.offline_bundle --all-parsers' in build
    assert 'json.load(sys.stdin)["manifest_sha256"]' in build
    assert build.index('< "$work/receipt.json"') < build.index('cp -a "$work/kit/portable"')
    assert '--file "$context/Dockerfile.release" --iidfile "$work/image.id"' in smoke
    assert '--build-arg DEPREACH_VERSION="$version" --build-arg DEPREACH_REVISION="$revision"' in smoke
    assert '--build-arg DEPREACH_WHEEL_SHA256="$wheel_sha" --build-arg DEPREACH_MANIFEST_SHA256="$manifest_sha"' in smoke
    assert 'image="$(cat "$work/image.id")"' in smoke
    assert 'DEPREACH_CLI_IMAGE="$image" DEPREACH_CLI_VERSION="$version"' in smoke
    assert 'DEPREACH_CLI_REVISION="$revision" DEPREACH_CLI_WHEEL_SHA256="$wheel_sha"' in smoke
    assert 'tests/test_container.py::test_linux_cli_smoke' in smoke
    assert '--junitxml="$work/smoke.xml"' in smoke
    assert not any(token in script for token in ("docker login", "docker push", "--tag ", "git tag", "|| true"))


@pytest.mark.parametrize("outcome", ["passed", "skipped", "failure", "error", "missing", "other", "duplicate"])
def test_wheel_job_requires_one_completed_smoke(tmp_path, outcome):
    script = (ROOT / _WHEEL_HELPER).read_text(encoding="utf-8")
    guard = script.split('python -I -S - "$work/smoke.xml" <<\'PY\'\n')[1].split("\nPY\n")[0]
    child = f"<{outcome}/>" if outcome in ("skipped", "failure", "error") else ""
    name = "other" if outcome == "other" else "test_linux_cli_smoke"
    count = {"duplicate": 2, "missing": 0}.get(outcome, 1)
    cases = f'<testcase name="{name}">{child}</testcase>' * count
    report = tmp_path / "smoke.xml"
    report.write_text(f"<testsuites><testsuite>{cases}</testsuite></testsuites>", encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", "-S", "-B", "-", str(report)], input=guard.encode(),
                            capture_output=True, timeout=15)
    assert (result.returncode == 0) is (outcome == "passed")


@pytest.mark.parametrize("wrong", [None, "uid", "gid", "version", "revision", "digest"])
def test_installed_wheel_must_match_expected_bytes_and_default_user(monkeypatch, wrong):
    image, version, revision, digest = "sha256:" + "ab" * 32, "0.0.1", "f" * 40, "cd" * 32
    observed = dict(uid=10001, gid=10001, version=version, revision=revision, digest=digest)
    if wrong:
        observed[wrong] = {"uid": 0, "gid": 0, "version": "0.0.2", "revision": "a" * 40, "digest": "e" * 64}[wrong]
    calls = []

    def docker(command, **kwargs):
        assert command[:2] == ["docker", "run"] and "--network=none" in command and "--pull=never" in command
        assert "--user" not in command and "--read-only" in command and kwargs["check"]
        args = command[command.index(image) + 1:]
        calls.append(args)
        if len(calls) == 1:
            assert "read_pin()" in args[-1] and "direct_url.json" in args[-1]
            compile(args[-1], "installed-wheel", "exec")
        elif len(calls) == 3:
            assert kwargs["input"] == (ROOT / "tests/check_parser_kit.py").read_bytes()
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(list(observed.values())).encode())

    monkeypatch.setattr(subprocess, "run", docker)
    if wrong:
        with pytest.raises(AssertionError):
            _check_installed_wheel(image, version, revision, digest)
        assert len(calls) == 1
    else:
        _check_installed_wheel(image, version, revision, digest)
        assert calls[1:] == [["ci", "--help"], ["-I", "-B", "-"]]


def test_wheel_smoke_cannot_skip_without_image(fixture, monkeypatch):
    for key in ("IMAGE", "RELEASE", "PIN", "MANIFEST", "SMOKE_ID"):
        monkeypatch.delenv("DEPREACH_CLI_" + key, raising=False)
    monkeypatch.setenv("DEPREACH_CLI_WHEEL_SHA256", "d" * 64)
    with pytest.raises(pytest.fail.Exception, match="wheel smoke test did not complete"):
        test_linux_cli_smoke(fixture)


def _image_bash():
    bash = Path("C:/Program Files/Git/bin/bash.exe" if sys.platform == "win32" else "/bin/bash")
    if not bash.is_file():
        pytest.skip("Bash is required for the release image helper")
    return [str(bash), "--noprofile", "--norc"]


def test_wheel_image_shell_syntax():
    for source in (_wheel_image_step()["run"], (ROOT / _WHEEL_HELPER).read_text(encoding="utf-8")):
        subprocess.run([*_image_bash(), "-n"], input=source.encode(), check=True, timeout=15)


def _local_smoke_record(version, revision, wheel, image):
    return {
        "schema": "depreach.local-image-smoke.v1", "smoke": "passed", "platform": "linux/amd64",
        "version": version, "revision": revision, "wheel_sha256": wheel,
        "kit_manifest_sha256": hashlib.sha256(b"{}\n").hexdigest(), "image_config_id": image,
    }


@pytest.mark.parametrize("case", [
    "export", "export_existing", "export_race", "export_empty_race", "export_interrupted", "export_empty",
    "export_exact", "export_tail", "export_skipped", "export_uniform", "uniform_receipt",
    "export_failed", "export_bad_wheel", "export_relative", "export_extra", "export_reference",
    "receipt", "existing", "occupied_during_smoke", "empty_receipt", "relative", "failed", "invalid_image",
    "valid", "digest", "uppercase", "short", "wrong_stamp", "zero_sha", "wrong_head", "version", "zero_version",
    "wrong_name", "missing", "extra", "linked", "bad_record", "changed_download", "skipped",
])
def test_prebuilt_wheel_image_caller(tmp_path, case):
    _exercise_wheel_image_caller(tmp_path, case)


def _exercise_wheel_image_caller(tmp_path, case, *, image_id="sha256:" + "ab" * 32):
    from tests import test_release_check as artifacts

    folder = tmp_path / "input wheels"
    folder.mkdir()
    artifacts.wheel(folder, extra={artifacts.PIN: artifacts.STAMP}, tamper=case == "bad_record")
    wheel = folder / artifacts.WHEEL
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    args = [wheel.as_posix(), digest, artifacts.TAG[1:], artifacts.SHA]
    if case in ("digest", "export_bad_wheel"):
        args[1] = "d" * 64
    elif case == "uppercase":
        args[1] = digest.upper()
    elif case == "short":
        args[1] = digest[:-1]
    elif case == "wrong_stamp":
        args[3] = "b" * 40
    elif case == "zero_sha":
        args[3] = "0" * 40
    elif case in ("version", "zero_version"):
        args[2] = "0.0.0" if case == "zero_version" else "01.2.3"
    elif case == "wrong_name":
        args[0] = wheel.rename(folder / "other.whl").as_posix()
    elif case == "linked":
        os.link(wheel, folder / "second.whl")
    elif case == "extra":
        args.append("extra")
    head = "c" * 40 if case == "wrong_head" else args[3]
    if case == "missing":
        args.pop()

    receipt = tmp_path / "private smoke.json"
    if case == "existing":
        receipt.write_bytes(b"keep")
    if case in ("receipt", "uniform_receipt", "existing", "occupied_during_smoke", "empty_receipt", "relative", "failed",
                "invalid_image", "skipped", "changed_download", "bad_record"):
        path = {"empty_receipt": "", "relative": "missing/relative.json"}.get(case, receipt.as_posix())
        args.extend(["--receipt", path])

    transfer = tmp_path / "private export"
    saved = tmp_path / "synthetic bytes"
    export_ok = case in ("export", "export_exact", "export_tail")
    if case.startswith("export"):
        raw = b"synthetic\x00archive\xff\n"
        if case in ("export_exact", "export_tail"):
            block = bytes(range(256)) * 4096
            raw = block if case == "export_exact" else block + raw
        elif case == "export_empty":
            raw = b""
        saved.write_bytes(raw)
        if case == "export_existing":
            transfer.mkdir()
            (transfer / "receipt.json").write_bytes(b"keep")
        args.extend(["--export", "relative" if case == "export_relative" else transfer.as_posix()])
        if case == "export_extra":
            args.extend(["--receipt", receipt.as_posix()])
        elif case == "export_reference":
            args.append("registry.example/other:latest")

    # Real preflight and receipt validation. No daemon, package install or wheel import.
    stub = r"""
RUNNER_TEMP="$(cd "$TEMP_ROOT" && pwd)"
uname() { if [[ $1 == -s ]]; then echo Linux; else echo x86_64; fi; }
id() { echo 1001; }
git() {
  case "$1" in
    rev-parse) echo "$HEAD_PIN" ;;
    diff) return 0 ;;
    *) return 80 ;;
  esac
}
docker() {
  echo "$1" >> "$RUNNER_TEMP/events"
  if [[ $1 == image ]]; then
    test "$#" = 3 && test "$2" = save && test "$3" = "$IMAGE_ID" || return 82
    test ! -e "$TRANSFER"
    if [[ $CASE == export_race || $CASE == export_empty_race ]]; then
      mkdir "$TRANSFER"
      if [[ $CASE == export_race ]]; then printf keep > "$TRANSFER/image.tar"; fi
    fi
    cat "$SAVED"
    if [[ $CASE == export_interrupted ]]; then return 130; fi
  elif [[ $1 == build ]]; then
    echo "$IMAGE_ID" > "$work/image.id"
  elif [[ " $* " == *" --network=none "* ]]; then
    mkdir "$work/kit/portable"
    echo '{}' > "$work/kit/portable/manifest.json"
    printf '{"manifest_sha256":"%s"}\n' "$(sha256sum < "$work/kit/portable/manifest.json" | cut -d' ' -f1)"
  else
    cmp "$input" "$work/dist/$wheel"
    cp "$work/dist/$wheel" "$work/wheels/"
    if [[ $CASE == changed_download ]]; then echo x >> "$work/wheels/$wheel"; fi
  fi
}
python() {
  if [[ $1 == -I ]]; then
    "$INTERPRETER" "$@" | tr -d '\r'
  elif [[ $1 == -B && $2 == -m && $3 == pytest ]]; then
    test "$DEPREACH_CLI_IMAGE" = "$IMAGE_ID"
    test "$DEPREACH_CLI_WHEEL_SHA256" = "$EXPECTED_DIGEST"
    test "$DEPREACH_CLI_KIT_MANIFEST_SHA256" = "$EXPECTED_KIT"
    test ! -v PYTEST_ADDOPTS
    test "$DEPREACH_CLI_REVISION" = "$HEAD_PIN"
    test "$DEPREACH_CLI_VERSION" = 1.2.3
    echo smoke >> "$RUNNER_TEMP/events"
    test ! -e "$RECEIPT_PATH"
    if [[ $CASE == failed || $CASE == export_failed ]]; then return 1; fi
    if [[ $CASE == occupied_during_smoke ]]; then printf keep > "$RECEIPT_PATH"; fi
    child=""
    if [[ $CASE == skipped || $CASE == export_skipped ]]; then child='<skipped/>'; fi
    echo "<testsuite><testcase name='test_linux_cli_smoke'>$child</testcase></testsuite>" > "$work/smoke.xml"
  else
    return 81
  fi
}
"""
    script = (ROOT / _WHEEL_HELPER).read_text(encoding="utf-8")
    env = {"SystemRoot": os.environ["SystemRoot"]} if sys.platform == "win32" else {}
    env.update(PATH="/usr/bin:/bin", INTERPRETER=Path(sys.executable).as_posix(), TEMP_ROOT=tmp_path.as_posix(),
               HEAD_PIN=head, EXPECTED_DIGEST=digest, CASE=case, RECEIPT_PATH=receipt.as_posix(),
               TRANSFER=transfer.as_posix(), SAVED=saved.as_posix(),
               EXPECTED_KIT=hashlib.sha256(b"{}\n").hexdigest(), DEPREACH_CLI_KIT_MANIFEST_SHA256="ab" * 32,
               PYTEST_ADDOPTS="--collect-only",
               IMAGE_ID={"invalid_image": "invalid", "export_uniform": "sha256:" + "f" * 64,
                         "uniform_receipt": "sha256:" + "7" * 64}.get(case, image_id))
    # Stream the helper to avoid the Windows command-line length limit.
    result = subprocess.run([*_image_bash(), "-s", "--", *args], input=(stub + script).encode(),
                            env=env, cwd=ROOT, capture_output=True, timeout=30)
    success = case in ("valid", "receipt") or export_ok
    assert (result.returncode == 0) is success, result.stderr
    assert (b"Verified image " in result.stdout) is success
    assert not list(tmp_path.glob(".depreach-image.*"))
    if export_ok:
        archive, evidence = transfer / "image.tar", transfer / "receipt.json"
        assert set(transfer.iterdir()) == {archive, evidence}
        assert archive.read_bytes() == raw
        expected = {
            "schema": "depreach.local-image-export.v1",
            "smoke": _local_smoke_record(artifacts.TAG[1:], head, digest, env["IMAGE_ID"]),
            "archive": {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        }
        expected_bytes = (json.dumps(expected, sort_keys=True) + "\n").encode()
        assert evidence.read_bytes() == expected_bytes
        assert archive.stat().st_nlink == evidence.stat().st_nlink == 1
        received = _receive(transfer, hashlib.sha256(expected_bytes).hexdigest(), artifacts.TAG[1:], head, digest)
        assert received.returncode == 0 and not received.stderr
        assert received.stdout.splitlines() == [env["IMAGE_ID"].encode()]
        if os.name == "posix":
            assert all(p.stat().st_mode & 0o077 == 0 for p in (transfer, archive, evidence))
    elif case == "export_empty_race":
        assert transfer.is_dir() and not list(transfer.iterdir())
    elif case in ("export_existing", "export_race"):
        existing = transfer / ("image.tar" if case == "export_race" else "receipt.json")
        assert list(transfer.iterdir()) == [existing] and existing.read_bytes() == b"keep"
    else:
        assert not transfer.exists()
    if case == "receipt":
        expected = _local_smoke_record(artifacts.TAG[1:], head, digest, env["IMAGE_ID"])
        assert receipt.read_bytes() == (json.dumps(expected, sort_keys=True) + "\n").encode()
        assert receipt.stat().st_nlink == 1
        if os.name == "posix":
            assert receipt.stat().st_mode & 0o077 == 0
    elif case in ("existing", "occupied_during_smoke"):
        assert receipt.read_bytes() == b"keep"
    else:
        assert not receipt.exists()
    log = tmp_path / "events"
    events = log.read_text().splitlines() if log.exists() else []
    if export_ok or case in ("export_race", "export_empty_race", "export_interrupted", "export_empty"):
        assert events == ["run", "run", "build", "smoke", "image"]
    elif case in ("valid", "receipt", "skipped", "failed", "occupied_during_smoke", "export_skipped", "export_failed"):
        assert events == ["run", "run", "build", "smoke"]
    elif case in ("invalid_image", "export_uniform", "uniform_receipt"):
        assert events == ["run", "run", "build"]
    elif case == "changed_download":
        assert events == ["run"]
    else:
        assert events == []
        if case in ("missing", "extra", "empty_receipt", "export_extra", "export_reference"):
            assert b"Usage: verify-wheel-image.sh" in result.stderr
        elif case in ("export_existing", "export_relative"):
            assert b"Invalid local export destination" in result.stderr
        elif case in ("existing", "relative"):
            assert b"Invalid local smoke receipt destination" in result.stderr
        elif case != "wrong_head":
            assert b"Invalid DepReach release wheel" in result.stderr
    if export_ok:
        return transfer, expected_bytes


@pytest.fixture(scope="module")
def exported_image(tmp_path_factory):
    from tests import test_verify_release_image as images

    _, image_id = images._config_pair(images._config_bytes())
    return _exercise_wheel_image_caller(tmp_path_factory.mktemp("source"), "export", image_id=image_id)


@pytest.mark.parametrize("case", [
    "oci_valid", "oci_export", "oci_after_smoke", "oci_duplicate", "oci_missing",
    "valid", "wrong_approval", "tampered_archive", "tampered_receipt", "flat_input", "missing_approval",
    "wrong_mode", "wrong_kit", "wrong_config", "overlap", "manifest_overlap", "other_pin", "changed_bytes",
])
def test_export_to_gitlab_preview(tmp_path, exported_image, case):
    _exercise_preview(tmp_path, case, exported_image)


@pytest.mark.parametrize("case", [
    "oci_valid", "oci_wrong", "oci_invalid", "oci_app", "oci_checkout", "oci_alias", "oci_relative",
    "oci_missing", "oci_duplicate", "oci_after_smoke",
    "ambient", "empty", "caller_id", "flag", "tag", "head", "dirty",
    "smoke_failure", "inspect_failure", "partial", "wrong_yaml", "existing_ci", "overlap",
    "valid", "other_pin", "index", "changed_bytes", "skipped", "missing", "duplicate",
    "version", "revision", "wheel_sha256", "platform", "schema", "smoke", "kit_manifest_sha256",
    "image_config_id", "extra", "substituted_kit", "missing_kit_label",
])
def test_documented_wheel_to_gitlab_preview(tmp_path, case):
    _exercise_preview(tmp_path, case)


def _exercise_preview(tmp_path, case, exported=None):
    import shutil
    from tests import test_verify_release_image as images

    guide = (ROOT / "docs/CONTAINER.md").read_text(encoding="utf-8")
    section = guide.split("## From a verified wheel image to GitLab\n", 1)[1].split("\n## ", 1)[0]
    command = section.split("```bash\n", 1)[1].split("```", 1)[0].replace("\\\n", " ")
    helper = "tests/containers/preview-gitlab-image.sh"
    names = ["APPROVED_PIN", "RELEASE_VERSION", "RELEASE_SHA", "WHEEL_SHA256",
             "SMOKE_RECEIPT", "MANIFEST_FILE", "APP_ROOT"]
    assert shlex.split(command) == ["bash", helper, *("$" + name for name in names)]
    alternate = section.split("```bash\n")[2].split("```", 1)[0].replace("\\\n", " ")
    assert shlex.split(alternate) == [
        "bash", helper, *("$" + name for name in names[:4]), "--from-export",
        "$EXPORT_DIR", "$RECEIPT_SHA256", "$MANIFEST_FILE", "$APP_ROOT",
    ]
    for i, original in enumerate((command, alternate), start=3):
        example = section.split("```bash\n")[i].split("```", 1)[0].replace("\\\n", " ")
        assert shlex.split(example) == shlex.split(original) + ["--oci-config", "$CONFIG_FILE"]
    script = (ROOT / helper).read_text(encoding="utf-8")
    subprocess.run([*_image_bash(), "-n"], input=script.encode(), check=True, timeout=15)

    app = tmp_path / "application checkout"
    app.mkdir()
    if case == "existing_ci":
        (app / ".gitlab-ci.yml").write_bytes(b"existing-job: {script: echo private-sentinel}\n")
    config = tmp_path / "private config.json"
    if case == "oci_app":
        config = app / config.name
    if case.startswith("oci_"):
        content = images._config_bytes(architecture="arm64") if case == "oci_invalid" else images._config_bytes()
        config.write_bytes(content)
    before = _snapshot(app)
    manifest = tmp_path / "private manifest.json"
    record = images.record.__wrapped__()
    data = images._manifest()
    if exported:
        source, expected = exported
        transfer = shutil.copytree(source, tmp_path / "verified export")
        approval = hashlib.sha256(expected).hexdigest()
        local = json.loads(expected)["smoke"]
        record["Id"] = data["config"]["digest"] = local["image_config_id"]
        record["Config"]["Labels"]["org.opencontainers.image.revision"] = local["revision"]
        if case == "tampered_archive":
            (transfer / "image.tar").write_bytes(b"substitution")
        elif case == "tampered_receipt":
            (transfer / "receipt.json").write_bytes(expected + b"\n")
        elif case == "wrong_config":
            record["Id"] = images._ID
        original_transfer = _snapshot(transfer)
    else:
        local = _local_smoke_record(images._VERSION, images._REVISION, "ef" * 32, images._ID)
    if case.startswith("oci_"):
        encoded, config_id = images._config_pair(content)
        data = json.loads(encoded)
        if exported:
            assert local["image_config_id"] == config_id
        else:
            local["image_config_id"] = record["Id"] = config_id
        if case == "oci_wrong":
            config.write_bytes(content[:-1] + b" ")
    revision, wheel, image = local["revision"], local["wheel_sha256"], local["image_config_id"]
    if case == "index":
        child = json.dumps(data).encode()
        descriptor = dict(mediaType=data["mediaType"], size=len(child), digest=images._pin(child).split("@")[1],
                          platform={"os": "linux", "architecture": "amd64"})
        data = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [descriptor]}
    raw = json.dumps(data, indent=2).encode() + b"\n"
    manifest.write_bytes(raw + (b"\n" if case == "changed_bytes" else b""))
    # Even an internally consistent inspection and index digest cannot attest a platform manifest.
    pin = images._pin(raw)
    record["RepoDigests"] = [pin]
    approved = pin.replace("/team/", "/other/") if case == "other_pin" else pin

    receipt = tmp_path / "private smoke.json"
    # A valid flat receipt is available even when export verification must fail.
    if case != "missing_kit_label":
        record["Config"]["Labels"][_KIT_LABEL] = local["kit_manifest_sha256"]
    if case == "substituted_kit":
        local["kit_manifest_sha256"] = "df" * 32
    elif case == "wrong_kit":
        record["Config"]["Labels"][_KIT_LABEL] = "df" * 32
    invalid = case in local or case in ("missing", "duplicate", "extra")
    if case in local or case == "extra":
        local[case] = {"revision": "be" * 20, "version": "1.2.4", "wheel_sha256": "ab" * 32,
                       "smoke": "skipped", "platform": "linux/arm64"}.get(case, "private-sentinel")
    if case != "missing":
        payload = json.dumps(local)
        if case == "duplicate":
            payload = '{"smoke":"passed",' + payload[1:]
        receipt.write_text(payload, encoding="utf-8")

    # Keep Docker off PATH. Substitute the host checks and smoke, but run the
    # actual receipt reader, JUnit gate, manifest verifier, init and YAML check.
    stub = r"""
uname() { if [[ $1 == -s ]]; then echo Linux; else echo x86_64; fi; }
id() { echo 1001; }
git() {
  case "$1" in
    rev-parse) echo "$HEAD_PIN" ;;
    diff) test "$CASE" != dirty ;;
    *) return 80 ;;
  esac
}
mktemp() { test "$1" = -d && echo "$SCRATCH"; }
rm() { test "$*" = "-f -- $SCRATCH/smoke.xml"; }
rmdir() { test "$*" = "-- $SCRATCH"; }
docker() {
  echo inspect >> "$SCRATCH/events"
  test "$#" = 3 && test "$*" = "image inspect $EXPECTED_PIN" || return 80
  printf '%s\n' "$INSPECTION"
  if [[ $CASE == inspect_failure ]]; then return 1; fi
}
python() {
  case "$1 $2 $3" in
    "-B -m pytest")
      [[ ! -v DEPREACH_CLI_IMAGE && ! -v PYTEST_ADDOPTS ]] || return 81
      test "$DEPREACH_CLI_RELEASE" = 1 || return 81
      test "$DEPREACH_CLI_PIN" = "$EXPECTED_PIN" || return 81
      test "$DEPREACH_CLI_VERSION" = "$EXPECTED_VERSION" || return 81
      test "$DEPREACH_CLI_REVISION" = "$EXPECTED_SHA" || return 81
      test "$DEPREACH_CLI_WHEEL_SHA256" = "$EXPECTED_WHEEL" || return 81
      test "$DEPREACH_CLI_KIT_MANIFEST_SHA256" = "$EXPECTED_KIT" || return 81
      test "$DEPREACH_CLI_SMOKE_ID" = "$EXPECTED_ID" || return 81
      test "$DEPREACH_CLI_MANIFEST" = "$EXPECTED_MANIFEST" || return 81
      if [[ $CASE == oci_* ]]; then
        test "$DEPREACH_CLI_OCI_CONFIG" = "$EXPECTED_CONFIG" || return 81
      else
        test ! -v DEPREACH_CLI_OCI_CONFIG || return 81
      fi
      test "$8" = "--junitxml=$SCRATCH/smoke.xml" || return 81
      test "$9" = tests/test_container.py::test_linux_cli_smoke || return 81
      echo smoke >> "$SCRATCH/events"
      if [[ $CASE == oci_after_smoke ]]; then printf 'changed' > "$SCRATCH/private config.json"; fi
      echo 'private-sentinel'
      echo "<testsuite><testcase name='test_linux_cli_smoke'>$CHILD</testcase></testsuite>" > "$SCRATCH/smoke.xml"
      if [[ $CASE == smoke_failure ]]; then return 1; fi
      ;;
    "-I -S -"|"-I -B -c") "$INTERPRETER" "$@" ;;
    "-I -B -"|"-B -c "*)
      result="$("$INTERPRETER" "$@")" || {
        code=$?
        if [[ $1 == -B ]]; then echo verify >> "$SCRATCH/events"; fi
        return "$code"
      }
      if [[ $1 == -B ]]; then echo verify >> "$SCRATCH/events"; fi
      printf '%s\n' "${result%$'\r'}"
      ;;
    "-B -m depreach")
      echo preview >> "$SCRATCH/events"
      test "$#" = 10 && test "$4" = init && test "$5" = "$EXPECTED_ROOT" || return 81
      test "$6 $7 $8 $9 ${10}" = "--platform gitlab --sca --image $EXPECTED_PIN" || return 81
      if [[ $CASE == partial ]]; then echo private-sentinel; return 4; fi
      if [[ $CASE == wrong_yaml ]]; then echo 'depreach-sca: {image: {name: private-sentinel}}'; return 0; fi
      "$INTERPRETER" "$@"
      ;;
    *) return 81 ;;
  esac
}
"""
    args = [approved, images._VERSION, revision, wheel, receipt.as_posix(),
            manifest.as_posix(), app.as_posix()]
    env = {"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" else {}
    env.update(PATH="", INTERPRETER=Path(sys.executable).as_posix(), SCRATCH=tmp_path.as_posix(), CASE=case,
               EXPECTED_PIN=approved, EXPECTED_VERSION=images._VERSION, EXPECTED_SHA=revision,
               EXPECTED_WHEEL=args[3], EXPECTED_MANIFEST=args[5], EXPECTED_ROOT=args[6], EXPECTED_ID=image,
               EXPECTED_KIT=local["kit_manifest_sha256"], DEPREACH_CLI_KIT_MANIFEST_SHA256="be" * 32,
               INSPECTION=json.dumps([record]), HEAD_PIN="ab" * 20 if case == "head" else revision,
               CHILD="<skipped/>" if case == "skipped" else "", PYTEST_ADDOPTS="--collect-only",
               DEPREACH_CLI_IMAGE="stale", DEPREACH_CLI_SMOKE_ID="stale", DEPREACH_CLI_PIN="stale",
               EXPECTED_CONFIG=config.as_posix(), DEPREACH_CLI_OCI_CONFIG="stale",
               APPROVED_PIN="stale", SMOKE_ID="stale", APP_ROOT="stale")
    if exported:
        env.update(SMOKE_RECEIPT=receipt.as_posix(), RECEIPT_SHA256=approval, EXPORT_DIR=transfer.as_posix())
        args[4:5] = ["--from-export", transfer.as_posix(), approval]
        if case == "wrong_approval":
            args[6] = "bc" * 32
        elif case == "missing_approval":
            args.pop(6)
        elif case == "flat_input":
            args[5] = receipt.as_posix()
        elif case == "wrong_mode":
            args[4] = "--unknown"
        elif case == "manifest_overlap":
            args[7] = (transfer / "image.tar").as_posix()
    if case.startswith("oci_"):
        path = {"oci_alias": manifest.as_posix(), "oci_relative": config.name,
                "oci_checkout": (ROOT / "pyproject.toml").as_posix()}.get(case, config.as_posix())
        if case == "oci_export":
            path = (transfer / "image.tar").as_posix()
        args.extend(["--oci-config", path])
        if case == "oci_missing":
            args.pop()
        elif case == "oci_duplicate":
            args.extend(["--oci-config", path])
    if case == "ambient":
        env.update(zip(names, args))
        args.clear()
    elif case == "empty":
        args[0] = ""
    elif case == "caller_id":
        args.append(images._ID)
    elif case == "flag":
        args[-1] = "--write"
    elif case == "tag":
        args[0] = "registry.example/team/scanner:latest"
    elif case == "overlap":
        args[-1] = tmp_path.as_posix()
    result = subprocess.run([*_image_bash(), "-s", "--", *args], input=(stub + script).encode(),
                            cwd=ROOT, env=env, capture_output=True, timeout=45)
    log = tmp_path / "events"
    events = log.read_text().splitlines() if log.exists() else []
    assert _snapshot(app) == before and not any(p.is_dir() for p in app.iterdir())
    assert manifest.read_bytes() == raw + (b"\n" if case == "changed_bytes" else b"")
    assert b"private-sentinel" not in result.stdout + result.stderr
    if exported:
        assert _snapshot(transfer) == original_transfer
    if case not in ("valid", "oci_valid", "existing_ci"):
        assert result.returncode != 0 and not result.stdout
    if case in ("ambient", "empty", "caller_id", "missing_approval", "wrong_mode", "oci_missing", "oci_duplicate"):
        assert result.returncode == 2 and not events
    elif case in ("flag", "tag", "head", "dirty", "overlap", "manifest_overlap",
                  "oci_app", "oci_alias", "oci_checkout", "oci_export", "oci_relative"):
        assert not events
    elif case in ("wrong_approval", "flat_input", "tampered_receipt", "tampered_archive"):
        assert not events and b"Invalid image export" in result.stderr
    elif invalid:
        assert not events
        assert b"Invalid local smoke receipt" in result.stderr
    elif case in ("valid", "oci_valid", "existing_ci"):
        import yaml

        assert result.returncode == 0 and not result.stderr, result.stderr
        assert events == ["smoke", "inspect", "verify", "preview"]
        assert yaml.safe_load(result.stdout)["depreach-sca"]["image"]["name"] == pin
    elif case in ("skipped", "smoke_failure"):
        assert events == ["smoke"]
    elif case in ("partial", "wrong_yaml"):
        assert events == ["smoke", "inspect", "verify", "preview"]
    elif case == "inspect_failure":
        assert events == ["smoke", "inspect", "verify"]
    else:
        assert result.returncode == 4 and not result.stdout and events == ["smoke", "inspect", "verify"]


@pytest.mark.parametrize("post_pull", [False, True])
@pytest.mark.parametrize("case", ["match", "replacement", "missing_label", "missing_kit", "missing_wheel", "uppercase"])
def test_wheel_smoke_checks_kit_before_any_container(tmp_path, monkeypatch, post_pull, case):
    from tests import test_verify_release_image as images

    record = images.record.__wrapped__()
    _, env, calls = images.smoke.__wrapped__(record, monkeypatch)
    if post_pull:
        images._post_pull(tmp_path, record, env)
    else:
        env.pop("DEPREACH_CLI_RELEASE")
        env.pop("DEPREACH_CLI_PIN")
        env["DEPREACH_CLI_IMAGE"] = images._ID
    kit = "ab" * 32
    if case != "missing_label":
        record["Config"]["Labels"][_KIT_LABEL] = kit
    if case != "missing_kit":
        env["DEPREACH_CLI_KIT_MANIFEST_SHA256"] = {
            "replacement": "df" * 32, "uppercase": kit.upper(),
        }.get(case, kit)
    if case != "missing_wheel":
        env["DEPREACH_CLI_WHEEL_SHA256"] = "ef" * 32

    pin = env.get("DEPREACH_CLI_PIN")
    args = (pin, images._VERSION, images._REVISION,
            env.get("DEPREACH_CLI_MANIFEST"), env.get("DEPREACH_CLI_SMOKE_ID"))
    if case == "match":
        assert _inspect_smoke_image(*args) == record
    else:
        with pytest.raises(ValueError, match="kit"):
            _inspect_smoke_image(*args)
    assert calls == [["docker", "image", "inspect", pin or images._ID]]


@pytest.mark.parametrize("observed", [b"sho", b"longer"])
def test_export_requires_exact_stream_length_even_with_stable_metadata(tmp_path, monkeypatch, observed):
    import io

    script = (ROOT / _WHEEL_HELPER).read_text(encoding="utf-8")
    writer = script.rsplit("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    target, archive = tmp_path / "transfer", tmp_path / "image.tar"
    archive.write_bytes(b"data")
    original = Path.open
    reads = []

    class Stream(io.BytesIO):
        def read(self, size=-1):
            reads.append(size)
            return super().read(size)

    def simulate(path, *args, **kwargs):
        return Stream(observed) if path == archive else original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", simulate)
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setattr(sys, "argv", ["-", str(target), "1.2.3", "ab" * 20, "cd" * 32,
                                     "ef" * 32, "sha256:" + "12" * 32, str(archive)])
    with pytest.raises(SystemExit, match="Cannot create local image export"):
        exec(compile(writer, _WHEEL_HELPER, "exec"), {})
    assert reads and all(0 < size <= 1024 * 1024 for size in reads)
    assert not target.exists()


_RECEIVER = ROOT / "tests/containers/verify-image-export.py"


def _receive(folder, *args):
    return subprocess.run([sys.executable, "-I", "-S", "-B", str(_RECEIVER), str(folder), *args],
                          cwd=folder.parent, capture_output=True, timeout=15)


@pytest.mark.parametrize("change", [
    "valid", "same_size", "truncated", "swapped", "rewritten", "approval", "version", "revision", "wheel",
    "missing_arg", "bad_version", "bad_revision", "bad_wheel", "uniform_id",
    "extra_arg", "extra_file", "missing", "archive_directory", "linked_receipt", "linked_archive", "symlink",
    "schema", "unexpected", "smoke_extra", "wrong_platform", "skipped", "kit", "image", "archive_extra",
    "size_bool", "size_float", "empty", "wrong_digest", "duplicate", "oversize", "utf8", "trailing", "nan",
])
def test_receive_image_export(tmp_path, change):
    folder = tmp_path / "private-sentinel"
    folder.mkdir()
    receipt, archive = folder / "receipt.json", folder / "image.tar"
    raw = b"" if change == "empty" else b"x"
    version, revision, wheel, image = "1.2.3", "ab" * 20, "cd" * 32, "sha256:" + "ef" * 32
    if change == "bad_version":
        version = "01.2.3"
    elif change == "bad_revision":
        revision = "0" * 40
    elif change == "bad_wheel":
        wheel = wheel.upper()
    smoke = _local_smoke_record(version, revision, wheel, image)
    details = {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    record = {"schema": "depreach.local-image-export.v1", "smoke": smoke, "archive": details}
    if change == "schema":
        record["schema"] = "depreach.local-image-export.v2"
    elif change == "unexpected":
        record["path"] = "private-sentinel"
    elif change == "smoke_extra":
        smoke["approved"] = True
    elif change == "wrong_platform":
        smoke["platform"] = "linux/arm64"
    elif change == "skipped":
        smoke["smoke"] = "skipped"
    elif change == "kit":
        smoke["kit_manifest_sha256"] = "AB" * 32
    elif change == "image":
        smoke["image_config_id"] = "private-sentinel"
    elif change == "uniform_id":
        smoke["image_config_id"] = "sha256:" + "7" * 64
    elif change == "archive_extra":
        details["filename"] = "private-sentinel"
    elif change == "wrong_digest":
        details["sha256"] = "ab" * 32
    elif change in ("size_bool", "size_float", "nan"):
        details["size"] = {"size_bool": True, "size_float": 1.0, "nan": float("nan")}[change]
    payload = json.dumps(record).encode()
    if change == "duplicate":
        payload = payload.replace(b'"size": 1', b'"size": 1, "size": 1')
    elif change == "oversize":
        payload += b" " * 4096
    elif change == "utf8":
        payload += b"\xff"
    elif change == "trailing":
        payload += b"{}"
    # Malformed inputs have matching approvals so the parser itself must reject them.
    approval = hashlib.sha256(payload).hexdigest()
    if change == "swapped":
        payload = payload.replace(image.encode(), b"sha256:" + b"12" * 32)
    elif change == "rewritten":
        payload += b"\n"
    receipt.write_bytes(payload)
    archive.write_bytes({"same_size": b"y", "truncated": b""}.get(change, raw))
    if change == "extra_file":
        (folder / "extra").touch()
    elif change == "missing":
        receipt.unlink()
    elif change == "archive_directory":
        archive.unlink()
        archive.mkdir()
    elif change in ("linked_receipt", "linked_archive"):
        os.link(receipt if change == "linked_receipt" else archive, tmp_path / "alias")
    elif change == "symlink":
        real = archive.rename(tmp_path / "real")
        try:
            archive.symlink_to(real)
        except OSError:
            if os.name == "nt":
                pytest.skip("Creating symlinks requires Windows privileges")
            raise
    args = [approval, version, revision, wheel]
    if change in ("approval", "version", "revision", "wheel"):
        index = ("approval", "version", "revision", "wheel").index(change)
        args[index] = ("12" * 32, "1.2.4", "34" * 20, "56" * 32)[index]
    elif change == "extra_arg":
        args.append("private-sentinel")
    elif change == "missing_arg":
        args.pop(0)
    before = _snapshot(folder)
    result = _receive(folder, *args)
    assert _snapshot(folder) == before
    if change == "valid":
        assert result.returncode == 0 and not result.stderr and result.stdout.splitlines() == [image.encode()]
    else:
        assert result.returncode == 4 and not result.stdout
        assert result.stderr.splitlines() == [b"Invalid DepReach image transfer."]


@pytest.mark.parametrize("name", ["receipt.json", "image.tar"])
def test_receive_image_export_rechecks_both_files_after_streaming(tmp_path, monkeypatch, name):
    import runpy

    folder = tmp_path / "transfer"
    folder.mkdir()
    raw = b"opaque"
    (folder / "image.tar").write_bytes(raw)
    smoke = _local_smoke_record("1.2.3", "ab" * 20, "cd" * 32, "sha256:" + "ef" * 32)
    payload = json.dumps({"schema": "depreach.local-image-export.v1", "smoke": smoke,
                          "archive": {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}}).encode()
    (folder / "receipt.json").write_bytes(payload)
    verify = runpy.run_path(str(_RECEIVER))["verify"]
    read = verify.__globals__["_verify_file"]
    replacement = tmp_path / "same bytes"
    replacement.write_bytes((folder / name).read_bytes())

    def swap(path, *args, **kwargs):
        data = read(path, *args, **kwargs)
        if path.name == "image.tar":
            replacement.replace(folder / name)
        return data

    monkeypatch.setitem(verify.__globals__, "_verify_file", swap)
    with pytest.raises(ValueError):
        verify(str(folder), hashlib.sha256(payload).hexdigest(),
               smoke["version"], smoke["revision"], smoke["wheel_sha256"])
    assert not replacement.exists()


def test_preview_reads_export_once_without_staging_evidence(tmp_path, exported_image):
    from tests import test_verify_release_image as images

    folder, expected = exported_image
    smoke = json.loads(expected)["smoke"]
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(b"{}")
    app = tmp_path / "app"
    app.mkdir()
    script = (ROOT / "tests/containers/preview-gitlab-image.sh").read_text(encoding="utf-8")
    reader = script.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    # Audit the actual evidence reader in an isolated child, before the smoke starts.
    audit = """
import os, sys
from pathlib import Path
opened = []
writes = []
def observe(event, args):
    if event == "open" and isinstance(args[0], str):
        if Path(args[0]).parent == Path(sys.argv[6]):
            opened.append(Path(args[0]).name)
        if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
            writes.append(True)
sys.addaudithook(observe)
"""
    check = '\nassert opened == ["receipt.json", "image.tar"] and not writes\n'
    args = [images._PIN, smoke["version"], smoke["revision"], smoke["wheel_sha256"],
            "--from-export", str(folder), hashlib.sha256(expected).hexdigest(), str(manifest), str(app), ""]
    result = subprocess.run([sys.executable, "-I", "-B", "-", *args], input=(audit + reader + check).encode(),
                            cwd=ROOT, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert result.stdout.decode().split() == [smoke["image_config_id"], smoke["kit_manifest_sha256"]]


@pytest.mark.parametrize("failure,last", [
    ("", "done"), ("export", "export"), ("receipt", "verify"), ("archive", "verify"),
    ("hash_failure", "export"), ("receiver_failure", "verify"), ("invalid_id", "verify"),
    ("wrong_image", "inspect"), ("missing_image", "inspect"),
])
def test_wheel_image_job_verifies_the_same_local_export(tmp_path, failure, last):
    step = _wheel_image_step()
    revision = "ab" * 20
    image = "sha256:" + "cd" * 32
    wheel = hashlib.sha256(b"wheel").hexdigest()
    raw = b"opaque"
    record = {
        "schema": "depreach.local-image-export.v1",
        "smoke": _local_smoke_record("0.0.1", revision, wheel, image),
        "archive": {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
    }
    receipt = json.dumps(record).encode()
    scratch = tmp_path / "runner temp"
    scratch.mkdir()
    (scratch / "fixture.json").write_bytes(receipt)

    # Replay the Ubuntu step with fake build tools and daemon. Keep the actual
    # digest commands, receiver and image identity comparison.
    stub = r"""
GITHUB_WORKSPACE="$PWD"
RUNNER_TEMP="$(cd "$TEMP_ROOT" && pwd)"
uname() { echo x86_64; }
id() { echo 1001; }
git() {
  case "$1" in
    rev-parse) echo "$GITHUB_SHA" ;;
    archive) test "$2" = "$GITHUB_SHA" ;;
    *) return 80 ;;
  esac
}
tar() { mkdir "$4/scripts"; }
bash() {
  echo export >> "$RUNNER_TEMP/events"
  test "$#" = 7 && test "$1" = tests/containers/verify-wheel-image.sh || return 81
  test "$2" = "$work/dist/depreach-0.0.1-py3-none-any.whl" && test "$3" = "$WHEEL_PIN" || return 81
  test "$4" = 0.0.1 && test "$5" = "$GITHUB_SHA" && test "$6" = --export || return 81
  [[ $work == "$RUNNER_TEMP"/wheel-image.* ]] || return 81
  test "$7" = "$work/image-export" && test ! -e "$7" || return 81
  mkdir "$7"
  cp "$RUNNER_TEMP/fixture.json" "$7/receipt.json"
  printf opaque > "$7/image.tar"
  if [[ $FAILURE == export ]]; then return 82; fi
}
sha256sum() {
  command sha256sum "$@" || return 86
  if [[ $FAILURE == hash_failure && $1 == "$work/image-export/receipt.json" ]]; then return 87; fi
}
python() {
  if [[ $1 == -m && $2 == pip && $3 == wheel ]]; then
    printf wheel > "$work/dist/depreach-0.0.1-py3-none-any.whl"
    return
  fi
  echo verify >> "$RUNNER_TEMP/events"
  test "$#" = 9 && test "$1 $2 $3 $4" = "-I -S -B tests/containers/verify-image-export.py" || return 83
  test "$5" = "$work/image-export" && test "$6" = "$RECEIPT_PIN" || return 83
  test "$7" = 0.0.1 && test "$8" = "$GITHUB_SHA" && test "$9" = "$WHEEL_PIN" || return 83
  case "$FAILURE" in
    receipt) echo >> "$5/receipt.json" ;;
    archive) printf broken > "$5/image.tar" ;;
    receiver_failure) echo "$IMAGE_PIN"; return 88 ;;
    invalid_id) echo "sha256:abcd"; return 0 ;;
  esac
  "$INTERPRETER" "$@" | tr -d '\r'
}
docker() {
  echo inspect >> "$RUNNER_TEMP/events"
  test "$#" = 5 && test "$*" = "image inspect --format {{.Id}} $IMAGE_PIN" || return 84
  if [[ $FAILURE == wrong_image ]]; then echo "$OTHER_ID"; else echo "$IMAGE_PIN"; fi
  if [[ $FAILURE == missing_image ]]; then return 85; fi
}
"""
    env = {"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" else {}
    env.update(step["env"], PATH="/usr/bin:/bin", INTERPRETER=Path(sys.executable).as_posix(), FAILURE=failure,
               TEMP_ROOT=scratch.as_posix(), WHEEL_PIN=wheel, GITHUB_SHA=revision, IMAGE_PIN=image,
               OTHER_ID="sha256:" + "ef" * 32, RECEIPT_PIN=hashlib.sha256(receipt).hexdigest())
    script = stub + step["run"] + '\necho done >> "$RUNNER_TEMP/events"\n'
    result = subprocess.run([*_image_bash(), "-s"], cwd=ROOT, env=env, input=script.encode(),
                            capture_output=True, timeout=30)
    assert (result.returncode == 0) is (not failure), result.stderr
    events = ["export", "verify", "inspect", "done"]
    assert (scratch / "events").read_text().splitlines() == events[:events.index(last) + 1]
    # A plausible digest, ID or complete transfer cannot mask a producer failure.
    statuses = {"export": 82, "hash_failure": 87, "missing_image": 85, "receiver_failure": 88}
    if failure in statuses:
        assert result.returncode == statuses[failure]
    if failure in ("receipt", "archive"):
        assert result.returncode == 4 and b"Invalid DepReach image transfer." in result.stderr


@pytest.mark.parametrize("flavor,directory,allowed", [
    ("windows", r"C:\private/transfer", True),
    ("windows", r"C:/private/console.txt", True),
    ("windows", r"\\example.invalid\share\transfer", False),
    ("windows", r"/\example.invalid/share/transfer", False),
    ("windows", r"\/example.invalid\share\transfer", False),
    ("windows", r"/\?/C:/transfer", False),
    ("windows", r"\/./C:/transfer", False),
    ("windows", r"//?/UNC/example.invalid/share/transfer", False),
    ("windows", r"C:/private/PrN.log", False),
    ("windows", r"C:/private/LPT9/transfer", False),
    ("posix", "/private/transfer", True),
    ("posix", "///private//./transfer", True),
    ("posix", "//private/transfer", False),
    ("posix", "/private/cOn.txt", False),
    ("posix", "/private/nul", False),
    ("posix", "/private/AUX.db/transfer", False),
    ("posix", "/private/com0.bin", False),
    ("posix", "/private/COM10", True),
    ("posix", "/private/../transfer", False),
    ("posix", "/private/name.", False),
])
def test_export_receiver_matches_path_policy_before_io(monkeypatch, flavor, directory, allowed):
    from pathlib import PurePosixPath, PureWindowsPath
    import runpy
    from types import SimpleNamespace
    from scripts import offline_install

    kind = PureWindowsPath if flavor == "windows" else PurePosixPath
    path = kind(directory)
    # The producer and preview use this shared policy. No real path is resolved.
    if allowed:
        offline_install._safe_path(path)
    else:
        with pytest.raises(offline_install._Rejected):
            offline_install._safe_path(path)

    # Stop at the first possible stat. Even a regression cannot touch a network path.
    calls = []

    def stop(location, *args, **kwargs):
        calls.append(location)
        raise ValueError

    class Probe(kind):
        stat = lstat = open = stop

    verify = runpy.run_path(str(_RECEIVER))["verify"]
    monkeypatch.setitem(verify.__globals__, "Path", Probe)
    monkeypatch.setitem(verify.__globals__, "os", SimpleNamespace(stat=stop, lstat=stop, open=stop, scandir=stop))
    with pytest.raises(ValueError):
        verify(directory, "ab" * 32, "1.2.3", "cd" * 20, "ef" * 32)
    assert calls == ([kind(path.anchor)] if allowed else [])


@pytest.mark.parametrize("change", ["valid", "wrong_bytes", "missing_manifest", "empty_config"])
def test_preview_oci_smoke_validates_before_container_runs(tmp_path, monkeypatch, change):
    from tests import test_verify_release_image as images

    record = images.record.__wrapped__()
    _, env, calls = images.smoke.__wrapped__(record, monkeypatch)
    args, manifest, config = images._oci_args(tmp_path, record)
    env["DEPREACH_CLI_OCI_CONFIG"] = str(config)
    if change == "wrong_bytes":
        config.write_bytes(b"{}")
    elif change == "missing_manifest":
        manifest = None
    elif change == "empty_config":
        env["DEPREACH_CLI_OCI_CONFIG"] = ""

    inputs = (args[1], images._VERSION, images._REVISION, manifest, record["Id"])
    if change == "valid":
        assert _inspect_smoke_image(*inputs) == record
        assert calls == [["docker", "image", "inspect", args[1]]]
    else:
        with pytest.raises((ValueError, pytest.fail.Exception)):
            _inspect_smoke_image(*inputs)
        assert not calls
