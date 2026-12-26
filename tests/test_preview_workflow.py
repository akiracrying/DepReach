"""Guard the installation checks and separate preview artifacts from tagged releases."""
from pathlib import Path
import platform
import subprocess
import sys

import pytest
import yaml


_ROOT = Path(__file__).resolve().parents[1]
_JOBS = yaml.safe_load((_ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8"))["jobs"]
_PREVIEW = _JOBS["windows_preview"]
_LINUX = _JOBS["linux_preview"]
_DIST = _JOBS["distribution"]


def test_offline_preview_uses_and_exercises_every_optional_grammar():
    from scripts.offline_install import PARSER_EXTRAS

    stage, = (s["run"] for s in _DIST["steps"] if "scripts.offline_bundle" in s.get("run", ""))
    assert f'"$wheel[{",".join(PARSER_EXTRAS)}]"' in stage
    assert stage.count("scripts.offline_bundle --all-parsers") == 2
    smoke = ' -I "$GITHUB_WORKSPACE/tests/check_parser_kit.py"'
    check, = (s["run"] for s in _DIST["steps"] if s.get("id") == "offline-check")
    assert '"$DEPREACH_PYTHON"' + smoke in check
    verify = _LINUX["steps"][-1]["run"]
    assert '"$scanner"' + smoke in verify and "depreach capabilities --calls" in verify


def test_preview_is_explicitly_limited_to_trusted_test_pushes_and_has_no_publish_job():
    gate = _PREVIEW["if"]
    assert _PREVIEW["runs-on"] == "windows-latest" and _PREVIEW["needs"] == "distribution"
    assert _PREVIEW["permissions"] == {"contents": "read"}
    build, upload = _DIST["steps"][-2:]
    assert build["if"] == gate and build["id"] == "package-preview"
    assert gate.startswith("github.event_name == 'push' && github.repository == 'akiracrying/DepReach' && (")
    assert "github.ref_name == github.event.repository.default_branch" in gate
    assert "startsWith(github.ref_name, 'codex/ci-')" in gate
    assert build["working-directory"] == "${{ runner.temp }}"
    code = build["run"]
    assert code.index("scripts.preview_bundle") < code.index("scripts/check_preview.py") < code.index("GITHUB_OUTPUT")
    assert 'dist/*.whl' in code and 'npm-preview/*.tgz' in code
    assert "sha256sum --strict -c SHA256SUMS" in code and "GITHUB_STEP_SUMMARY" in code
    assert upload["id"] == "save-preview" and upload["if"] == "steps.package-preview.outputs.sha256 != ''"
    assert upload["uses"] == "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"
    assert upload["with"] == {
        "name": "depreach-preview-${{ github.sha }}-${{ github.run_attempt }}",
        "path": "${{ runner.temp }}/preview", "if-no-files-found": "error", "retention-days": 7,
    }
    assert _DIST["outputs"]["preview-id"] == "${{ steps.save-preview.outputs.artifact-id }}"
    assert _DIST["outputs"]["preview-checksums"] == "${{ steps.package-preview.outputs.sha256 }}"
    for term in ("secrets.", "npm publish", "twine upload", "id-token", "packages: write"):
        assert term not in str([build, upload, _PREVIEW])


def test_windows_requires_the_exact_download_and_verifies_it_before_installation():
    checkout, python, node, guard, download, run = _PREVIEW["steps"]
    assert checkout["with"]["persist-credentials"] is False
    assert python["with"]["python-version"] == "3.11" and node["with"]["node-version"] == "22"
    assert guard["env"]["PREVIEW_ID"] == download["with"]["artifact-ids"] == "${{ needs.distribution.outputs.preview-id }}"
    assert guard["env"]["CHECKSUM"] == run["env"]["CHECKSUM"] == "${{ needs.distribution.outputs.preview-checksums }}"
    assert download["with"]["merge-multiple"] == "true" and download["with"]["path"] == "${{ runner.temp }}/preview"
    assert download["uses"] == "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131"
    assert run["working-directory"] == "${{ runner.temp }}" and run["shell"] == "pwsh"
    assert "-Commit $env:GITHUB_SHA -Checksum $env:CHECKSUM" in run["run"]
    script = (_ROOT / "tests/windows_preview.ps1").read_text(encoding="utf-8")
    assert script.index("-I -S $verifier") < script.index("-m venv") < script.index("npm.cmd install")
    assert "--only-binary=:all:" in script and "npm.cmd install --offline --ignore-scripts" in script
    assert "python report/findings.json" in script and "node report/findings.json" in script
    assert "Join-Path $PSScriptRoot 'test_preview_autopilot.py'" in script
    assert script.index("npm.cmd install") < script.index("& $interpreter -I $autopilot $Commit")
    check = '"$DEPREACH_PYTHON" -I "$GITHUB_WORKSPACE/tests/test_preview_autopilot.py" "$GITHUB_SHA"'
    consumer, = [step["run"] for step in _DIST["steps"] if check in step.get("run", "")]
    assert consumer.index("npm install --offline --ignore-scripts") < consumer.index(check)
    assert "depreach-preview-" not in (_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")


def test_linux_archive_is_separate_and_only_the_checked_zip_can_reach_a_clean_runner():
    check, = [s for s in _DIST["steps"] if s.get("id") == "offline-check"]
    upload, = [s for s in _DIST["steps"] if s.get("id") == "save-linux"]
    assert _DIST["steps"].index(check) < _DIST["steps"].index(upload)
    assert check["working-directory"] == "${{ runner.temp }}"
    export = check["run"].index('echo "sha256=$archive" >> "$GITHUB_OUTPUT"')
    assert check["run"].index("--archive portable.zip") < export
    assert check["run"].index("pip --disable-pip-version-check check") < export
    assert 'print("python=" + platform.python_version())' in check["run"]
    assert upload["if"] == _LINUX["if"] == _PREVIEW["if"]
    assert upload["uses"] == _DIST["steps"][-1]["uses"]
    assert upload["with"] == {
        "name": "depreach-offline-linux-x86_64-${{ github.sha }}-${{ github.run_attempt }}",
        "path": "${{ runner.temp }}/portable.zip", "if-no-files-found": "error", "retention-days": 7,
    }
    assert _DIST["outputs"]["linux-id"] == "${{ steps.save-linux.outputs.artifact-id }}"
    assert _DIST["outputs"]["linux-sha256"] == "${{ steps.offline-check.outputs.sha256 }}"
    assert _DIST["outputs"]["linux-python"] == "${{ steps.offline-check.outputs.python }}"
    assert _LINUX["needs"] == "distribution" and _LINUX["runs-on"] == "ubuntu-latest"
    assert _LINUX["permissions"] == {"contents": "read"}
    guard, checkout, python, download, verify = _LINUX["steps"]
    assert checkout["with"]["persist-credentials"] is False
    assert "secrets." not in str(_LINUX) and all("continue-on-error" not in s for s in _LINUX["steps"])
    assert _LINUX["env"] == {
        "KIT_ID": "${{ needs.distribution.outputs.linux-id }}",
        "KIT_SHA256": "${{ needs.distribution.outputs.linux-sha256 }}",
        "KIT_PYTHON": "${{ needs.distribution.outputs.linux-python }}",
        "KIT_MACHINE": "x86_64",
    }
    assert python["with"]["python-version"] == "${{ env.KIT_PYTHON }}"
    assert download["uses"] == _PREVIEW["steps"][4]["uses"]
    assert download["with"] == {
        "artifact-ids": "${{ env.KIT_ID }}", "merge-multiple": "true", "path": "${{ runner.temp }}/offline-kit",
    }
    assert verify["working-directory"] == download["with"]["path"]
    code = verify["run"]
    assert all(f"${key}" in guard["run"] for key in _LINUX["env"])
    assert 'installer="$GITHUB_WORKSPACE/scripts/offline_install.py"' in code
    install = code.index('--archive portable.zip --sha256 "$KIT_SHA256"')
    assert code.index('--archive altered.zip --sha256 "$KIT_SHA256"') < code.index("grep -Fx hash_mismatch") < install
    assert code.index('test ! -e "$RUNNER_TEMP/rejected"') < install < code.index("depreach demo") < code.index(
        'grep -F "akiracrying/DepReach@$GITHUB_SHA"') < code.index("GITHUB_STEP_SUMMARY")
    summary = code.split("<<'PY'", 1)[1].split("\n", 1)[1].rsplit("\nPY", 1)[0]
    compile(summary, "linux-preview-summary", "exec")
    for key in ("GITHUB_SHA", "KIT_ID", "KIT_SHA256", "KIT_MACHINE", "python", "runtime", "abi", "machine", "platform"):
        assert f'["{key}"]' in summary
    assert "depreach-offline-linux-" not in (_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")


@pytest.mark.skipif(sys.platform != "linux", reason="Replay the exact Bash step on Linux")
@pytest.mark.parametrize("override", [
    {}, {"KIT_ID": ""}, {"KIT_ID": "0"}, {"KIT_ID": "12,34"}, {"KIT_SHA256": "a" * 63},
    {"KIT_SHA256": "0" * 64 + "\n"}, {"KIT_PYTHON": "3.11"}, {"KIT_PYTHON": "3.11.x"},
    {"KIT_MACHINE": "foreign"},
])
def test_linux_preview_input_guard_stops_before_download(tmp_path, override):
    env = {"KIT_ID": "123", "KIT_SHA256": "e" * 64, "KIT_PYTHON": "3.11.18",
           "KIT_MACHINE": platform.machine(), **override}
    result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-e", "-c", _LINUX["steps"][0]["run"]],
                            cwd=tmp_path, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    assert (result.returncode == 0) == (not override)


def test_arm64_installs_the_same_reviewed_wheel_and_rejects_the_x86_kit():
    build, verify = _JOBS["arm_distribution"], _JOBS["linux_arm_preview"]
    for job in build, verify:
        assert job["runs-on"] == "ubuntu-24.04-arm" and job["if"] == _LINUX["if"]
        assert job["permissions"] == {"contents": "read"}
        assert not any(token in str(job) for token in ("secrets.", "continue-on-error", "id-token"))
        assert job["env"]["KIT_PYTHON"] == _LINUX["env"]["KIT_PYTHON"]
    assert build["needs"] == "distribution"
    guard, checkout, python, x86, reject, preview, stage, upload = build["steps"]
    assert checkout == _LINUX["steps"][1] and python == _LINUX["steps"][2]
    assert all(f"${key}" in guard["run"] for key in build["env"])
    assert build["env"]["X86_ID"] == _LINUX["env"]["KIT_ID"]
    assert build["env"]["X86_SHA256"] == _LINUX["env"]["KIT_SHA256"]
    assert build["env"]["PREVIEW_ID"] == "${{ needs.distribution.outputs.preview-id }}"
    assert build["env"]["CHECKSUM"] == "${{ needs.distribution.outputs.preview-checksums }}"
    assert x86["uses"] == preview["uses"] == _LINUX["steps"][3]["uses"]
    assert x86["with"]["artifact-ids"] == "${{ env.X86_ID }}"
    assert preview["with"]["artifact-ids"] == "${{ env.PREVIEW_ID }}"
    failure = reject["run"]
    assert failure.index('--sha256 "$X86_SHA256"') < failure.index("grep -Fx platform_mismatch") < failure.index(
        'test ! -e "$RUNNER_TEMP/foreign"')
    code = stage["run"]
    assert code.index('check_preview.py') < code.index('--commit "$GITHUB_SHA" --sha256 "$CHECKSUM"') < code.index(
        'pip download --only-binary=:all:') < code.index("pip install --no-index") < code.index(
        "offline_bundle --all-parsers") < code.index("offline_install.py") < code.index("--check") < code.index(
        "GITHUB_OUTPUT")
    assert stage["id"] == "build-arm" and upload["id"] == "save-arm"
    assert upload["uses"] == _DIST["steps"][-1]["uses"]
    assert upload["with"] == {
        "name": "depreach-offline-linux-aarch64-${{ github.sha }}-${{ github.run_attempt }}",
        "path": "${{ runner.temp }}/portable.zip", "if-no-files-found": "error", "retention-days": 7,
    }
    assert build["outputs"] == {"linux-id": "${{ steps.save-arm.outputs.artifact-id }}",
                                "linux-sha256": "${{ steps.build-arm.outputs.sha256 }}"}
    assert verify["needs"] == ["distribution", "arm_distribution"]
    assert verify["env"] == {
        "KIT_ID": "${{ needs.arm_distribution.outputs.linux-id }}",
        "KIT_SHA256": "${{ needs.arm_distribution.outputs.linux-sha256 }}",
        "KIT_PYTHON": _LINUX["env"]["KIT_PYTHON"], "KIT_MACHINE": "aarch64",
    }
    assert verify["steps"] == _LINUX["steps"]


@pytest.mark.skipif(sys.platform != "linux", reason="Replay the exact Bash step on Linux")
@pytest.mark.parametrize("override", [
    {}, {"PREVIEW_ID": "1,2"}, {"X86_ID": "123"}, {"PREVIEW_ID": "0"}, {"X86_ID": "12x"},
    {"X86_SHA256": "a" * 63}, {"CHECKSUM": "a" * 64 + "\n"}, {"KIT_PYTHON": "3.11"},
    {"MACHINE": "x86_64"},
])
def test_arm_builder_guard_stops_before_downloading_both_artifacts(tmp_path, override):
    env = {"PREVIEW_ID": "123", "X86_ID": "456", "CHECKSUM": "1" * 64, "X86_SHA256": "e" * 64,
           "KIT_PYTHON": "3.11.18", "MACHINE": "aarch64", **override}
    # Run the gate on any Linux worker. Only the machine name is simulated.
    code = 'uname() { test "$1" = -m && echo "$MACHINE"; }\n' + _JOBS["arm_distribution"]["steps"][0]["run"]
    result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-e", "-c", code],
                            cwd=tmp_path, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    assert (result.returncode == 0) == (not override)
