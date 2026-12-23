"""Guard the installation checks and separate preview artifacts from tagged releases."""
from pathlib import Path

import yaml


_ROOT = Path(__file__).resolve().parents[1]
_JOBS = yaml.safe_load((_ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8"))["jobs"]
_PREVIEW = _JOBS["windows_preview"]
_DIST = _JOBS["distribution"]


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
