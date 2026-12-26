"""Verify the synthetic V8 transfer and its independent approval inputs."""
from pathlib import Path
import re
import subprocess
import sys

import pytest
import yaml

from scripts.review_files import project_files
from tests.test_node_coverage_smoke import _project


_JOBS = yaml.safe_load((Path(__file__).parents[1] / ".github/workflows/tests.yml").read_bytes())["jobs"]
_BUILD = _JOBS["evidence_smoke"]
_RESTORE = _JOBS["evidence_restore"]
_ROOT = "${{ runner.temp }}/depreach-reviewed"
_UPLOAD = "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f"
_DOWNLOAD = "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131"


def _step(job, name):
    result, = [step for step in job["steps"] if step.get("id") == name]
    return result


def test_transfer_is_read_only_on_push_and_uses_the_same_checkout_and_build_target():
    assert _RESTORE["needs"] == "evidence_smoke"
    assert _RESTORE["if"] == _BUILD["if"] == (
        "github.event_name == 'push' && (github.ref_name == github.event.repository.default_branch "
        "|| startsWith(github.ref_name, 'codex/ci-'))")
    for job in (_BUILD, _RESTORE):
        assert job["runs-on"] == "ubuntu-latest"
        assert job["permissions"] == {"contents": "read"}
        assert "secrets." not in str(job) and "continue-on-error" not in str(job)
        uses = [s for s in job["steps"] if "uses" in s and not s["uses"].startswith("./")]
        assert all(re.fullmatch(r"actions/[\w-]+@[0-9a-f]{40}", s["uses"]) for s in uses)
        checkout, = [s for s in uses if s["uses"].startswith("actions/checkout@")]
        assert checkout["with"] == {"persist-credentials": False, "path": ".cache/venv/depreach"}
        setup, = [s for s in uses if s["uses"].startswith("actions/setup-python@")]
        assert setup["with"]["python-version"] == "3.11"

    declared = _step(_BUILD, "reviewed")
    inferred = _step(_BUILD, "inferred")
    restored = _step(_RESTORE, "restored")
    for step in (declared, inferred, restored):
        assert step["uses"] == "./.cache/venv/depreach"
        assert {"node-version": "24.22.3", "libc": "glibc", "target-os": "linux",
                "target-cpu": "x64", "ai-mode": "preview", "ai-scope": "reachability"}.items() <= step["with"].items()
    assert declared["with"]["reviewed-evidence"] == _ROOT + "/bundle.json"
    assert inferred["with"]["reachability-dir"] == restored["with"]["reachability-dir"] == _ROOT
    assert "evidence-sha256" not in inferred["with"]
    assert restored["with"]["evidence-sha256"] == "${{ needs.evidence_smoke.outputs.digest }}"
    assert restored["with"]["evidence-run-id"] == "${{ github.run_id }}"


def test_transfer_seals_only_the_review_directory_and_rejects_stale_revisions():
    seal = _step(_BUILD, "seal")
    upload = _step(_BUILD, "save-capture")
    assert _BUILD["steps"].index(seal) < _BUILD["steps"].index(upload)
    assert 'cmp "$REPORT/findings.json" "$BASELINE/findings.json"' in seal["run"]
    assert seal["run"].index("evidence seal") < seal["run"].index("sha256sum")
    assert '--repository "$GITHUB_REPOSITORY" --revision "$GITHUB_SHA" --run-id "$GITHUB_RUN_ID"' in seal["run"]
    assert 'sha256sum "$RUNNER_TEMP/depreach-reviewed/provenance.json"' in seal["run"]
    assert 'sha256sum "$BASELINE/findings.json"' in seal["run"]
    assert upload["uses"] == _UPLOAD
    assert upload["with"] == {"name": "synthetic-evidence-${{ github.run_attempt }}", "path": _ROOT,
                              "if-no-files-found": "error", "retention-days": 1}
    assert _BUILD["outputs"] == {"capture": "${{ steps.save-capture.outputs.artifact-id }}",
                                 "digest": "${{ steps.seal.outputs.digest }}",
                                 "findings": "${{ steps.seal.outputs.findings }}",
                                 "ts_capture": "${{ steps.save-typescript.outputs.artifact-id }}",
                                 "ts_digest": "${{ steps.seal-typescript.outputs.digest }}",
                                 "ts_findings": "${{ steps.seal-typescript.outputs.findings }}"}
    assert _RESTORE["env"] == {key.upper(): "${{ needs.evidence_smoke.outputs." + key + " }}"
                               for key in _BUILD["outputs"]}
    steps = _RESTORE["steps"]
    download, = [s for s in steps if s.get("uses") == _DOWNLOAD and s["with"]["path"] == _ROOT]
    assert download["with"] == {"artifact-ids": _RESTORE["env"]["CAPTURE"], "merge-multiple": "true", "path": _ROOT}
    stale, = [s for s in steps if '--evidence-revision "$stale"' in s.get("run", "")]
    assert steps.index(download) < steps.index(stale) < steps.index(_step(_RESTORE, "restored"))
    assert '--evidence-revision "$stale"' in stale["run"]
    assert 'test "$status" = 2' in stale["run"] and "evidence_identity_mismatch" in stale["run"]
    check = _step(_RESTORE, "verify-v8")["run"]
    assert steps.index(_step(_RESTORE, "verify-v8")) > steps.index(_step(_RESTORE, "restored"))
    assert 'tests.evidence_example check "$REPORT" --with-preview' in check
    assert '$FINDINGS  $REPORT/findings.json' in check
    assert 'identity["manifest_sha256"] == os.environ["DIGEST"]' in check
    assert 'identity["revision"] == os.environ["GITHUB_SHA"]' in check


def test_fixture_lock_and_sources_match_on_independent_checkouts(tmp_path):
    captures = []
    for job in ("build", "consumer"):
        root = tmp_path / job
        checkout = root / ".cache/venv/depreach"
        checkout.mkdir(parents=True)
        (checkout / "package.json").write_text(job, encoding="utf-8")
        _project(root, tmp_path / (job + "-external"))
        captures.append(project_files(root, "npm"))
    assert captures[0] == captures[1]
    assert set(captures[0]) == {"package.json", "package-lock.json", "main.cjs"}


@pytest.mark.skipif(sys.platform != "linux", reason="Run the same download guard on Ubuntu")
def test_transfer_guard_requires_an_empty_destination_and_an_exact_upload(tmp_path):
    guard = _RESTORE["steps"][0]["run"]

    def allowed(**overrides):
        env = {"CAPTURE": "42", "DIGEST": "a" * 64, "FINDINGS": "f" * 64, "RUNNER_TEMP": str(tmp_path), **overrides}
        result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-e", "-c", guard],
                                env=env, cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        return result.returncode == 0

    assert allowed()
    for invalid in ("", "0", "1,2", "7\n8", "1" * 17):
        assert not allowed(CAPTURE=invalid)
    for field in ("DIGEST", "FINDINGS"):
        for invalid in ("", "a" * 63, "g" * 64, "a" * 64 + "\n"):
            assert not allowed(**{field: invalid})
    destination = tmp_path / "depreach-reviewed"
    destination.symlink_to(tmp_path / "missing", target_is_directory=True)
    assert not allowed()
    destination.unlink()
    destination.mkdir()
    assert not allowed()
