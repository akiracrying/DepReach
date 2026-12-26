"""Pin the handoffs tested by the hosted, read-only recheck job."""
from pathlib import Path
import re
import subprocess
import sys

import pytest
import yaml


_ROOT = Path(__file__).resolve().parents[1]
_WATCH = yaml.safe_load((_ROOT / "watch/action.yml").read_text(encoding="utf-8"))
_JOB = yaml.safe_load((_ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8"))["jobs"]["watch_smoke"]
_DOWNLOAD = "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131"
_LINUX = pytest.mark.skipif(sys.platform != "linux", reason="Replay GitHub runner Bash only on Linux")


def test_watch_smoke_exercises_one_policy_event_then_reuses_the_uploaded_result():
    job = _JOB
    assert job["needs"] == "distribution" and job["permissions"] == {"contents": "read"}
    assert "github.event_name == 'push'" in job["if"] and "codex/ci-" in job["if"]
    assert "secrets." not in str(job) and "github.token" not in str(job)
    source, prepare, download, first, gate, restore, retry, verified, second, repeat = job["steps"]
    assert source["with"]["persist-credentials"] is False
    assert "test -n" in prepare["run"] and "watch_example.py prepare" in prepare["run"]
    assert download["uses"] == _DOWNLOAD
    assert download["with"]["name"] == "${{ needs.distribution.outputs.watch-name }}"
    assert first["continue-on-error"] is True and not second.get("continue-on-error")
    assert first["id"] == "changed" and second["id"] == "repeated"
    assert job["outputs"]["saved"] == "${{ steps.repeated.outputs.artifact-id }}"
    assert first["with"]["previous"] == download["with"]["path"] == "${{ runner.temp }}/previous"
    assert second["with"]["previous"] == "${{ steps.verified.outputs.path }}"
    for action, check, status, events in ((first, gate, 1, 1), (second, repeat, 0, 0)):
        assert action["uses"] == "./watch" and action["with"].keys() <= _WATCH["inputs"].keys()
        assert set(action["with"]) == {"previous", "advisories", "fail-on-event"}
        assert action["with"]["advisories"] == "${{ runner.temp }}/new.json"
        assert action["with"]["fail-on-event"] == "new_advisory"
        assert f'test "$STATUS" = {status}' in check["run"] and f'test "$EVENTS" = {events}' in check["run"]
        assert "watch_example.py" in check["run"]
        for key, field in (("REPORT", "report-path"), ("STATUS", "exit-code"), ("EVENTS", "events")):
            assert field in _WATCH["outputs"]
            assert check["env"][key] == "${{ steps." + action["id"] + ".outputs." + field + " }}"
    assert {"artifact-name", "artifact-id", "unconfirmed"} <= _WATCH["outputs"].keys()
    assert repeat["env"]["UNCONFIRMED"] == "${{ steps.repeated.outputs.unconfirmed }}"
    assert 'test "$UNCONFIRMED" = 0' in repeat["run"]
    assert 'python3 -I tests/watch_example.py repeat "$REPORT"' in repeat["run"]
    assert gate["env"]["ARTIFACT"] == "${{ steps.changed.outputs.artifact-name }}"
    assert 'test -n "$ARTIFACT"' in gate["run"] and 'test "$OUTCOME" = failure' in gate["run"]
    assert gate["env"]["OUTCOME"] == "${{ steps.changed.outcome }}"
    assert gate["env"]["SAVED_ID"] == "${{ steps.changed.outputs.artifact-id }}"
    assert '[[ "$SAVED_ID" =~ ^[1-9][0-9]*$ ]]' in gate["run"]
    assert all(not step.get("continue-on-error") and "if" not in step for step in (gate, verified, second, repeat))
    assert restore["continue-on-error"] is True and "if" not in restore
    assert retry["if"] == "steps.restore.outcome == 'failure'" and "continue-on-error" not in retry
    for step, expected_id, suffix in ((restore, "restore", "after-change"), (retry, "retry", "after-retry")):
        assert step["id"] == expected_id and step["uses"] == _DOWNLOAD
        assert step["with"] == {"artifact-ids": gate["env"]["SAVED_ID"], "merge-multiple": "true",
                                "path": "${{ runner.temp }}/" + suffix}
        assert "env" not in step
    assert verified["id"] == "verified"
    assert verified["env"] == {"FIRST": "${{ steps.restore.outcome }}", "RETRY": "${{ steps.retry.outcome }}",
                               "ORIGINAL": "${{ steps.changed.outputs.report-path }}"}
    assert verified["env"]["ORIGINAL"] == gate["env"]["REPORT"]
    assert 'python3 -I tests/watch_example.py check "$restored"' in verified["run"]
    assert 'diff --brief --recursive -- "$ORIGINAL" "$restored"' in verified["run"]
    assert verified["run"].count("$GITHUB_OUTPUT") == 1
    assert 'echo "path=$restored" >> "$GITHUB_OUTPUT"' in verified["run"]


def _bash(tmp_path, step, expected, **env):
    # The report validator has its own end-to-end tests. Here its double also
    # checks the exact argument boundaries, while diff compares real local files.
    stub = """
python3() {
  [[ "$#" == 4 && "$1" == -I && "$2" == tests/watch_example.py && "$3" == check ]] || return 81
  echo "$4" >> checked
  [[ "$4" == "$EXPECTED" && "$CHECK_FAIL" != true ]]
}
"""
    return subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", stub + step["run"]],
        env={"PATH": "/usr/bin:/bin", "RUNNER_TEMP": "runner temp", "GITHUB_OUTPUT": "outputs",
             "EXPECTED": expected, **env},
        cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False,
    )


@_LINUX
@pytest.mark.parametrize("saved", ["", "0", "03", "-1", "3 4", "2\n3", "123"])
def test_watch_upload_id_gate_precedes_report_check(tmp_path, saved):
    gate = _JOB["steps"][4]
    outcome = _bash(tmp_path, gate, "report path", STATUS="1", EVENTS="1", OUTCOME="failure",
                    ARTIFACT="demo", REPORT="report path", SAVED_ID=saved)
    assert (outcome.returncode == 0) == (saved == "123")
    assert (tmp_path / "checked").exists() == (saved == "123")


@_LINUX
@pytest.mark.parametrize("first,retry,selected", [
    ("success", "skipped", "after-change"), ("failure", "success", "after-retry"),
    ("failure", "failure", None), ("failure", "skipped", None), ("success", "success", None),
    ("cancelled", "skipped", None), ("skipped", "skipped", None),
])
def test_watch_restore_only_forwards_the_verified_download(tmp_path, first, retry, selected):
    verified = next(step for step in _JOB["steps"] if step.get("id") == "verified")
    for folder in ("original", "after-change", "after-retry"):
        project = tmp_path / "runner temp" / folder / "project-0001"
        project.mkdir(parents=True)
        # A failed first attempt may still have written a partial file.
        data = b"fixture" if folder in ("original", selected) else b"incomplete"
        (project / "sbom.json").write_bytes(data)
    output = tmp_path / "outputs"
    output.touch()
    checked = tmp_path / "checked"
    path = "runner temp/" + (selected or "unexpected")
    inputs = dict(FIRST=first, RETRY=retry, ORIGINAL="runner temp/original")
    result = _bash(tmp_path, verified, path, **inputs)
    if not selected:
        assert result.returncode != 0 and not output.read_bytes() and not checked.exists()
        return
    assert result.returncode == 0 and output.read_bytes() == f"path={path}\n".encode()
    assert checked.read_bytes() == f"{path}\n".encode()
    output.write_bytes(b"")
    assert _bash(tmp_path, verified, path, CHECK_FAIL="true", **inputs).returncode != 0
    assert not output.read_bytes()
    (tmp_path / path / "project-0001/sbom.json").write_bytes(b"changed")
    assert _bash(tmp_path, verified, path, **inputs).returncode != 0
    assert not output.read_bytes()


def test_read_only_watch_example_uses_supported_inputs():
    text = (_ROOT / "docs/CI.md").read_text(encoding="utf-8")
    examples = []
    for block in re.findall(r"^```yaml\n(.*?)^```", text, re.M | re.S):
        if "uses: akiracrying/DepReach/watch@" not in block:
            continue
        example = yaml.safe_load(block)
        if not isinstance(example, list):
            continue
        for step in example:
            if "DepReach/watch@" in step.get("uses", ""):
                assert "previous" in step["with"] and step["with"].keys() <= _WATCH["inputs"].keys()
                assert "token" not in str(step).lower()
                examples.append(step)
    assert examples
