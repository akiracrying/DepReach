"""Pin the handoffs tested by the hosted, read-only recheck job."""
from pathlib import Path
import re

import yaml


_ROOT = Path(__file__).resolve().parents[1]
_WATCH = yaml.safe_load((_ROOT / "watch/action.yml").read_text(encoding="utf-8"))


def test_watch_smoke_exercises_one_policy_event_then_reuses_the_uploaded_result():
    ci = yaml.safe_load((_ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8"))
    job = ci["jobs"]["watch_smoke"]
    assert job["needs"] == "distribution" and job["permissions"] == {"contents": "read"}
    assert "github.event_name == 'push'" in job["if"] and "codex/ci-" in job["if"]
    assert "secrets." not in str(job)
    source, prepare, download, first, gate, restore, second, repeat = job["steps"]
    assert source["with"]["persist-credentials"] is False
    assert "test -n" in prepare["run"] and "watch_example.py prepare" in prepare["run"]
    assert download["uses"] == restore["uses"] == "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131"
    assert download["with"]["name"] == "${{ needs.distribution.outputs.watch-name }}"
    assert first["continue-on-error"] is True and not second.get("continue-on-error")
    assert set(first["with"]) == {"previous", "advisories", "fail-on-event"}
    for action, transfer, check, status, events in ((first, download, gate, 1, 1), (second, restore, repeat, 0, 0)):
        assert action["uses"] == "./watch" and action["with"].keys() <= _WATCH["inputs"].keys()
        assert action["with"]["previous"] == transfer["with"]["path"]
        assert action["with"]["advisories"] == "${{ runner.temp }}/new.json"
        assert action["with"]["fail-on-event"] == "new_advisory"
        assert f'test "$STATUS" = {status}' in check["run"] and f'test "$EVENTS" = {events}' in check["run"]
        assert "watch_example.py" in check["run"]
        for key in ("REPORT", "STATUS", "EVENTS"):
            value = check["env"][key]
            assert value.startswith("${{ steps." + action["id"] + ".outputs.")
            assert value.split(".outputs.")[1].split()[0] in _WATCH["outputs"]
    assert restore["with"]["name"] == gate["env"]["ARTIFACT"] == "${{ steps.changed.outputs.artifact-name }}"
    assert 'test -n "$ARTIFACT"' in gate["run"] and 'test "$OUTCOME" = failure' in gate["run"]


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
