"""A trusted module download receipt can reopen review without running the Go tool."""
import base64
import hashlib

import pytest

from scripts import watch
from tests import test_ci_go_list as go
from tests.test_ci import read, write
from tests.test_ci_explain import snapshot
from tests.test_ci_go_list import offline as offline
from tests.test_ci_go_plan import _hint, _scan


def _receipt(version="v1.2.4"):
    def checksum(label):
        return "h1:" + base64.b64encode(hashlib.sha256(label).digest()).decode("ascii")

    return {"Path": "example.org/leaf", "Version": version, "Sum": checksum(b"example module"),
            "GoModSum": checksum(b"example go.mod"), "Zip": "/DO-NOT-EXPORT/cache/leaf.zip",
            "Origin": {"URL": "https://DO-NOT-EXPORT.invalid/private"}}


def _recheck(previous, name, releases, *, expected=0):
    root, output = previous.parent, previous.parent / name
    before = snapshot(previous)
    args = [str(previous), "--offline", "--advisories", str(root / "advisories.json"),
            "--go-releases", str(releases), "--fail-on-event", "release_metadata_available", "-o", str(output)]
    assert watch.main(args) == expected
    assert snapshot(previous) == before
    for data in snapshot(output).values():
        assert b"DO-NOT-EXPORT" not in data and b"h1:" not in data
    state = read(output / "watch.json")
    assert state["exit_code"] == expected
    if expected != 4:
        summary = read(output / "summary.json")
        assert summary["releases"]["golang"]["sha256"] == hashlib.sha256(releases.read_bytes()).hexdigest()
        assert "Go modules" in (output / "index.html").read_text(encoding="utf-8")
        assert not summary["applied"] and summary["findings"] == 1
        assert read(output / "project-0001/open-risks.json")[0]["status"] == "open"
    return output, state


def test_new_go_release_receipt_triggers_once_without_a_checkout(tmp_path):
    source = tmp_path / "source"
    go._save(source, go._records())
    initial = _scan(source, [_hint()])
    source.rename(tmp_path / "unused")
    releases = write(tmp_path / "downloads.json", [_receipt("v1.2.3")])
    first, state = _recheck(initial, "unchanged", releases)
    assert not state["events"] and state["release_checks"][0]["status"] == "release_not_found"
    write(releases, [_receipt("v1.2.3"), _receipt()])
    second, state = _recheck(first, "candidate", releases, expected=1)
    event, = state["events"]
    assert event["kind"] == "release_metadata_available" and event["status"] == "open"
    assert event["target_purl"] == "pkg:golang/example.org/leaf@v1.2.4"
    assert state["release_checks"][0]["verification"] == "not_run"
    _, state = _recheck(second, "repeated", releases)
    assert not state["events"] and state["release_checks"][0]["status"] == "available"


def test_another_advisory_for_the_go_candidate_suppresses_the_release_event(tmp_path):
    source = tmp_path / "source"
    go._save(source, go._records())
    other = go._advisory()
    other["id"] = "TEST-OTHER"
    other["affected"][0]["versions"] = ["1.2.4"]
    initial = _scan(source, [_hint(), other])
    _, state = _recheck(initial, "blocked", write(tmp_path / "downloads.json", _receipt()))
    assert not state["events"] and state["release_checks"][0]["status"] == "candidate_has_findings"


@pytest.mark.parametrize("issue", ["missing_sum", "reports_error", "inside_previous"])
def test_failed_receipts_never_emit_availability_or_follow_untrusted_paths(tmp_path, issue):
    source = tmp_path / "source"
    go._save(source, go._records())
    initial = _scan(source, [_hint()])
    data = _receipt()
    if issue == "missing_sum":
        del data["GoModSum"]
    elif issue == "reports_error":
        data["Error"] = "DO-NOT-EXPORT"
    folder = initial if issue == "inside_previous" else tmp_path
    _, state = _recheck(initial, "error", write(folder / "downloads.json", data), expected=4)
    assert state["error"]["stage"] == "releases" and not state["events"]
