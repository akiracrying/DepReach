"""Use the explicitly provisioned Linux checker image for synthetic flag edits."""
import json
import os
import sys

import pytest

from tests import test_ci_flag as fixture


pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not os.getenv("DEPREACH_SMOKE_IMAGE"),
    reason="requires an explicitly provisioned local Linux Docker checker image",
)


def _project(tmp_path, mode):
    root = tmp_path / "source"
    root.mkdir()
    before, after = fixture._BEFORE, fixture._AFTER
    feature = json.loads(before)
    assert feature["features"]["exporter"] is True
    feature["features"]["exporter"] = False
    assert json.loads(after) == feature
    contract = f"{fixture._sha(before)} {fixture._sha(after)} {mode}\n"
    files = {
        "main.py": b"raise AssertionError('private-application-source')\n",
        ".env": b"TOKEN=synthetic-only\n",
        "requirements.txt": fixture._PINS,
        fixture._FILE: before,
        "flag-contract.txt": contract.encode("ascii"),
    }
    for name, contents in files.items():
        (root / name).write_bytes(contents)
    fixture.write(tmp_path / "osv.json", [fixture._advisory()])
    fixture._policy(root, fixture._entry())
    fixture._rule(root)
    return root, files


@pytest.mark.parametrize("mode", ["optional", "required"])
def test_linux_docker_flag_apply_only_on_passing_after(tmp_path, mode):
    root, original = _project(tmp_path, mode)
    image = os.environ["DEPREACH_SMOKE_IMAGE"]
    required = mode == "required"
    out, summary, control = fixture._run(root, "--apply", "--verify-image", image, "--verify-timeout", "30",
                                         expected=3 if required else 0)
    report = fixture.read(out / "verification.json")
    assert report["image"] == image
    assert report["before"]["status"] == "passed" and report["before"]["exit_code"] == 0
    assert report["before"]["snapshot_sha256"] != report["after"]["snapshot_sha256"]
    assert report["before"]["command"] == report["after"]["command"]
    assert report["status"] == report["after"]["status"] == summary["verification"] == control["project_tests"]
    expected = original.copy()
    if required:
        # 42 identifies the authored after-only rejection, not an infrastructure failure.
        assert report["status"] == "failed" and report["after"]["exit_code"] == 42
        assert report["reasons"] == summary["verification_reasons"] == ["after_failed"]
        assert control["status"] == "blocked" and control["reason"] == "project_tests_failed"
        assert not summary["applied"]
    else:
        assert report["status"] == "passed" and report["after"]["exit_code"] == 0
        assert report["reasons"] == [] and report["verified_inputs"] == summary["verified_inputs"]
        assert control["status"] == "applied" and summary["applied"] == [fixture._FILE]
        expected[fixture._FILE] = fixture._AFTER
    assert {path.name: path.read_bytes() for path in root.iterdir()} == expected
    assert summary["findings"] == 1 and control["effect"] == "unverified"
    fixture._assert_open(out)
