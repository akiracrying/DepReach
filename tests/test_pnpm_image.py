"""Verify exact pnpm v9 snapshots in the offline, custom Linux checker image."""
import hashlib
import os
import sys

import pytest

from scripts import ci
from tests.test_ci import read, write
from tests.test_pnpm_fix_smoke import _MANIFEST, _NEW, _OLD, _lock, _packages, _project


pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not os.getenv("DEPREACH_SMOKE_IMAGE"),
    reason="requires an explicitly provisioned local Linux Docker checker image",
)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("mode", ["accept", "reject"])
def test_custom_image_checks_both_parent_edges_before_applying(tmp_path, mode, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Only local pnpm metadata is allowed")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo"):
        monkeypatch.setattr(operation, forbidden)
    _, records = _packages()
    before, after = _lock(records, _OLD), _lock(records, _NEW)
    root = tmp_path / "source"
    _project(root, before)
    contract = f"{_sha(_MANIFEST)} {_sha(before)} {_sha(after)} {mode}\n"
    (root / "pnpm-contract.txt").write_bytes(contract.encode("ascii"))
    (root / ".env").write_bytes(b"TOKEN=synthetic-only\n")
    files = {path.name: path.read_bytes() for path in root.iterdir()}
    lock = root / "pnpm-lock.yaml"
    original = lock.stat()
    releases = write(tmp_path / "releases.json", list(records.values()))
    db = write(tmp_path / "osv.json", [{"id": "TEST-1", "affected": [
        {"package": {"name": "demo", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": _NEW}]}]}]}])
    image = os.environ["DEPREACH_SMOKE_IMAGE"]
    output = tmp_path / "checked"
    args = [str(root), "--offline", "--advisories", str(db), "--npm-releases", str(releases)]
    code = ci.main([*args, "--verify-image", image, "--verify-timeout", "30", "--apply", "-o", str(output)])
    summary = read(output / "summary.json")
    assert code == summary["exit_code"] == (3 if mode == "reject" else 0), summary
    project, = summary["projects"]
    assert project["provider"] == "pnpm" and project["manifest"] == lock.name and summary["findings"] == 1
    proposal = read(output / project["artifacts"] / "proposal.json")
    assert proposal["strategy"] == "pnpm_frozen_graph" and proposal["required_check"] == "custom_image"
    assert proposal["manifest_sha256"] == _sha(_MANIFEST) and proposal["before_sha256"] == _sha(before)
    assert proposal["after_sha256"] == proposal["rescan"]["input_sha256"] == _sha(after)
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    action, = proposal["actions"]
    assert action["candidate_version"] == _NEW and action["incoming_count"] == 2
    # The custom image checks files only. No package archives were verified or installed.
    assert proposal["verification"] == "metadata_only" and not proposal["archive_verified"]
    assert "node_checks" not in summary
    checks = read(output / "verification.json")
    assert checks["image"] == image and checks["before"]["exit_code"] == 0
    assert checks["before"]["snapshot_sha256"] != checks["after"]["snapshot_sha256"]
    assert checks["status"] == checks["after"]["status"] == summary["verification"] == proposal["project_tests"]
    if mode == "reject":
        assert checks["status"] == "failed" and checks["after"]["exit_code"] == 44
        assert checks["reasons"] == ["after_failed"] and not proposal["apply_eligible"] and not summary["applied"]
        assert lock.stat().st_mtime_ns == original.st_mtime_ns and lock.stat().st_ino == original.st_ino
    else:
        assert checks["status"] == "passed" and checks["after"]["exit_code"] == 0
        assert proposal["apply_eligible"] and summary["applied"] == [lock.name]
        files[lock.name] = after
        repeat = tmp_path / "repeat"
        assert ci.main([*args, "--fail-on", "any", "-o", str(repeat)]) == 0
        assert not read(repeat / "findings.json") and read(repeat / "summary.json")["versions_checked"] == 3
    assert {path.name: path.read_bytes() for path in root.iterdir()} == files
