"""Verify exact Composer lock edits with a pinned offline solver and a local Linux checker."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

import pytest

from scripts import ci
from tests.composer_example import build, LEAF, PURL
from tests.test_ci import read


_PHP = Path(os.environ.get("DEPREACH_PHP_SMOKE_BINARY", ""))
_PHAR = Path(os.environ.get("DEPREACH_COMPOSER_PHAR", ""))
_IMAGE = os.environ.get("DEPREACH_SMOKE_IMAGE")
pytestmark = pytest.mark.skipif(not (_PHP.is_absolute() and _PHAR.is_absolute()),
                                reason="requires explicitly provisioned PHP and Composer 2.11.4")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The Composer checker requires local artifacts only")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo"):
        monkeypatch.setattr(operation, forbidden)


def _sha(data):
    return sha256(data).hexdigest()


def _files(case):
    return {path.name: path.read_bytes() for path in case.app.iterdir()}


@pytest.fixture(params=["direct", "both"], ids=["direct", "transitive-runtime-and-dev"])
def example(tmp_path, request):
    case = build(tmp_path, _PHP, _PHAR, mode=request.param, child=True, prefix="v")
    # Specify the one allowed replacement independently of the lock editor.
    before = case.lock.read_bytes()
    leaf, = [p for p in read(case.lock)["packages"] if p["name"] == LEAF]
    target = read(case.approved)["packages"][-1]["package"]
    assert leaf["version"] == "v1.2.3" and target["version"] == "v1.2.4"
    after = before.replace(json.dumps(leaf).encode(), json.dumps(target, separators=(",", ":")).encode())
    assert before != after
    return case, after, request.param == "both"


def _proposal(output, case, before, after, transitive):
    proof = read(output / "project-0001/proposal.json")
    assert proof["strategy"] == "composer_locked_patch"
    assert proof["packages_checked"] == proof["rescan"]["versions_checked"] == (4 if transitive else 2)
    assert proof["incoming_requirements"] == (2 if transitive else 1)
    assert proof["verification"] == "verified_composer_archives" and proof["archive_verified"]
    assert proof["rescan"]["status"] == "passed" and not proof["rescan"]["remaining"]
    assert proof["rescan"]["removed"] == [{"purl": PURL, "advisory": "TEST-CODEC"}]
    assert proof["resolver_sha256"] == _sha(_PHAR.read_bytes())
    assert proof["manifest_sha256"] == _sha(case.approved.read_bytes())
    assert proof["project_sha256"] == _sha(before["composer.json"])
    assert proof["before_sha256"] == _sha(before["composer.lock"])
    assert proof["after_sha256"] == _sha(after)
    return proof


def test_real_solver_preview_does_not_authorize_an_edit(tmp_path, example):
    case, after, transitive = example
    before = _files(case)
    out = tmp_path / "preview"
    assert ci.main([*case.args, "-o", str(out)]) == 0
    proof = _proposal(out, case, before, after, transitive)
    assert proof["status"] == "proposed" and not proof["apply_eligible"]
    assert proof["project_tests"] == "not_run" and _files(case) == before


def test_one_conflicting_dev_parent_prevents_a_patch(tmp_path):
    case = build(tmp_path, _PHP, _PHAR, mode="both", constraint="1.2.3")
    before = _files(case)
    out = tmp_path / "blocked"
    assert ci.main([*case.args, "-o", str(out)]) == 3
    proof = read(out / "project-0001/proposal.json")
    assert proof["status"] == "blocked" and proof["reason"] == "composer_parent_constraint"
    assert not proof["apply_eligible"] and _files(case) == before


@pytest.mark.skipif(sys.platform != "linux" or not _IMAGE, reason="requires an explicit local Linux checker image")
@pytest.mark.parametrize("mode", ["accept", "baseline", "reject"])
def test_linux_checker_requires_both_exact_locks(tmp_path, example, mode):
    case, after, transitive = example
    hashes = [_sha(data) for data in (case.project.read_bytes(), case.lock.read_bytes(), after)]
    (case.app / "composer-contract.txt").write_bytes((" ".join([*hashes, mode]) + "\n").encode())
    (case.app / ".env").write_bytes(b"TOKEN=synthetic-only\n")
    before = _files(case)
    out = tmp_path / "report"
    args = [*case.args, "--verify-image", _IMAGE, "--verify-timeout", "30", "--apply"]
    code = ci.main([*args, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == (0 if mode == "accept" else 3), summary["errors"]
    assert summary["findings"] == 1
    proof = _proposal(out, case, before, after, transitive)
    checks = read(out / "verification.json")
    assert checks["image"] == _IMAGE
    assert checks["before"]["command"] == checks["after"]["command"]
    assert checks["before"]["snapshot_sha256"] != checks["after"]["snapshot_sha256"]
    assert checks["status"] == summary["verification"] == proof["project_tests"]
    assert checks["before"]["exit_code"] == (47 if mode == "baseline" else 0)
    if mode == "baseline":
        assert checks["status"] == "blocked" and checks["after"]["status"] == "not_run"
        assert checks["reasons"] == summary["verification_reasons"] == ["before_failed"]
    elif mode == "reject":
        assert checks["status"] == "failed" and checks["after"]["exit_code"] == 48
        assert checks["reasons"] == summary["verification_reasons"] == ["after_failed"]
    else:
        assert checks["status"] == "passed" and checks["after"]["exit_code"] == 0
        assert checks["verified_inputs"] == summary["verified_inputs"] and not checks["reasons"]
        assert proof["apply_eligible"] and summary["applied"] == ["composer.lock"]
        assert _files(case) == {**before, "composer.lock": after}
        repeat = tmp_path / "again"
        assert ci.main([*args, "-o", str(repeat)]) == 0
        clean = read(repeat / "summary.json")
        assert not clean["applied"] and clean["projects"][0]["update"] == "no_findings"
        assert not read(repeat / "findings.json") and not (repeat / "verification.json").exists()
        assert _files(case) == {**before, "composer.lock": after}
        return
    assert not summary["applied"] and not proof["apply_eligible"]
    assert proof["status"] == "blocked" and proof["reason"] == "composer_project_tests_" + checks["status"]
    assert _files(case) == before
