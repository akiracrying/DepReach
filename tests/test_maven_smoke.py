"""Verify exact Maven POM edits in a local, explicitly provisioned Linux checker."""
import hashlib
import os
import sys

import pytest
from packaging.markers import default_environment

from scripts import ci
from tests.maven_example import GROUP, build
from tests.test_ci import read
from tests.test_ci_explain import snapshot


_IMAGE = os.environ.get("DEPREACH_SMOKE_IMAGE")
_MANAGEMENT = f"""  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>{GROUP}</groupId>
        <artifactId>leaf</artifactId>
        <version>1.0.1</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
""".encode("ascii")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def example(tmp_path, monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("Only the synthetic Maven repository and local checker are allowed")

    for operation in ("requests.Session.request", "socket.socket.connect", "socket.getaddrinfo"):
        monkeypatch.setattr(operation, forbidden)
    project, repo, manifest, db = build(tmp_path / "inputs", transitive=True)
    pom = project / "pom.xml"
    original = pom.read_bytes()
    # Independent byte oracle. Keep the requested bridge version and the entire original declaration.
    marker = b"  <dependencies>\n"
    assert original.count(marker) == 1
    expected = original.replace(marker, _MANAGEMENT + marker)
    args = [str(project), "--offline", "--advisories", str(db), "--maven-repo", str(repo),
            "--maven-releases", str(manifest)]
    return pom, original, expected, args


def _proposal(out, original, expected):
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["strategy"] == "maven_transitive_management"
    assert proposal["before_sha256"] == _sha(original) and proposal["after_sha256"] == _sha(expected)
    assert proposal["verification"] == "verified_maven_archives" and proposal["archive_verified"]
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    return proposal


def test_offline_preview_matches_the_checker_contract(tmp_path, example, monkeypatch):
    monkeypatch.setattr("subprocess.Popen", lambda *a, **k: pytest.fail("No processes in a preview"))
    pom, original, expected, args = example
    before = snapshot(pom.parent.parent)
    out = tmp_path / "preview"
    assert ci.main([*args, "-o", str(out)]) == 0
    proposal = _proposal(out, original, expected)
    assert proposal["project_tests"] == "not_run" and not proposal["apply_eligible"]
    assert snapshot(pom.parent.parent) == before


@pytest.mark.skipif(sys.platform != "linux" or not _IMAGE, reason="requires an explicit local Linux checker image")
@pytest.mark.parametrize("mode", ["accept", "reject"])
def test_only_the_verified_transitive_pin_can_be_applied(tmp_path, example, mode):
    pom, original, expected, args = example
    contract = f"{_sha(original)} {_sha(expected)} {mode}\n"
    (pom.parent / "maven-contract.txt").write_bytes(contract.encode("ascii"))
    (pom.parent / ".env").write_bytes(b"TOKEN=synthetic-only\n")
    before = snapshot(pom.parent.parent)
    out = tmp_path / "report"
    args += ["--verify-image", _IMAGE, "--verify-timeout", "30", "--apply"]
    code = ci.main([*args, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == (3 if mode == "reject" else 0), summary["errors"]
    assert summary["findings"] == 1
    proposal = _proposal(out, original, expected)
    checks = read(out / "verification.json")
    assert checks["image"] == _IMAGE
    assert checks["before"]["status"] == "passed" and checks["before"]["exit_code"] == 0
    assert checks["before"]["command"] == checks["after"]["command"]
    assert checks["before"]["snapshot_sha256"] != checks["after"]["snapshot_sha256"]
    assert checks["status"] == checks["after"]["status"] == summary["verification"] == proposal["project_tests"]
    if mode == "reject":
        # Only the exact candidate produces 46. Unexpected POM bytes produce a different failure.
        assert checks["status"] == "failed" and checks["after"]["exit_code"] == 46
        assert checks["reasons"] == summary["verification_reasons"] == ["after_failed"]
        assert proposal["status"] == "blocked" and proposal["reason"] == "maven_project_tests_failed"
        assert not summary["applied"] and not proposal["apply_eligible"]
        assert snapshot(pom.parent.parent) == before
    else:
        assert checks["status"] == "passed" and checks["after"]["exit_code"] == 0
        assert not checks["reasons"] and checks["verified_inputs"] == summary["verified_inputs"]
        assert proposal["apply_eligible"] and summary["applied"] == ["pom.xml"]
        assert snapshot(pom.parent.parent) == {**before, pom: expected}
