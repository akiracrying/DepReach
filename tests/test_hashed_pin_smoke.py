"""Verify hash-bound pin changes with our own wheels in a disposable Linux checker."""
import hashlib
import json
import os
import sys
from types import SimpleNamespace

import pytest

from scripts import ci
from tests.test_python_checker_smoke import (
    IMAGE_ENV, _check_draft_image, _draft_inputs, _fixture, _json, _refused_draft, _wheel,
)


_SUITE = hashlib.sha256(b'["tests.test_version.HashTest.test_locked_wheel"]').hexdigest()


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _case(tmp_path, *, continued=False, regression=False, paired=False):
    root, wheels, args = _fixture(tmp_path, "regression" if regression else "passing")
    releases = tmp_path / "releases.json"
    records = _json(releases)
    original, candidate = [r["urls"][0]["digests"]["sha256"] for r in records]
    assert _sha((wheels / "demo-1.0-py3-none-any.whl").read_bytes()) == original
    assert _sha((wheels / "demo-1.1-py3-none-any.whl").read_bytes()) == candidate
    if continued:
        prefix = b"\xef\xbb\xbf# private-header\r\n"
        separator = b" \\\r\n    "
        suffix = b"  # private-inline\r\n"
        original = original.upper()
    else:
        prefix, separator, suffix = b"", b" ", b"\n"
    if paired:
        helper = _wheel(wheels, "2.0", name="helper")
        records.append(helper)
        releases.write_text(json.dumps(records), encoding="utf-8")
        checksum = helper["urls"][0]["digests"]["sha256"]
        suffix += f"helper==2.0 --hash=sha256:{checksum}".encode() + (b"\r\n" if continued else b"\n")
        (root / "requirements.in").write_bytes(b"demo>=1.0\nhelper==2.0\n")

    def line(version, digest):
        return prefix + b"demo==" + version + separator + b"--hash=sha256:" + digest.encode() + suffix

    before, after = line(b"1.0", original), line(b"1.1", candidate)
    pin = root / "requirements.txt"
    pin.write_bytes(before)
    # Bind the actual module version to the exact input bytes on each side.
    # This file is only ever imported by the explicitly provisioned checker.
    expected = {"1.0": _sha(before), "1.1": _sha(after)}
    (root / "tests/test_version.py").write_text(f"""import hashlib
from pathlib import Path
import unittest
import demo

class HashTest(unittest.TestCase):
    def test_locked_wheel(self):
        raw = (Path(__file__).resolve().parents[1] / "requirements.txt").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), {expected!r}[demo.__version__])
        self.assertEqual(demo.answer(), 42)
""", encoding="utf-8")
    return SimpleNamespace(root=root, wheels=wheels, args=args, pin=pin, before=before, after=after,
                           releases=releases, regression=regression)


def _state(root):
    return {path: (path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns)
            for path in root.rglob("*") if path.is_file()}


def _run(case, *flags, name="report", expected=0):
    out = case.root.parent / name
    code = ci.main([*case.args, *flags, "-o", str(out)])
    summary = _json(out / "summary.json")
    assert code == summary["exit_code"] == expected and not summary["errors"], summary
    for path in out.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert b"private-inline" not in contents and b"private-header" not in contents
    return out, summary


def _verify(case, image):
    original = _state(case.root)
    report, summary = _run(case, "--verify-python", "unittest", "--wheelhouse", str(case.wheels),
                           "--verify-image", image, "--apply", expected=3 if case.regression else 0)
    checks = _json(report / "verification.json")
    stage = checks["wheel_preparation"]
    assert stage["status"] == "prepared" and stage["declared_hashes_verified"] is True
    assert checks["status"] == summary["verification"]
    proposal = _json(report / "project-0001/proposal.json")
    assert proposal["strategy"] == "hashed_python_pins" and proposal["rescan"]["status"] == "passed"
    assert proposal["before_sha256"] == _sha(case.before) and proposal["after_sha256"] == _sha(case.after)
    assert proposal["apply_eligible"] is (not case.regression)
    project = summary["projects"][0]
    assert project["hash_mode"] == "declared" and proposal["status"] == project["update"]
    assert proposal["declared_hashes_verified"] == project["declared_hashes_verified"]
    before, after = checks["before"], checks["after"]
    assert before["snapshot_sha256"] != after["snapshot_sha256"]
    assert before["status"] == "passed" and before["tests"] == 1 and before["suite_sha256"] == _SUITE
    if case.regression:
        assert project["declared_hashes_verified"] is True
        assert checks["status"] == "failed" and checks["reasons"] == ["after_failed"]
        assert after["status"] == "failed" and after["exit_code"] > 0
        assert not summary["applied"] and _state(case.root) == original
        return
    assert after["status"] == "passed" and after["tests"] == 1 and after["suite_sha256"] == _SUITE
    assert checks["status"] == "passed" and not checks["reasons"]
    assert project["update"] == "proposed" and project["declared_hashes_verified"] is True
    assert proposal["verification"] == "verified_wheels" and proposal["project_tests"] == "passed"
    assert summary["python_checks"] == {"profile": "unittest", "tests": 1, "suite_sha256": _SUITE}
    assert summary["applied"] == ["requirements.txt"] and case.pin.read_bytes() == case.after
    unchanged = _state(case.root)
    del original[case.pin], unchanged[case.pin]
    assert unchanged == original
    _, clean = _run(case, "--fail-on", "any", name="rescan")
    assert clean["findings"] == 0 and not clean["applied"]


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires the explicitly provisioned Linux Docker Python checker")
@pytest.mark.parametrize("continued,regression", [(False, False), (True, False), (True, True)])
def test_hash_and_version_are_applied_together_only_after_both_test_runs(tmp_path, continued, regression):
    case = _case(tmp_path, continued=continued, regression=regression)
    _verify(case, os.environ[IMAGE_ENV])


def test_hashed_draft_without_docker(tmp_path, monkeypatch):
    case = _case(tmp_path)
    monkeypatch.setenv("PATH", "")
    summary, checks = _refused_draft(_draft_inputs(case.root, case.wheels), tmp_path / "blocked")
    assert summary["projects"][0]["hash_mode"] == "declared"
    assert checks["status"] == "blocked" and checks["reasons"] == ["docker_unavailable"]
    assert case.pin.read_bytes() == case.before


def _hashed_proof_inputs(case, summary):
    from shutil import copytree
    from scripts.gitlab_sca import HashedPinApproval

    # Use known fixture bytes, not hashes copied out of the scan or the proposed file.
    selection = [_sha((case.wheels / f"demo-{version}-py3-none-any.whl").read_bytes()) for version in ("1.0", "1.1")]
    approval = HashedPinApproval("a" * 40, summary["repair_evidence"]["sha256"], _sha(case.before), _sha(case.after),
                                 *selection, case.root.parent / "advisories.json", case.releases, case.wheels)
    candidate = copytree(case.root, case.root.parent / "candidate")
    (candidate / case.pin.name).write_bytes(case.after)
    return dict(root=case.root, candidate=candidate, revision=approval.revision, approval=approval)


def _hashed_merge_inputs(proof):
    from shutil import copytree
    from scripts import evaluate_ci, isolated_tests
    from scripts.gitlab_sca import PythonMergeInputs

    root, candidate, approval = proof["root"], proof["candidate"], proof["approval"]
    merged = copytree(candidate, root.parent / "merged")
    job = evaluate_ci._gitlab_job(copytree(merged, root.parent / "runner"), approval.advisories,
                                   revision="c" * 40, review=("--python-version", "3.11"))
    pin = candidate / "requirements.txt"
    change = (pin, pin.read_bytes(), (root / pin.name).read_bytes())
    hashes, excluded, _ = isolated_tests._snapshots(candidate, [change], (None, None), set())
    assert not excluded
    trusted = PythonMergeInputs(
        revision="c" * 40, job_id="42", brief_sha256=_sha((job / "sca-brief.json").read_bytes()),
        before_sha256=approval.before_sha256, after_sha256=approval.after_sha256,
        declaration_sha256=_sha(b"demo>=1\n"), export_sha256=hashes[0],
        python_version="3.11", image=isolated_tests.PYTHON_IMAGE,
        releases_sha256=_sha(approval.releases.read_bytes()), advisories_sha256=_sha(approval.advisories.read_bytes()),
        wheel_sha256=approval.after_wheel_sha256, releases=approval.releases, advisories=approval.advisories,
        wheelhouse=copytree(approval.wheelhouse, root.parent / "merge-wheels"))
    return dict(root=root, approval=approval, revision=approval.revision, merged=merged, job=job), trusted


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv(IMAGE_ENV),
                    reason="requires the explicitly provisioned Linux Docker Python checker")
def test_hashed_pin_gitlab_draft_linux_smoke(tmp_path):
    _check_draft_image(tmp_path)
    _check_hashed_request(tmp_path)


def _check_hashed_run(summary, checks):
    assert summary["exit_code"] == 0
    project, = summary["projects"]
    assert project["hash_mode"] == "declared" and project["declared_hashes_verified"] is True
    assert checks["status"] == "passed" and checks["wheel_preparation"]["declared_hashes_verified"] is True
    for side in ("before", "after"):
        outcome = checks[side]
        assert outcome["status"] == "passed" and outcome["tests"] == 1 and outcome["suite_sha256"] == _SUITE


def _check_hashed_request(tmp_path):
    from scripts.gitlab_sca import (
        hashed_pin_delta, hashed_pin_merge, observe_hashed_pin_merge, prepare_candidate, verify_hashed_pin,
    )
    from tests.test_gitlab_sca import _check_explained_hashed_draft, _example_delta
    from tests.test_python_checker_smoke import _draft_report

    case = _case(tmp_path)
    inputs = _draft_inputs(case.root, case.wheels)
    original = _state(case.root)
    reference = tmp_path / "reference"
    assert prepare_candidate(**inputs, output=reference, approval=lambda: None) is None
    prior, checks = _draft_report(reference)
    _check_hashed_run(prior, checks)
    proof = _hashed_proof_inputs(case, prior)
    assert verify_hashed_pin(reference, **proof)
    assert _state(case.root) == original

    # A separate request must still stop before any host callback.
    report = tmp_path / "verified"
    summary, checks = _refused_draft(inputs, report)
    _check_hashed_run(summary, checks)
    approval = proof["approval"]
    assert summary["repair_evidence"]["sha256"] == approval.receipt_sha256
    assert verify_hashed_pin(report, **proof)
    wrong = approval._replace(receipt_sha256=approval.before_sha256)
    assert not verify_hashed_pin(report, **dict(proof, approval=wrong))
    pin = "b" * 40
    delta = _example_delta(case.root, proof["candidate"], proof["revision"], pin)
    assert hashed_pin_delta(report, **proof, candidate_revision=pin, delta=delta) == "matched"
    assert hashed_pin_delta(report, **proof, candidate_revision=pin, delta=delta._replace(complete=False)) == "unknown"
    _check_explained_hashed_draft(report, proof)
    args, trusted = _hashed_merge_inputs(proof)
    digest = observe_hashed_pin_merge(report, **args, trusted=trusted)
    assert digest
    assert hashed_pin_merge(report, **args, merge_revision=trusted.revision, brief_sha256=trusted.brief_sha256,
                            python_observation=(trusted, digest)) == "matched"
    assert _state(case.root) == original
