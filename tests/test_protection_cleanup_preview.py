"""Review the exact authored inverse after a real offline scan of both services."""
from difflib import unified_diff
import json
from pathlib import Path
from subprocess import PIPE, Popen
import sys

import pytest

from scripts import protection_cleanup_preview as api
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import measured, rehearsal
from tests.test_protection_cleanup_review import _command, linked
from tests.test_protection_evidence import _digest, _read, _write
from tests.test_protection_rescan import _attest, _scan, rescan
from tests.test_temporary_protection import PROTECTED, SOURCE


@pytest.fixture
def clean(rescan):
    _scan(rescan["candidate_root"], rescan["advisories"], rescan["report"])
    return _attest(rescan)


def refused(args):
    with pytest.raises(ValueError, match="^Cleanup preview withheld$") as exc:
        api.preview(**args)
    assert exc.value.__context__ is None


def test_local_review_only(clean, tmp_path):
    before = snapshot(tmp_path)
    diff = "".join(unified_diff(PROTECTED.decode().splitlines(True), SOURCE.decode().splitlines(True),
                                "a/web/audio.py", "b/web/audio.py"))
    assert api.preview(**clean) == dict(recommendation="recommend_owner_review", approval="outstanding", diff=diff)
    assert _read(clean["report"] / "summary.json")["projects_scanned"] == 2
    refused(dict(clean, patch=diff))
    assert snapshot(tmp_path) == before


def test_failed_rescan_withholds_diff(clean):
    refused(dict(clean, run_id="different"))
    (clean["report"] / "summary.json").write_bytes(b"{}")
    refused(clean)


def test_drift_after_rescan_withholds_diff(clean, monkeypatch):
    assert api.rescan.eligible(**clean)
    monkeypatch.setattr(api.rescan, "eligible", lambda **kwargs: True)
    inputs = clean["review_inputs"]
    for path in (inputs["root"] / inputs["source"], clean["candidate_root"] / inputs["source"],
                 inputs["candidate_dir"] / "review.json", inputs["candidate_dir"] / "candidate.py",
                 inputs["scope"], inputs["rule_path"], clean["candidate_root"] / "worker/uv.lock"):
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        refused(clean)
        path.write_bytes(raw)


def test_offline_preview_command(clean, tmp_path):
    options = _command(tmp_path, clean["review_inputs"])
    for key in ("packet", "receipt"):
        path = tmp_path / (key + ".json")
        path.write_bytes(clean[key])
        options.extend(["--" + key, str(path), "--" + key + "-sha256", _digest(path)])
    options.extend(["--candidate-root", str(clean["candidate_root"]), "--rescan-report", str(clean["report"]),
                    "--advisories", str(clean["advisories"]), "--advisories-sha256", _digest(clean["advisories"]),
                    "--run-id", clean["run_id"]])

    def invoke(args):
        before = snapshot(tmp_path)
        with Popen([sys.executable, "-B", "-m", "scripts.protection_cleanup_preview", *args],
                   cwd=Path(__file__).resolve().parents[1], stdout=PIPE, stderr=PIPE) as process:
            out, err = process.communicate(timeout=60)
        assert snapshot(tmp_path) == before
        return process.returncode, out, err

    code, out, err = invoke(options)
    assert code == 0 and not err
    assert json.loads(out) == dict(recommendation="recommend_owner_review", approval="outstanding")
    from scripts.protection_handoff import handoff
    summary = options + ["--handoff"]
    code, out, err = invoke(summary)
    assert code == 0 and not err and json.loads(out) == handoff(**clean)
    retained = options + ["--retained-check"]
    code, out, err = invoke(retained)
    digest = clean["review_inputs"]["regression_sha256"]
    assert code == 0 and not err
    assert out.decode().splitlines() == [
        f"Retain regression SHA-256 {digest} after removal. Owner approval is pending. Risk remains open."]
    for conflict in ("--handoff", "--show-diff", "--retained-check"):
        code, out, err = invoke(summary + [conflict])
        assert code == 2 and not out and err.splitlines() == [b"Invalid protection review arguments."]
    requested = options + ["--show-diff"]
    expected = _read(clean["review_inputs"]["candidate_dir"] / "review.json")["diff"]
    assert invoke(requested) == (0, expected.encode(), b"")
    for option in ("--run-id", "--receipt-sha256", "--packet-sha256", "--manifest-sha256",
                   "--forward-sha256", "--advisories-sha256", "--before-suite"):
        invalid = requested.copy()
        invalid[invalid.index(option) + 1] = "private-sentinel"
        code, out, err = invoke(invalid)
        assert code == 1 and not out and err.splitlines() == [b"Cleanup preview withheld."]
    code, out, err = invoke(requested + ["--show-diff"])
    assert code == 2 and not out and err.splitlines() == [b"Invalid protection review arguments."]
    for key, message in (("--after-regression", b"Regression result missing. Retain the guard."),
                         ("--before-suite", b"Suite result missing. Retain the guard.")):
        missing = retained.copy()
        missing[missing.index(key) + 1] = str(tmp_path / "missing.json")
        code, out, err = invoke(missing)
        assert code == 1 and not out and err.splitlines() == [message]
    inputs = clean["review_inputs"]
    mismatched = dict(inputs, before_suite=inputs["after_suite"])
    mismatch_options = _command(tmp_path, mismatched)
    mismatch_options.extend(retained[len(mismatch_options):])
    code, out, err = invoke(mismatch_options)
    assert code == 1 and not out and err.splitlines() == [b"Cleanup preview withheld."]
    baseline = json.loads(inputs["before_suite"][0])
    raw = json.dumps(dict(baseline, status="failed", exit_code=1)).encode()
    failed = dict(inputs, before_suite=(raw, api.checks._digest(raw)))
    failed_options = _command(tmp_path, failed)
    failed_options.extend(retained[len(failed_options):])
    code, out, err = invoke(failed_options)
    assert code == 1 and not out and err.splitlines() == [b"Original suite failed. Retain the guard."]
    _command(tmp_path, inputs)
    receipt = tmp_path / "receipt.json"
    _write(receipt, dict(_read(receipt), scanned_on="2000-01-01"))
    requested[requested.index("--receipt-sha256") + 1] = _digest(receipt)
    code, out, err = invoke(requested)
    assert code == 1 and not out and err.splitlines() == [b"Cleanup preview withheld."]
    for raw in (receipt.read_bytes(), b'{"private-sentinel":', b'{}'):
        receipt.write_bytes(raw)
        summary[summary.index("--receipt-sha256") + 1] = _digest(receipt)
        code, out, err = invoke(summary)
        assert code == 1 and not out and err.splitlines() == [b"Cleanup preview withheld."]
    code, out, err = invoke(retained)
    assert code == 1 and not out and err.splitlines() == [b"Cleanup preview withheld."]
