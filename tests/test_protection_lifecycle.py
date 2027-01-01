"""Executable offline rehearsal. Only authored test doubles run, never the scanned app."""
from difflib import unified_diff
import json

import pytest

from scripts import protection_cleanup, protection_cleanup_preview, protection_handoff, protection_rescan
from tests.test_protection_advice import LIMIT, snapshot
from tests.test_protection_checks import measured, rehearsal
from tests.test_protection_cleanup import _arguments, _reports
from tests.test_protection_cleanup_review import linked
from tests.test_protection_evidence import _read
from tests.test_protection_rescan import _attest, _scan, rescan
from tests.test_temporary_protection import PROTECTED, SOURCE


def test_lifecycle(tmp_path, measured, request, capsys):
    # The rehearsal fixture runs the advice CLI with a recorded choice.
    original, _ = measured
    assert (tmp_path / "decision.json").read_bytes() == LIMIT
    assert (original["candidate_dir"] / "candidate.py").read_bytes() == PROTECTED
    assert (original["root"] / original["source"]).read_bytes() == SOURCE

    partial = tmp_path / "partial"
    partial.mkdir()
    reports = _reports(partial, "mixed")
    reports.update(prior_report=original["risk_report"], prior_sha256=_read(original["risk_scope"])["summary_sha256"])
    assert protection_cleanup.main(_arguments(partial, reports)) == 1
    assert "Cleanup proposal withheld" in capsys.readouterr().err
    assert not (partial / "export").exists()
    assert (reports["root"] / reports["source"]).read_bytes() == PROTECTED

    # Only now upgrade both services, run retained checks and link the two owner packets.
    inputs = request.getfixturevalue("rescan")
    review = inputs["review_inputs"]
    assert json.loads(review["forward_packet"])["risk"] == "open"
    assert (review["root"] / review["source"]).read_bytes() == PROTECTED
    assert (inputs["candidate_root"] / review["source"]).read_bytes() == SOURCE
    for side in ("before", "after"):
        assert json.loads(review[side + "_suite"][0])["status"] == "passed"
        assert json.loads(review[side + "_regression"][0])["regression"] == "passed"

    _scan(inputs["candidate_root"], inputs["advisories"], inputs["report"])
    assert _read(inputs["report"] / "summary.json")["projects_scanned"] == 2
    evidence = _attest(inputs)  # Simulated host authentication, no independent signer.
    before = snapshot(tmp_path)
    assert protection_rescan.eligible(**evidence)
    preview = protection_cleanup_preview.preview(**evidence)
    assert preview["diff"] == "".join(unified_diff(
        PROTECTED.decode().splitlines(True), SOURCE.decode().splitlines(True), "a/web/audio.py", "b/web/audio.py"))
    result = protection_handoff.handoff(**evidence)
    assert result["project_numbers"] == [1, 2]
    assert result["owner_approval"] == result["merge"] == "pending"
    assert snapshot(tmp_path) == before

    with capsys.disabled():
        print("Recorded limit_bytes choice. Risk remains open. Partial upgrade held.")
        print("Both services upgraded. Exact inverse verified. Retained checks passed.")
        print("Offline rescan verified with simulated host authentication. Approval and merge pending.")


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-p", "no:cacheprovider", "-q", __file__]))
