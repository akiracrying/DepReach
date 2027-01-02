"""Exercise the offline CLI on the same protection, both copies and the inverse review."""
import json
import sys

import depreach
from scripts import protection_cleanup_preview, protection_followup_cli
from tests.test_protection_advice import snapshot
from tests.test_protection_checks import measured, rehearsal
from tests.test_protection_cleanup_review import _command, linked
from tests.test_protection_evidence import _digest, _read
from tests.test_protection_followup import _linked_inputs, _scan
from tests.test_protection_followup_cli import _args
from tests.test_protection_rescan import _attest, rescan
from tests.test_temporary_protection import PROTECTED, SOURCE


def test_offline_review_journey(tmp_path, rescan, capsys, monkeypatch):
    # The rehearsal fixture rejects subprocesses, sockets and provider requests.
    # Exercise the actual CLI parsers in-process, using authored host receipts.
    inputs = rescan["review_inputs"]
    follow = _linked_inputs(inputs)
    options = _args(tmp_path, follow, follow["evidence"]) + ["--json"]
    mixed = _scan(tmp_path / "mixed", "mixed")
    capsys.readouterr()

    def read_cli(main, argv, expected=0):
        before = snapshot(tmp_path)
        assert main(argv) == expected
        streams = capsys.readouterr()
        assert before == snapshot(tmp_path)
        if expected:
            assert streams.err == "Cleanup preview withheld.\n" and not streams.out
            return
        assert not streams.err
        return streams.out if "--show-diff" in argv else json.loads(streams.out)

    original = tmp_path / "snapshot.json"
    no_fix = read_cli(protection_followup_cli.main, options + [
        "--latest", str(original), "--latest-sha256", _digest(original)])
    assert no_fix["application"] == "verified" and no_fix["upstream"] == "no_documented_fix"
    assert no_fix["risk"] == "open" and no_fix["removal"] == "unapproved"
    release = options + ["--latest", str(inputs["snapshot"]), "--latest-sha256", follow["latest"][1]]
    assert read_cli(protection_followup_cli.main, release)["next_check"] == "upgrade_and_rescan"

    def inventory(scan):
        args = release.copy()
        for key in ("root", "source", "current_report", "current_sha256", "scanned_on"):
            args.extend(["--" + key.replace("_", "-"), str(scan[key])])
        result = read_cli(protection_followup_cli.main, args)
        assert result["risk"] == "open" and result["removal"] == "unapproved"
        return result["next_check"], [item["upgrade"] for item in result["copies"]]

    assert inventory(mixed) == ("upgrade_and_rescan", ["verified", "needed"])
    assert inventory(follow["scan"]) == ("verify_inverse_and_regression", ["verified", "verified"])

    def preview(root, report, expected):
        before = snapshot(root)
        monkeypatch.setattr(sys, "argv", ["depreach", "ci", str(root), "--offline", "--advisories",
                                          str(rescan["advisories"]), "--require-complete",
                                          "--fail-on", "any", "-o", str(report)])
        assert depreach.main() == expected
        capsys.readouterr()
        assert snapshot(root) == before
        summary = _read(report / "summary.json")
        assert summary["projects_scanned"] == 2 and summary["exit_code"] == expected
        attested = _attest(dict(rescan, candidate_root=root, report=report))
        args = _command(tmp_path, inputs)
        for key in ("packet", "receipt"):
            path = tmp_path / (key + ".json")
            path.write_bytes(attested[key])
            args.extend(["--" + key, str(path), "--" + key + "-sha256", _digest(path)])
        return args + ["--candidate-root", str(root), "--rescan-report", str(report),
                       "--advisories", str(rescan["advisories"]), "--advisories-sha256",
                       _digest(rescan["advisories"]), "--run-id", rescan["run_id"]]

    protected = inputs["root"] / inputs["source"]
    assert protected.read_bytes() == PROTECTED
    candidate = rescan["candidate_root"]
    assert (candidate / inputs["source"]).read_bytes() == SOURCE
    # A freshly pinned scan of a candidate with the worker still affected must withhold removal.
    worker = candidate / "worker/uv.lock"
    upgraded = worker.read_bytes()
    worker.write_bytes((mixed["root"] / "worker/uv.lock").read_bytes())
    partial = tmp_path / "partial"
    refused = preview(candidate, partial, 1)
    assert [row["manifest"] for row in _read(partial / "findings.json")] == ["worker/uv.lock"]
    read_cli(protection_cleanup_preview.main, refused + ["--show-diff"], 1)
    worker.write_bytes(upgraded)
    ready = preview(candidate, rescan["report"], 0)
    assert _read(rescan["report"] / "findings.json") == []
    decision = read_cli(protection_cleanup_preview.main, ready)
    assert decision == {"recommendation": "recommend_owner_review", "approval": "outstanding"}
    diff = read_cli(protection_cleanup_preview.main, ready + ["--show-diff"])
    assert diff == _read(inputs["candidate_dir"] / "review.json")["diff"]
    handoff = read_cli(protection_cleanup_preview.main, ready + ["--handoff"])
    assert handoff["project_numbers"] == [1, 2] and "diff" not in handoff
    assert handoff["owner_approval"] == handoff["merge"] == "pending"
    assert handoff["summary_sha256"] == _digest(rescan["report"] / "summary.json")
    assert protected.read_bytes() == PROTECTED
