import json
from datetime import datetime, timezone

from scripts import protection_followup_cli as cli
from tests.test_protection_followup import baseline, installed, linked, measured, rehearsal, reviewed


def _args(tmp_path, baseline, installed):
    args = ["--at", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "--prior-report", str(baseline["prior_report"]), "--observed-sha256", installed["observed_sha256"]]
    for key in ("packet", "approval", "receipt", "scope", "after_suite"):
        path = tmp_path / (key + ".input")
        name = "--" + key.replace("_", "-")
        args.extend([name, str(path)])
        if key in ("scope", "after_suite"):
            path.write_bytes(baseline["scope"] if key == "scope" else installed[key])
        else:
            path.write_bytes(installed[key][0])
            args.extend([name + "-sha256", installed[key][1]])
    return args


def test_cli_withholds_stale_mixed_and_private_inputs(tmp_path, baseline, installed, capsys):
    args = _args(tmp_path, baseline, installed)
    capsys.readouterr()
    assert cli.main(args) == 0
    assert "Risk remains open" in capsys.readouterr().out
    assert cli.main(args + ["--json"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["next_check"] == "check_upstream"
    assert "media-team" not in out and str(tmp_path) not in out
    stale = args.copy()
    stale[stale.index("--observed-sha256") + 1] = "e" * 64
    early = args.copy()
    early[1] = "2001-01-01T00:00:00Z"
    for invalid in (early, stale, args + ["--scope", "private"], args + ["--latest", "private"]):
        assert cli.main(invalid) == 2
        result = capsys.readouterr()
        assert result.out == "" and result.err == "Protection follow-up withheld.\n"
    (tmp_path / "receipt.input").write_bytes(b"private log")
    assert cli.main(args) == 2
    assert "private" not in capsys.readouterr().err


def test_rehearse_followup_through_pending_removal(tmp_path, linked, capsys):
    from scripts.protection_followup import follow_up
    from tests.test_protection_advice import snapshot
    from tests.test_protection_followup import _linked_inputs, _scan

    args = _linked_inputs(linked)
    evidence = args["evidence"]
    mixed = _scan(tmp_path / "mixed", "mixed")
    roots = [tmp_path / "app", mixed["root"], linked["root"]]
    before = [snapshot(root) for root in roots]
    options = _args(tmp_path, args, evidence) + ["--json"]
    capsys.readouterr()

    def view(argv):
        assert cli.main(argv) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["risk"] == "open" and result["removal"] == "unapproved"
        return result

    # Select by flag so the rehearsal documents the five necessary inputs.
    pending = ["--json"]
    for flag in ("--packet", "--packet-sha256", "--scope", "--prior-report", "--at"):
        pos = options.index(flag)
        pending.extend(options[pos:pos + 2])
    assert view(pending)["approval"] == "pending"
    original = tmp_path / "snapshot.json"
    from tests.test_protection_evidence import _digest

    no_fix = view(options + ["--latest", str(original), "--latest-sha256", _digest(original)])
    assert no_fix["upstream"] == "no_documented_fix" and no_fix["application"] == "verified"
    expired = options.copy()
    expired[1] = "2099-02-01T00:00:00Z"
    assert view(expired)["next_check"] == "review_protection"
    release = options + ["--latest", str(linked["snapshot"]), "--latest-sha256", args["latest"][1]]
    assert view(release)["next_check"] == "upgrade_and_rescan"
    for scan, action in ((mixed, "upgrade_and_rescan"), (args["scan"], "verify_inverse_and_regression")):
        command = release.copy()
        for key in ("root", "source", "current_report", "current_sha256", "scanned_on"):
            command.extend(["--" + key.replace("_", "-"), str(scan[key])])
        result = view(command)
        assert result["next_check"] == action
        assert len(result["copies"]) == 2
        command[-1] = "2001-01-01"
        assert cli.main(command) == 2 and capsys.readouterr().out == ""
    final = follow_up(**args, inverse=linked)
    assert final["next_check"] == "request_removal_approval" and final["removal"] == "unapproved"
    assert before == [snapshot(root) for root in roots]
