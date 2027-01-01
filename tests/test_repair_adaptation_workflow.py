"""Run one authored upgrade through local selection, isolated evidence and review."""
import json

import pytest

from scripts import repair_adaptation_report as report, repair_diagnosis
from tests.test_ci import read, repo
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import SOURCE, digest, failed
from tests.test_repair_adaptation_checks import pair
from tests.test_repair_adaptation_preview import command
from tests.test_repair_adaptation_report import operator, options
from tests.test_repair_adaptation_rescan import fresh
from tests.test_repair_adaptation_selection import approved


@pytest.fixture
def results(tmp_path, failed):
    """Simulate host authentication only after selection staged the actual candidate."""
    destination = tmp_path / "attempt-trial-1"
    path = destination / "review.json"
    plan = read(path)
    before = read(failed["run"] / "verification.json")["before"]
    args = dict(inputs=failed, destination=destination, attempt_id="trial-1",
                suite_sha256=before["suite_sha256"], tests=before["tests"],
                environment_sha256="e" * 64, original_build_sha256="1" * 64, adapted_build_sha256="2" * 64)
    for side, identity in (("original", before["snapshot_sha256"]), ("adapted", plan["adapted_sha256"])):
        fields = dict(schema="depreach.rename-check.v1", attempt_id=args["attempt_id"], side=side,
                      revision=failed["revision"], snapshot_sha256=identity, review_sha256=digest(path),
                      environment_sha256=args["environment_sha256"], build_sha256=args[side + "_build_sha256"],
                      status="passed", exit_code=0, skipped=0)
        args[side + "_suite"] = pair(dict(fields, tests=args["tests"], suite_sha256=args["suite_sha256"]))
        args[side + "_regression"] = pair(dict(fields, tests=1, regression_sha256=plan["regression_sha256"]))
    return args


@pytest.mark.usefixtures("offline")
@pytest.mark.parametrize("failed", [(SOURCE, "builtin")], indirect=True)
def test_operator_workflow(tmp_path, failed, approved, request, capsys):
    original = snapshot(failed["root"]) | snapshot(failed["run"])
    diagnosis = repair_diagnosis.diagnose(failed["run"])
    assert diagnosis["diagnosis"] == "after_failed"
    selected, stage = operator(tmp_path, approved)
    capsys.readouterr()
    wrong = stage.copy()
    wrong[wrong.index("--attempt-id") + 1] = "not-approved"
    assert report.selection.main(wrong) == 1
    assert capsys.readouterr() == ("", "Selection withheld.\n")
    assert report.compare(selected=selected)["state"] == "no_change"
    assert report.selection.main(stage[:-2]) == 0
    assert json.loads(capsys.readouterr().out)["eligible"]
    assert report.selection.main(stage) == 0
    assert json.loads(capsys.readouterr().out)["staged"]
    assert report.compare(selected=selected)["state"] == "pending_verification"

    # Request the simulated results, real offline rescan and host manifest in that order.
    argv = request.getfixturevalue("command")
    capsys.readouterr()
    assert report.preview.main(argv) == 0
    assert json.loads(capsys.readouterr().out)["original_risk"] == "open"
    review = report.markdown(selected=selected, verification=options(argv))
    assert "3 tests per build" in review and "Operator approval is pending" in review
    assert repair_diagnosis.diagnose(failed["run"]) == diagnosis
    assert snapshot(failed["root"]) | snapshot(failed["run"]) == original
    with capsys.disabled():
        print("Simulated runner, host approvals and receipts. Unapproved attempt blocked.")
        print("Offline rescan complete for the declared pins. Original diagnosis unchanged.")
        print(review)
