"""Offline operator rehearsal. Only authored test doubles simulate execution."""
import json

import pytest

from scripts import repair_diagnosis, repair_keyword_preview, repair_keyword_review
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_python_keyword_migrate import SOURCE
from tests.test_repair_adaptation_checks import pair
from tests.test_repair_keyword_checks import checks, scan, staged
from tests.test_repair_keyword_preview import command as preview_args
from tests.test_repair_keyword_review import command as review_args
from tests.test_repair_keyword_rule import upgrade
from tests.test_repair_keyword_selection import selected


@pytest.mark.usefixtures("offline")
@pytest.mark.parametrize("upgrade", [(SOURCE, "builtin")], indirect=True)
def test_keyword_workflow(selected, tmp_path, capsys, request):
    root, run = selected["root"], selected["run"]
    before = snapshot(root) | snapshot(run)
    diagnosis = repair_diagnosis.diagnose(run)
    assert diagnosis["diagnosis"] == "after_failed"
    ambiguous = tmp_path / "ambiguous.json"
    row, = json.loads(selected["catalog"].read_bytes())["rules"]
    raw, pin = pair(dict(schema="depreach.keyword-approvals.v1", rules=[row, row]))
    ambiguous.write_bytes(raw)
    conflict = dict(selected, recipes=selected["recipes"] * 2, catalog=ambiguous, catalog_sha256=pin)
    capsys.readouterr()
    assert repair_keyword_preview.main(preview_args(conflict) + ["--destination", str(tmp_path / "blocked")]) == 1
    assert not capsys.readouterr().out and not (tmp_path / "blocked").exists()

    # Build the approved candidate, simulate paired isolated results and run the offline inventory scan.
    evidence = request.getfixturevalue("scan")
    args = review_args(tmp_path, evidence)
    capsys.readouterr()
    assert repair_keyword_review.main(["handoff", *args]) == 0
    packet = json.loads(capsys.readouterr().out)
    assert packet["approval"] == "pending" and packet["original_risk"] == "open"
    results = evidence["checks"]
    failed = pair(dict(json.loads(results["adapted_regression"][0]), status="failed", exit_code=1))
    with pytest.raises(ValueError):
        repair_keyword_review.owner_packet(**dict(evidence, checks=dict(results, adapted_regression=failed)))
    assert snapshot(root) | snapshot(run) == before
    assert repair_diagnosis.diagnose(run) == diagnosis
    with capsys.disabled():
        print("Simulated runner, approval catalog and host pins. Offline inventory replayed.")
        print("Ambiguous selection and failed regression withheld. Valid change pending owner review.")
