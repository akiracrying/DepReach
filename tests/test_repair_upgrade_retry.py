import json

import pytest

from scripts import repair_upgrade_retry as api
from tests.test_fleet import offline
from tests.test_repair_adaptation_checks import pair, results
from tests.test_repair_upgrade_planner import authorize, case, failed, owner, repo

pytestmark = pytest.mark.usefixtures("offline")


def test_separate_retry(tmp_path, failed, results):
    job, option = case(tmp_path, failed, "call")
    option = authorize(job, option)
    retry = dict(job=job, options=[option], selection=owner(job, option),
                 checks={k: v for k, v in results.items() if k != "inputs"})
    first_job = dict(job, attempt_id="trial-0")
    recipe = tmp_path / "first.json"
    raw, pin = pair(dict(json.loads(option["recipe"].read_bytes()), new="earlier"))
    recipe.write_bytes(raw)
    failure = tmp_path / "first-failure.json"
    data, digest = pair(dict(json.loads(failed["failure"]), rule_sha256=pin))
    failure.write_bytes(data)
    other = authorize(first_job, dict(option, recipe=recipe, rule_sha256=pin, failure=failure, failure_sha256=digest))
    first = dict(job=first_job, options=[other], selection=owner(first_job, other), destination=tmp_path / "first")
    staged = api.planner.stage(**first)
    receipt = pair(dict(schema="depreach.upgrade-failed.v1", project_id=job["project_id"], attempt_id="trial-0",
                        selection_sha256=first["selection"][1], candidate_sha256=staged["adapted_sha256"],
                        status="failed"))
    assert api.compare(first, receipt, retry)["retry"]["rescan"] == "pending"
    for wrong in (dict(selection=first["selection"]), dict(job=first_job),
                  dict(checks=dict(retry["checks"], destination=first["destination"]))):
        with pytest.raises(ValueError):
            api.compare(first, receipt, retry | wrong)


def test_guidance():
    for reason in ("source_changed", "invalid_approval", "missing_evidence", "test_failed"):
        result = api.guidance(reason, 0)
        assert result["state"] == ("host_review" if reason == "test_failed" else "repair_inputs")
        assert api.guidance(reason, 1)["state"] == "exhausted"
    for reason, count in (("private log", 0), ("test_failed", True), ("test_failed", 2), ("test_failed", -1)):
        with pytest.raises(ValueError):
            api.guidance(reason, count)


from tests.test_repair_upgrade_planner import attempt, upgrade


def test_blocked(attempt):
    job, option = attempt
    row = dict(schema="depreach.upgrade-blocker.v1", project_id=job["project_id"], attempt_id=job["attempt_id"],
               revision=job["revision"], family=option["family"], failure_sha256=option["failure_sha256"],
               summary_sha256=json.loads(option["failure"].read_bytes())["summary_sha256"],
               reason="invalid_approval", retries_used=0)
    view = api.blocked(job, option, pair(row))
    assert view["reason"] == "invalid_approval" and "sample" not in json.dumps(view)
    for change in (dict(project_id="other"), dict(log="private"), dict(summary_sha256="b" * 64)):
        with pytest.raises(ValueError, match="^Blocked review withheld$"):
            api.blocked(job, option, pair(row | change))
