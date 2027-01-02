import json

import pytest

from scripts import repair_upgrade_operator as api
from tests.test_fleet import offline
from tests.test_repair_adaptation_checks import pair
from tests.test_repair_upgrade_cli import command
from tests.test_repair_upgrade_review import (checks, comparison, failed, fresh, repo, results, reviewed,
                                              scan, selected, staged, upgrade)

pytestmark = pytest.mark.usefixtures("offline")


def operator_args(tmp_path, reviewed):
    folder = tmp_path / "host"
    folder.mkdir()
    raw, pin = reviewed["selection"]
    path = folder / "choice.json"
    path.write_bytes(raw)
    host = reviewed["checks"].copy()
    scan_inputs = reviewed["rescan"]
    args = ["--selection", str(path), "--selection-sha256", pin, "--destination", str(host.pop("destination"))]
    for key in ("report", "advisories", "releases"):
        args.extend(["--" + key, str(scan_inputs[key])])
    records = {key: host.pop(key) for key in api.repair_keyword_review.RESULTS}
    records["receipt"] = scan_inputs["receipt"], scan_inputs["receipt_sha256"]
    for key, (data, _) in records.items():
        (folder / (key + ".json")).write_bytes(data)
    raw, pin = pair(dict(host, run_id=scan_inputs["run_id"], pins={k: v[1] for k, v in records.items()}))
    (folder / "host.json").write_bytes(raw)
    return args + ["--evidence-dir", str(folder), "--host-sha256", pin, "--",
                   *command(reviewed["job"], reviewed["options"])]


def test_operator(tmp_path, reviewed, capsys):
    argv = operator_args(tmp_path, reviewed)
    capsys.readouterr()
    assert api.main(argv) == 0
    output = capsys.readouterr().out
    assert json.loads(output)["approval"] == "pending"
    assert all(s not in output for s in ("sample", "trial-1", "demo", "app.py", "/", "sha256"))
    path = tmp_path / "host/adapted_suite.json"
    path.write_bytes(b"private-sentinel")
    assert api.main(argv) == 2 and capsys.readouterr() == ("", "Upgrade verification withheld.\n")
    path.unlink()
    assert api.main(argv) == 2 and capsys.readouterr().out == ""


def test_rehearse(tmp_path, reviewed, capsys):
    from tests.test_ci_explain import snapshot
    from scripts import repair_upgrade_cli, repair_upgrade_review

    job, options = reviewed["job"], reviewed["options"]
    before = snapshot(job["root"])
    args = operator_args(tmp_path, reviewed)
    capsys.readouterr()
    assert repair_upgrade_cli.main(command(job, options)) == 0
    assert "Eligible migrations" in capsys.readouterr().out
    assert api.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["family"] == options[0]["family"] and result["approval"] == "pending"
    assert result["transitive"] == "unverified" and result["rescan"] == "verified"
    assert "Risk remains open" in repair_upgrade_review.draft(**reviewed)
    assert snapshot(job["root"]) == before


def test_conflicting_pair(tmp_path, upgrade):
    from scripts import repair_upgrade_planner as planner
    from tests.test_migration import RECIPE
    from tests.test_repair_upgrade_planner import authorize, case, owner
    from tests.test_ci_explain import snapshot

    job, keyword = case(tmp_path, upgrade, "keyword")
    original = json.loads(upgrade["failure"])
    rule, pin = pair(dict(RECIPE, old="render", sha256=original["source_sha256"]))
    path = tmp_path / "call.json"
    path.write_bytes(rule)
    del original["project_id"], original["attempt_id"]
    raw, digest = pair(dict(original, schema="depreach.rename-failure.v1", rule_sha256=pin))
    _, call = case(tmp_path, dict(upgrade, recipe=path, rule_sha256=pin, failure=raw, failure_sha256=digest), "call")
    options = [authorize(job, item) for item in (call, keyword)]
    before = snapshot(job["root"])
    assert planner.plan(job, options)["status"] == "owner_selection_required"
    for option in options:
        assert planner.select(job, options, owner(job, option))["family"] == option["family"]
    assert snapshot(job["root"]) == before
