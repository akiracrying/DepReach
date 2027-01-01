"""Offline walkthrough with an authored failure and simulated host authentication."""
import json

import pytest

from scripts import repair_adaptation_preview as api
from tests.test_ci import repo, write
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import digest, failed
from tests.test_repair_adaptation_checks import results
from tests.test_repair_adaptation_rescan import fresh


pytestmark = pytest.mark.usefixtures("offline")


@pytest.fixture
def command(tmp_path, fresh):
    checks = fresh["checks"]
    inputs = checks["inputs"]
    paths = dict(root=inputs["root"], run=inputs["run"], destination=checks["destination"], report=fresh["report"],
                 recipe=inputs["recipe"], upgraded=inputs["upgraded"], advisories=fresh["advisories"],
                 releases=fresh["releases"])
    for key, raw in dict(failure=inputs["failure"], receipt=fresh["receipt"],
                         **{k: checks[k][0] for k in api.review._RESULTS}).items():
        paths[key] = tmp_path / (key + ".json")
        paths[key].write_bytes(raw)
    manifest = dict(revision=inputs["revision"], run_id=fresh["run_id"],
                    pins={k: digest(paths[k]) for k in api._FILES}, **{k: checks[k] for k in api._CHECKS})
    paths["manifest"] = write(tmp_path / "host.json", manifest)
    paths["manifest_sha256"] = digest(paths["manifest"])
    return [v for k, p in paths.items() for v in ("--" + k.replace("_", "-"), str(p))]


def test_walkthrough(command, fresh, tmp_path, capsys):
    before = snapshot(tmp_path)
    capsys.readouterr()
    assert api.main(command) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == api.review.handoff(**fresh)
    assert json.loads(out)["operator_approval"] == "pending"
    assert snapshot(tmp_path) == before
    with capsys.disabled():
        print("Simulated runner and host. Upgrade failed. One rename checked. Offline rescan reviewed.")
        print("Declared pins only. Original risk open. Operator approval pending.")


def test_empty_stdout_on_invalid_evidence(command, tmp_path, capsys):
    capsys.readouterr()
    for flag in ("--manifest-sha256", "--original-suite", "--adapted-regression", "--failure", "--receipt"):
        args = command.copy()
        args[args.index(flag) + 1] = str(tmp_path / "private-sentinel")
        assert api.main(args) == 1
        assert capsys.readouterr() == ("", "Adaptation review withheld.\n")
    with pytest.raises(SystemExit) as exc:
        api.main(command + ["--run", "private-sentinel"])
    assert exc.value.code == 2 and capsys.readouterr() == ("", "Invalid adaptation review arguments.\n")
    (tmp_path / "adapted_suite.json").write_bytes(b"{}")
    assert api.main(command) == 1
    assert capsys.readouterr() == ("", "Adaptation review withheld.\n")
