"""Synthetic local suggestion walkthrough with simulated permission and approval."""
import json

import pytest

from scripts import repair_adaptation_suggestion_cli as cli
from tests.test_ci import repo
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import failed
from tests.test_repair_adaptation_checks import pair
from tests.test_repair_adaptation_selection import selection
from tests.test_repair_adaptation_suggestion import api, authorize, permitted


pytestmark = pytest.mark.usefixtures("offline")


def arguments(data):
    return [arg for key, value in data.items() for arg in ("--" + key.replace("_", "-"), str(value))]


def test_walkthrough(tmp_path, failed, permitted, capsysbinary):
    inputs = authorize(dict(permitted, project_id="demo"), project_id="demo")
    path = tmp_path / "permission.json"
    path.write_bytes(inputs["permission"])
    args = arguments(dict({k: v for k, v in inputs.items() if k != "opt_in"}, permission=path))
    original = snapshot(failed["root"]) | snapshot(failed["run"])
    capsysbinary.readouterr()
    with pytest.raises(SystemExit) as exc:
        cli.main(["request", *args])
    assert exc.value.code == 2 and not capsysbinary.readouterr().out
    args.append("--opt-in")
    assert cli.main(["request", *args]) == 0
    payload, err = capsysbinary.readouterr()
    assert not err and payload == api.encode_request(api.request(**inputs))
    request_pin = api._digest(payload)
    raw, pin = pair(dict(schema="depreach.rename-suggestion.v1", request_sha256=request_pin, new="new"))
    recorded = tmp_path / "recorded.json"
    recorded.write_bytes(raw)
    args += arguments(dict(request_sha256=request_pin, suggestion=recorded, suggestion_sha256=pin))
    assert cli.main(["review", *args]) == 0
    assert json.loads(capsysbinary.readouterr().out)["status"] == "pending_independent_review"
    assert cli.main(["review", *args, "--show-diff"]) == 0
    assert b"+    return demo.new(text)" in capsysbinary.readouterr().out

    # Only the independent fixture produces an approval and rule, never the recorded response.
    approved = selection(failed)
    catalog, receipt = tmp_path / "catalog.json", tmp_path / "failure.json"
    catalog.write_bytes(approved["catalog"])
    receipt.write_bytes(failed["failure"])
    args += arguments(dict(catalog=catalog, catalog_sha256=approved["catalog_sha256"],
                           failure=receipt, failure_sha256=failed["failure_sha256"], recipe=failed["recipe"]))
    before = snapshot(tmp_path)
    assert cli.main(["match", *args]) == 0
    assert json.loads(capsysbinary.readouterr().out)["status"] == "matches_independent_rule"
    assert snapshot(tmp_path) == before
    assert snapshot(failed["root"]) | snapshot(failed["run"]) == original
    recorded.write_bytes(b"private-sentinel")
    assert cli.main(["match", *args]) == 1
    assert capsysbinary.readouterr() == (b"", b"Suggestion withheld.\n")
    with capsysbinary.disabled():
        print("Simulated host grant, recorded suggestion and separate approval. No provider or project execution.")
        print("Permission required. Pending diff inspected. Catalog match verified. Nothing staged.")
