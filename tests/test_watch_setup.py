"""Check the generated monitor and its local steps without invoking GitHub."""
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from scripts import ci_setup, watch_setup
from tests.test_ci_setup import ACTION, CHECKOUT, COMMIT, offline


_MODE = "${{ steps.history.outputs.mode }}"
_TOKEN = "${{ github.token }}"
_DOWNLOAD = "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131"


def _workflow(*, daily=False, events=("new_advisory",), complete=False, threshold="never",
              registries=(), mitigations=False):
    args = SimpleNamespace(action_sha=COMMIT.upper(), daily=daily, watch=list(events),
                           require_complete=complete, fail_on=threshold, watch_registry=list(registries),
                           watch_mitigations=mitigations)
    document = watch_setup.github(args)
    text = yaml.dump(document, Dumper=ci_setup._WorkflowDumper, sort_keys=False, width=160)
    parsed = yaml.safe_load(text)
    assert parsed == document
    return parsed


@pytest.mark.parametrize("daily", [False, True])
def test_monitor_on_default_branch_only_and_no_project_writes(daily):
    doc = _workflow(daily=daily)
    triggers = doc["on"]
    assert set(triggers) == ({"workflow_dispatch", "schedule"} if daily else {"workflow_dispatch"})
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert set(inputs) == {"fresh"} and inputs["fresh"]["type"] == "boolean"
    assert inputs["fresh"]["default"] is False
    event = "github.event_name == 'workflow_dispatch'"
    if daily:
        assert triggers["schedule"] == [{"cron": "37 5 * * *"}]
        event = f"({event} || github.event_name == 'schedule')"
    assert doc["concurrency"] == {"group": "depreach-watch-${{ github.repository }}", "cancel-in-progress": False}
    assert doc["permissions"] == {"contents": "read", "actions": "read"}
    assert set(doc["jobs"]) == {"monitor"}
    job = doc["jobs"]["monitor"]
    assert job["runs-on"] == "ubuntu-latest" and "permissions" not in job
    assert job["if"] == (event + " && github.server_url == 'https://github.com' && github.ref_type == 'branch' && "
                         "github.ref_name == github.event.repository.default_branch")
    assert "continue-on-error" not in str(doc)


@pytest.mark.parametrize(("events", "complete", "threshold"), [
    (["any"], False, "never"), (["new_advisory", "severity_changed"], True, "high"),
])
def test_one_exact_artifact_or_one_fresh_scan(events, complete, threshold):
    doc = _workflow(events=events, complete=complete, threshold=threshold)
    history, validate, download, watch, checkout, scan, confirm = doc["jobs"]["monitor"]["steps"]
    assert history == {"id": "history", "uses": "akiracrying/DepReach/history@" + COMMIT, "with": {
        "github-token": _TOKEN, "fresh": "${{ inputs.fresh && 'true' || 'false' }}",
    }}
    run_id = "${{ steps.history.outputs.run-id }}"
    artifact_id = "${{ steps.history.outputs.artifact-id }}"
    assert validate["env"] == {"MODE": _MODE, "RUN_ID": run_id, "ARTIFACT_ID": artifact_id}
    assert download["if"] == watch["if"] == "steps.history.outputs.mode == 'watch'"
    assert download["uses"] == _DOWNLOAD
    assert download["with"] == {
        "github-token": _TOKEN, "run-id": run_id, "artifact-ids": artifact_id,
        "merge-multiple": "true", "path": "${{ runner.temp }}/previous",
    }
    policy = {"require-complete": "true"} if complete else {}
    assert watch["id"] == "watch" and watch["uses"] == "akiracrying/DepReach/watch@" + COMMIT
    assert watch["with"] == {"previous": download["with"]["path"], "fail-on-event": ",".join(events), **policy}
    assert checkout["if"] == scan["if"] == "steps.history.outputs.mode == 'scan'"
    assert checkout["uses"] == CHECKOUT
    assert checkout["with"] == {"persist-credentials": False, "ref": "${{ github.sha }}"}
    assert scan["id"] == "scan" and scan["uses"] == ACTION
    assert scan["with"] == {"fail-on": threshold, **policy}
    assert confirm["env"] == {"MODE": _MODE, "SCAN_ID": "${{ steps.scan.outputs.artifact-id }}",
                              "WATCH_ID": "${{ steps.watch.outputs.artifact-id }}"}
    for step in (validate, confirm):
        assert "if" not in step and "${{" not in step["run"]
        assert step["shell"] == "python3 -I -S {0}" and step["working-directory"] == "${{ runner.temp }}"


def _guard(monkeypatch, step, **env):
    assert env.keys() == step["env"].keys()
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    # Only the authored, constant Python steps. No shell, actions or project code.
    exec(compile(step["run"], "depreach-watch.yml", "exec"), {})


@pytest.mark.parametrize(("daily", "registries", "mitigations"), [
    (False, ["pypi"], False), (True, ["npm", "cargo"], False),
    (False, [], True), (True, ["cargo", "npm", "pypi"], True),
])
def test_watch_only_registries_and_shared_opt_in_policy(daily, registries, mitigations):
    events = (["release_metadata_available"] if registries else []) + (["mitigation_expired"] if mitigations else [])
    doc = _workflow(daily=daily, events=events, complete=True, registries=registries, mitigations=mitigations)
    steps = doc["jobs"]["monitor"]["steps"]
    assert ("schedule" in doc["on"]) == daily
    _, validate, *prepare, download, watch, checkout, scan, _ = steps
    assert validate["env"]["MODE"] == _MODE
    assert download["uses"] == _DOWNLOAD and checkout["uses"] == CHECKOUT
    shared = {"require-complete": "true"}
    if mitigations:
        step, = prepare
        assert step["id"] == "mitigations" and "if" not in step
        assert step["env"] == {"POLICY": "${{ vars.DEPREACH_MITIGATIONS }}"}
        assert step["shell"] == "python3 -I -S {0}" and step["working-directory"] == "${{ runner.temp }}"
        assert "${{" not in step["run"] and "GITHUB_OUTPUT" not in step["run"]
        assert str(doc).count("vars.DEPREACH_MITIGATIONS") == 1
        shared["mitigations"] = "${{ runner.temp }}/depreach-mitigations.json"
    else:
        assert not prepare and "DEPREACH_MITIGATIONS" not in str(doc)
    assert scan["with"] == {"fail-on": "never", **shared}
    assert watch["with"] == {
        "previous": download["with"]["path"], "fail-on-event": ",".join(events),
        **shared, **{"allow-" + name: "true" for name in registries},
    }


def _policy(size):
    # Keep the character count below Windows' environment variable limit even at 32 KiB.
    raw = ' {\r\n"owner":"private-${{ github.token }}-' + "é" * 15000 + '"}\r\n'
    return raw + " " * (size - len(raw.encode("utf-8")))


def test_prepare_preserves_exact_utf8_at_limit_and_never_overwrites(tmp_path, monkeypatch, capsys):
    step = _workflow(mitigations=True)["jobs"]["monitor"]["steps"][2]
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path.resolve()))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    text = _policy(32 * 1024)
    _guard(monkeypatch, step, POLICY=text)
    path, = tmp_path.iterdir()
    assert path.name == "depreach-mitigations.json"
    assert path.read_bytes() == text.encode("utf-8") and path.stat().st_size == 32 * 1024
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(SystemExit, match="Cannot prepare the mitigation policy"):
        _guard(monkeypatch, step, POLICY='{"schema_version":1,"mitigations":[]}')
    assert path.read_bytes() == text.encode("utf-8")
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("text", [
    "", " ", "{}", "[]", "true", "null", '"private"', '{"private":', '{"a":1,"a":2}',
    r'{"a":[{"private":1,"\u0070rivate":2}]}', '{"a":NaN}', '{"a":Infinity}',
    pytest.param(_policy(32 * 1024 + 1), id="too-many-utf8-bytes"),
])
def test_invalid_policy_fails_privately_before_creating_any_file(tmp_path, monkeypatch, capsys, text):
    step = _workflow(mitigations=True)["jobs"]["monitor"]["steps"][2]
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path.resolve()))
    with pytest.raises(SystemExit) as exc:
        _guard(monkeypatch, step, POLICY=text)
    assert str(exc.value) == "Cannot prepare the mitigation policy." and exc.value.__suppress_context__
    assert not list(tmp_path.iterdir()) and capsys.readouterr() == ("", "")


def test_history_guard_rejects_missing_ambiguous_or_imprecise_ids(monkeypatch):
    step = _workflow()["jobs"]["monitor"]["steps"][1]

    def select(mode, run, artifact):
        _guard(monkeypatch, step, MODE=mode, RUN_ID=run, ARTIFACT_ID=artifact)

    select("watch", str(2**53 - 1), "7")
    select("scan", "", "")
    for bad in ("", "0", "09", "1.5", "-1", "1,2", "2\n", "４", " 12", str(2**53), "1" * 10000):
        with pytest.raises(SystemExit, match="Expected one previous"):
            select("watch", "123", bad)
        with pytest.raises(SystemExit, match="Expected one previous"):
            select("watch", bad, "456")
    for args in (("", "", ""), ("WATCH", "1", "2"), ("scan", "1", ""), ("scan", "", "2"), ("scan", "1", "2")):
        with pytest.raises(SystemExit, match="Unexpected history"):
            select(*args)


@pytest.mark.parametrize("mode", ["watch", "scan"])
def test_upload_guard_requires_receipt_from_the_selected_action(monkeypatch, mode):
    root = Path(__file__).resolve().parents[1]
    action = yaml.safe_load((root / ("action.yml" if mode == "scan" else "watch/action.yml")).read_bytes())
    assert action["outputs"]["artifact-id"]["value"] == "${{ steps.upload.outputs.artifact-id }}"
    upload, = [s for s in action["runs"]["steps"] if s.get("id") == "upload"]
    assert upload["uses"].startswith("actions/upload-artifact@")
    step = _workflow()["jobs"]["monitor"]["steps"][-1]

    def confirm(selected, other):
        scan, watch = (selected, other) if mode == "scan" else (other, selected)
        _guard(monkeypatch, step, MODE=mode, SCAN_ID=scan, WATCH_ID=watch)

    confirm("123", "")
    for args in (("", ""), ("0", ""), ("invalid", ""), ("", "1"), ("123", "4")):
        with pytest.raises(SystemExit, match="could not confirm"):
            confirm(*args)
