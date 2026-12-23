"""Pass generated watch inputs to the real adapter with local reports and in-memory registries."""
import io
import json

import pytest
import requests

from scripts import ci
from tests import test_ci_cargo as cargo
from tests.test_ci import advisory, read, release, write
from tests.test_ci_risk import _dist, _project
from tests.test_ci_setup import GH
from tests.test_ci_watch_setup import _POLICY, _PREVIOUS, _preview
from tests.test_component_setup import _snapshot, repo
from tests.test_fleet import offline
from tests.test_watch_action import _replay, runner
from tests.test_watch_event_cli import _records
from tests.test_watch_events import _day, _scan, _verify_digests


_EVENT = "release_metadata_available"
_REGISTRIES = {
    "npm": ("https://registry.npmjs.org/demo/1.1.0", "pkg:npm/demo@1.1.0"),
    "pypi": ("https://pypi.org/pypi/demo/1.3.0/json", "pkg:pypi/demo@1.3.0"),
    "cargo": ("https://index.crates.io/le/af/leaf", "pkg:cargo/leaf@1.2.1"),
}


def _inputs(repo, monkeypatch, capsys, event, sources):
    flags = [*GH, "--watch", event]
    for source in sources:
        flags.extend(["--watch-registry", source])
    _, _, stages = _preview(repo, monkeypatch, capsys, *flags)
    inputs = stages["watch"]["with"].copy()
    assert inputs.pop("previous") == _PREVIOUS
    return inputs


def _initial(runner):
    checkout = runner / "synthetic"
    checkout.mkdir()
    _project(checkout / "web", nested=True)
    (checkout / "api").mkdir()
    (checkout / "api/requirements.txt").write_bytes(b"demo==1.2.0\n")
    cargo._project(checkout / "cli", 4)
    db = write(runner / "alerts.json", [*_records(fix=True), advisory(), cargo._advisory()])
    previous = runner / "initial"
    assert ci.main([str(checkout), "--offline", "--advisories", str(db), "-o", str(previous)]) == 0
    findings = read(previous / "findings.json")
    assert len(findings) == 3
    assert len(next(row for row in findings if row["purl"] == "pkg:npm/demo@1.0.0")["component_refs"]) == 2
    checkout.rename(runner / "no-checkout")
    return previous


def _registries(monkeypatch, *, absent=(), unavailable=()):
    calls = []
    replies = {
        "npm": {"name": "demo", "version": "1.1.0", "dist": _dist("demo", "1.1.0")},
        "pypi": release(),
        "cargo": cargo._release("leaf", "1.2.1"),
    }
    urls = {url: name for name, (url, _) in _REGISTRIES.items()}

    def request(session, method, url, **kwargs):
        assert method == "GET" and url in urls and kwargs.get("json") is None
        assert not session.trust_env and not kwargs["allow_redirects"] and kwargs["stream"]
        name = urls[url]
        calls.append(name)
        if name in unavailable:
            raise requests.Timeout("private-input")
        response = requests.Response()
        response.status_code = 404 if name in absent else 200
        response.raw = io.BytesIO((json.dumps(replies[name]) + "\n").encode())
        return response

    monkeypatch.setattr(requests.Session, "request", request)
    return calls


def _check_open(report):
    summary = read(report / "summary.json")
    assert summary["findings"] == 3 and not summary["applied"] and not summary.get("delivery")
    for project in summary["projects"]:
        assert project["update"] == "not_requested"
        folder = report / project["artifacts"]
        assert not (folder / "proposal.json").exists()
        risk, = read(folder / "open-risks.json")
        assert risk["status"] == "open" and risk["fix_status"] == "candidate"
    assert not read(report / "diff.json")["resolved"]


@pytest.mark.parametrize("event,sources", [
    ("any", ()), (_EVENT, ("npm",)), (_EVENT, ("pypi",)), (_EVENT, ("cargo",)),
    ("any", ("npm", "pypi", "cargo")), ("severity_changed", ("npm", "cargo")),
])
def test_registry_selection_is_per_recheck_and_events_keep_risks_open(repo, runner, monkeypatch, capsys, event, sources):
    inputs = _inputs(repo, monkeypatch, capsys, event, sources)
    original = _initial(runner)
    calls = _registries(monkeypatch)
    matched = {_EVENT: len(sources)} if sources and event in (_EVENT, "any") else {}
    first = _replay(runner, monkeypatch, previous=original, code=int(bool(matched)), events=len(sources), **inputs)
    assert sorted(calls) == sorted(sources)
    state = read(first / "watch.json")
    assert state["event_policy"]["matched"] == matched
    assert {row["target_purl"] for row in state["events"]} == {_REGISTRIES[name][1] for name in sources}
    assert all(row["kind"] == _EVENT and row["verification"] == "not_run" and row["status"] == "open"
               for row in state["events"])
    _check_open(first)

    # A previous grant cannot authorize a new request. Keep event identities so restoring
    # the grant on the following run does not repeat already announced versions.
    calls.clear()
    quiet = _replay(runner, monkeypatch, previous=first, fail_on_event="any")
    assert calls == [] and read(quiet / "watch.json")["release_checks"] == []
    repeat = _replay(runner, monkeypatch, previous=quiet, **inputs)
    assert sorted(calls) == sorted(sources)
    assert read(repeat / "summary.json")["reported_releases"] == sorted(row["id"] for row in state["events"])
    _check_open(repeat)


def test_absent_release_then_lookup_failure_then_first_available_metadata(repo, runner, monkeypatch, capsys):
    inputs = _inputs(repo, monkeypatch, capsys, _EVENT, ["npm"])
    previous = _initial(runner)
    for option, status, code in [("absent", "release_not_found", 0), ("unavailable", "release_lookup_failed", 3)]:
        calls = _registries(monkeypatch, **{option: ["npm"]})
        previous = _replay(runner, monkeypatch, previous=previous, code=code, **inputs)
        assert calls == ["npm"]
        check, = read(previous / "watch.json")["release_checks"]
        assert check["status"] == status
        assert read(previous / "summary.json")["reported_releases"] == []
        _check_open(previous)
    _registries(monkeypatch)
    found = _replay(runner, monkeypatch, previous=previous, code=1, events=1, **inputs)
    assert read(found / "watch.json")["event_policy"]["matched"] == {_EVENT: 1}
    _check_open(found)


def test_generated_policy_reaches_recheck_and_expires_once(repo, runner, monkeypatch, capsys):
    _, _, stages = _preview(repo, monkeypatch, capsys, *GH, "--watch", "mitigation_expired", "--watch-mitigations")
    original, records, _ = _scan(runner, monkeypatch)
    write(runner / "alerts.json", records)
    policy = runner / "depreach-mitigations.json"
    assert stages["scan"]["with"]["mitigations"] == _POLICY
    values = stages["watch"]["with"].copy()
    assert values.pop("previous") == _PREVIOUS and values.pop("mitigations") == _POLICY
    monkeypatch.setenv("POLICY", (runner / "policy.json").read_text(encoding="utf-8"))
    exec(compile(stages["mitigations"]["run"], "generated policy step", "exec"), {})
    _verify_digests(original, policy)
    before = _snapshot(original)
    _day(monkeypatch, 2)
    expired = _replay(runner, monkeypatch, previous=original, mitigations=policy, events=1, code=1, **values)
    event, = read(expired / "watch.json")["events"]
    assert event["kind"] == "mitigation_expired" and "private-" not in str(event)
    repeat = _replay(runner, monkeypatch, previous=expired, mitigations=policy, **values)
    _verify_digests(repeat, policy)
    risk, = read(repeat / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["mitigation_status"] == "expired"
    assert _snapshot(original) == before
