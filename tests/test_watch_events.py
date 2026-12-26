"""Synthetic changes to an immutable inventory and its optional review policy."""
import hashlib
import json
from datetime import datetime, timezone

import pytest

from scripts import ci, ci_diff, mitigations, watch
from scripts.watch_events import compare_project, severity
from tests.test_watch import advisory, previous, read, recheck, release, write


GHSA = "GHSA-AAAA-BBBB-CCCC"
CVE = "CVE-2099-0112"
PURL = "pkg:pypi/demo@1.0"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No network in replay tests")

    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("socket.socket.connect", forbidden)


def _severity(level, identifier="TEST-1", **other):
    return advisory(identifier, database_specific={"severity": level}, **other)


def _policy(advisory_id=GHSA, **fields):
    entry = {"purl": PURL, "advisory": advisory_id, "upstream": "no_fix_available",
             "owner": "private-owner", "reference": "https://private-link.invalid/advisory",
             "review_by": "2031-02-01", "measures": ["private-measure"], **fields}
    return {"schema_version": 1, "mitigations": [entry]}


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_digests(folder, policy):
    summary = read(folder / "summary.json")
    assert summary["mitigations_sha256"] == _hash(policy)
    assert summary["findings_sha256"] == _hash(folder / "findings.json")
    for project in summary["projects"]:
        assert project["open_risks_sha256"] == _hash(folder / project["artifacts"] / "open-risks.json")


def _legacy(folder):
    summary = read(folder / "summary.json")
    summary.pop("findings_sha256", None)
    summary.pop("mitigations_sha256", None)
    for project in summary["projects"]:
        project.pop("open_risks_sha256", None)
    write(folder / "summary.json", summary)


def _day(monkeypatch, day):
    class Clock:
        @staticmethod
        def now(tz):
            assert tz == timezone.utc
            return datetime(2031, 2, day, tzinfo=tz)

    monkeypatch.setattr(watch, "datetime", Clock)
    monkeypatch.setattr(mitigations, "datetime", Clock)


def _scan(tmp_path, monkeypatch, *, projects=1):
    _day(monkeypatch, 1)
    root = tmp_path / "source"
    for index in range(projects):
        project = root / str(index)
        project.mkdir(parents=True)
        (project / "requirements.txt").write_bytes(b"demo==1.0\n")
    policy = write(tmp_path / "policy.json", _policy(GHSA.lower()))
    records = [_severity("LOW", aliases=[GHSA])]
    db = write(tmp_path / "db.json", records)
    folder = tmp_path / "scan"
    options = ["--mitigations", str(policy)]
    assert ci.main([str(root), "--offline", "--advisories", str(db), *options, "-o", str(folder)]) == 0
    assert read(folder / "project-0001/open-risks.json")[0]["mitigation_status"] == "active"
    _verify_digests(folder, policy)
    return folder, records, options


def test_severity_changes_include_both_directions_of_an_explicit_unknown(previous):
    first, state = recheck(previous, [_severity("important")])
    event, = state["events"]
    assert (event["kind"], event["previous_severity"], event["severity"]) == ("severity_changed", "UNKNOWN", "HIGH")
    second, state = recheck(first, [advisory()], "again")
    event, = state["events"]
    assert (event["previous_severity"], event["severity"]) == ("HIGH", "UNKNOWN")
    _, state = recheck(second, [advisory()], "same")
    assert not state["events"]


def test_legacy_missing_or_malformed_severity_is_not_an_observation(previous):
    _legacy(previous)
    path = previous / "findings.json"
    old = read(path)
    old[0].pop("severity")
    write(path, old)
    _, state = recheck(previous, [_severity("HIGH")])
    assert not state["events"]
    old[0]["severity"] = "private-details"
    write(path, old)
    folder, state = recheck(previous, [], "withdrawn")
    assert [event["kind"] for event in state["events"]] == ["advisory_unconfirmed"]
    assert all("private-details" not in p.read_text(encoding="utf-8") for p in folder.rglob("*.json"))
    assert severity({"source": "vdb", "severity": None}) == "UNKNOWN"
    assert severity({"source": "osv", "severity": None}) is None


def test_disjoint_aliases_become_one_event_by_highest_level_and_are_stable(previous):
    records = [_severity("LOW", "A", aliases=["TEST-1"]), _severity("HIGH", "B")]
    first, _ = recheck(previous, records)
    merged = [_severity("CRITICAL", "X", aliases=["A", "B", CVE])]
    second, state = recheck(first, merged, "merged")
    event, = state["events"]
    assert (event["previous_severity"], event["severity"], event["cve"]) == ("HIGH", "CRITICAL", CVE)
    _, state = recheck(second, [_severity("CRITICAL", "B", aliases=["X"])], "renamed")
    assert not state["events"]


def test_incomplete_lookups_do_not_shift_the_reported_severity(previous):
    gap = advisory("TEST-extra")
    gap["affected"][0]["ranges"][0]["type"] = "GIT"
    first, state = recheck(previous, [gap, _severity("HIGH")], code=3)
    assert state["status"] == "incomplete" and not state["events"]
    _, state = recheck(first, [_severity("CRITICAL")], "complete")
    assert not state["events"]


def test_alias_on_another_installation_version_cannot_hide_a_new_advisory():
    def row(identifier, purl=PURL, aliases=()):
        data = {"manifest": "inventory.cdx.json", "purl": purl, "cve": identifier, "aliases": list(aliases),
                "severity": "LOW", "component_refs": [purl]}
        return {**data, "fingerprint": ci_diff.fingerprint(data)}

    bridge = row("X", "pkg:pypi/demo@1.2", aliases=["A", "B"])
    events, risks, pending = compare_project(
        [row("A"), bridge], [row("B"), bridge], [], {}, previous={}, policy=None, today="2031-02-01",
        old_complete=True, complete=True)
    assert {(e["kind"], e["cve"]) for e in events} == {("new_advisory", "B"), ("advisory_unconfirmed", "A")}
    assert pending == [row("A")] and len(risks) == 3


def test_all_changes_group_aliases_per_manifest_and_do_not_leak_policy(tmp_path, monkeypatch):
    folder, records, options = _scan(tmp_path, monkeypatch, projects=2)
    same, state = recheck(folder, records, options=options)
    assert not state["events"]  # The entire review date is valid in UTC.
    _day(monkeypatch, 2)
    changed = [_severity("MODERATE", "OTHER", aliases=[GHSA, CVE], fix="1.1"),
               _severity("HIGH", "TEST-2", aliases=[CVE], fix="1.1")]
    options += ["--releases", str(write(tmp_path / "pypi.json", release()))]
    next_run, state = recheck(same, changed, "expired", options=options)
    _verify_digests(next_run, tmp_path / "policy.json")
    assert "private-" not in json.dumps(state)
    assert len({e["id"] for e in state["events"]}) == len(state["events"]) == 8
    for index in range(2):
        events = {e["kind"]: e for e in state["events"] if e["manifest"] == f"{index}/requirements.txt"}
        assert set(events) == {"severity_changed", "mitigation_expired", "fix_hints_changed",
                               "release_metadata_available"}
        assert all(e["status"] == "open" for e in events.values())
        assert events["severity_changed"]["previous_severity"] == "LOW"
        assert events["severity_changed"]["severity"] == "HIGH"
        expired = events["mitigation_expired"]
        assert expired["cve"] == CVE
        assert (expired["previous_mitigation_status"], expired["mitigation_status"]) == ("active", "expired")
        risk, = read(next_run / f"project-{index + 1:04d}/open-risks.json")
        assert risk["status"] == "open" and risk["mitigation_status"] == "expired"
        assert risk["next_action"]["kind"] == "review_expired_mitigation"
    _, repeat = recheck(next_run, changed[::-1], "repeated", options=options)
    assert not repeat["events"]


def test_expiration_while_unconfirmed_keeps_prior_severity_and_never_resolves(tmp_path, monkeypatch):
    folder, _, options = _scan(tmp_path, monkeypatch)
    first, state = recheck(folder, [], options=options)
    assert [e["kind"] for e in state["events"]] == ["advisory_unconfirmed"]
    assert read(first / "summary.json")["unconfirmed"][0]["severity"] == "LOW"
    _day(monkeypatch, 2)
    second, state = recheck(first, [], "expired", options=options)
    assert [e["kind"] for e in state["events"]] == ["mitigation_expired"]
    assert state["unconfirmed"] == 1 and not read(second / "diff.json")["resolved"]
    risk, = read(second / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["mitigation_status"] == "expired"
    third, repeat = recheck(second, [], "repeat", options=options)
    assert not repeat["events"] and repeat["unconfirmed"] == 1
    _, returned = recheck(third, [_severity("HIGH", GHSA)], "returned", options=options)
    assert [e["kind"] for e in returned["events"]] == ["severity_changed"]
    assert returned["events"][0]["previous_severity"] == "LOW" and returned["unconfirmed"] == 0


@pytest.mark.parametrize("legacy", [False, True])
def test_known_policy_must_be_resupplied_before_a_provider_call(tmp_path, monkeypatch, legacy):
    folder, records, _ = _scan(tmp_path, monkeypatch)
    if legacy:
        _legacy(folder)
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("provider before policy"))
    output, state = recheck(folder, records, code=4)
    assert state["error"]["stage"] == "mitigations" and not state["events"]
    assert not (output / "summary.json").exists()


@pytest.mark.parametrize("bad", [None, {}, _policy(reference="private-link"), _policy(review_by="2031-02-31")])
def test_invalid_new_policy_stops_before_a_provider_call(previous, monkeypatch, bad):
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("provider before validation"))
    option = write(previous.parent / "invalid.json", bad)
    _, state = recheck(previous, [], code=4, options=["--mitigations", str(option)])
    assert state["error"]["stage"] == "mitigations" and "private-" not in json.dumps(state)


def test_current_policy_is_the_only_source_of_measures(tmp_path, monkeypatch):
    folder, records, options = _scan(tmp_path, monkeypatch)
    write(tmp_path / "policy.json", {"schema_version": 1, "mitigations": []})
    removed, state = recheck(folder, records, options=options)
    assert not state["events"] and "private-" not in json.dumps(state)
    assert all("private-" not in p.read_text(encoding="utf-8") for p in removed.rglob("*.json"))
    risk, = read(removed / "project-0001/open-risks.json")
    assert risk["mitigation_status"] == "unconfirmed" and risk["mitigation"] is None
    assert risk["next_action"]["kind"] == "confirm_mitigation"
    other, _ = recheck(removed, records, "other", options=options)
    assert read(other / "project-0001/open-risks.json")[0]["mitigation_status"] == "unconfirmed"
    write(tmp_path / "policy.json", _policy(owner="new", reference="https://new.invalid", measures=["new"]))
    restored, state = recheck(other, records, "restored", options=options)
    assert not state["events"] and "private-" not in json.dumps(state)
    risk, = read(restored / "project-0001/open-risks.json")
    assert risk["mitigation_status"] == "active" and risk["mitigation"]["owner"] == "new"


@pytest.mark.parametrize("artifact", ["findings.json", "project-0001/open-risks.json"])
def test_digest_rejects_changed_previous_evidence_before_a_provider_call(previous, monkeypatch, artifact):
    path = previous / artifact
    path.write_bytes(path.read_bytes() + b"\n")
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("provider before checksum"))
    _, state = recheck(previous, [], code=4)
    assert state["error"]["stage"] == "previous_report" and not state["events"]


def test_unrelated_risk_is_rejected_even_with_recomputed_hash(previous, monkeypatch):
    path = previous / "project-0001/open-risks.json"
    risk, = read(path)
    write(path, [{**risk, "advisory": "OTHER"}])
    summary = read(previous / "summary.json")
    summary["projects"][0]["open_risks_sha256"] = _hash(path)
    write(previous / "summary.json", summary)
    monkeypatch.setattr(watch, "Advisories", lambda *a, **k: pytest.fail("provider before consistency"))
    _, state = recheck(previous, [], code=4)
    assert state["error"]["stage"] == "previous_report"


def test_replaying_legacy_watch_without_pending_risk_artifact_entries(previous):
    missing, _ = recheck(previous, [])
    _legacy(missing)
    write(missing / "project-0001/open-risks.json", [])
    current, state = recheck(missing, [], "legacy")
    assert not state["events"] and state["unconfirmed"] == 1
    assert read(current / "project-0001/open-risks.json")[0]["status"] == "open"


@pytest.mark.parametrize("checker", [True, False])
def test_prior_incomplete_proposal_is_not_a_new_release(tmp_path, monkeypatch, checker):
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"demo==1.0\n")
    records = [advisory(fix="1.1")]
    advisories = write(tmp_path / "snapshot.json", records)
    metadata = release()
    metadata["info"]["requires_dist"] = None
    registry = write(tmp_path / "releases.json", metadata)
    options = ["--releases", str(registry)]
    extra = ["--verify-python", "unittest", "--wheelhouse", str(tmp_path / "wheels")] if checker else []
    monkeypatch.setattr("scripts.isolated_tests.run_checks", lambda *a, **k: pytest.fail("unexpected Docker"))
    prior = tmp_path / "ci"
    assert ci.main([str(root), "-o", str(prior), "--offline", "--advisories", str(advisories),
                    "--fail-on", "any", *options, *extra]) == 1
    expected = "requires_wheel_validation" if checker else "incomplete_constraints"
    assert read(prior / "summary.json")["projects"][0]["update"] == expected
    write(registry, release())
    _, state = recheck(prior, records, options=options)
    assert not state["events"] and state["release_checks"][0]["status"] == "available"
