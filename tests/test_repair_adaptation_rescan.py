"""Host pins are simulated over disposable offline CI artifacts."""
from datetime import datetime, timezone

import pytest

from scripts import repair_adaptation_rescan as api
from tests.test_ci import read, repo, write
from tests.test_ci_explain import snapshot
from tests.test_fleet import offline
from tests.test_repair_adaptation import digest, failed
from tests.test_repair_adaptation_checks import pair, results


pytestmark = pytest.mark.usefixtures("offline")


def attest(args, **changes):
    checks = args["checks"]
    path = checks["destination"] / "review.json"
    host = dict(schema="depreach.adaptation-rescan.v1", attempt_id=checks["attempt_id"], run_id=args["run_id"],
                scanned_on=datetime.now(timezone.utc).date().isoformat(), review_sha256=digest(path),
                snapshot_sha256=read(path)["adapted_sha256"], build_sha256=checks["adapted_build_sha256"],
                environment_sha256=checks["environment_sha256"], summary_sha256=digest(args["report"] / "summary.json"))
    raw, pin = pair(host | changes)
    return dict(args, receipt=raw, receipt_sha256=pin)


@pytest.fixture
def fresh(tmp_path, results):
    folder = results["destination"] / "candidate"
    db, metadata = tmp_path / "db.json", tmp_path / "releases.json"
    report = tmp_path / "fresh"
    python_version = read(results["inputs"]["run"] / "summary.json")["python_version"]
    assert api.ci.main([str(folder), "--offline", "--advisories", str(db), "--releases", str(metadata),
                        "--python-version", python_version, "--fail-on", "any", "-o", str(report)]) == 0
    return attest(dict(checks=results, report=report, advisories=db, releases=metadata, run_id="scan-1"))


def test_replay(fresh, tmp_path):
    before = snapshot(tmp_path)
    assert api._replay(**fresh)[1]["evidence"]["diagnosis"] == "after_failed"
    assert api.eligible(**fresh)
    for field in ("snapshot_sha256", "build_sha256", "environment_sha256", "review_sha256"):
        assert not api.eligible(**attest(fresh, **{field: "0" * 64}))
    assert not api.eligible(**attest(fresh, scanned_on="2000-01-01"))
    assert not api.eligible(**dict(fresh, run_id="another"))
    assert not api.eligible(**dict(fresh, checks=dict(fresh["checks"], original_suite=None)))
    assert snapshot(tmp_path) == before


def test_substituted_scan(fresh):
    path = fresh["report"] / "summary.json"
    raw = path.read_bytes()
    for changes in (dict(status="incomplete"), dict(python_version="3.8.0"), dict(coverage="complete_for_inputs"),
                    dict(policy=dict(read(path)["policy"], fail_on="never"))):
        write(path, read(path) | changes)
        assert not api.eligible(**attest(fresh))
        path.write_bytes(raw)
    for file in (fresh["report"] / "project-0001/inventory.json", fresh["advisories"], fresh["releases"],
                 fresh["checks"]["destination"] / "candidate/app.py"):
        data = file.read_bytes()
        file.write_bytes(b"{}")
        assert not api.eligible(**fresh)
        file.write_bytes(data)


def test_retained_copy_and_missing_edges(fresh):
    import copy

    folder = fresh["checks"]["destination"]
    old = read(fresh["checks"]["inputs"]["run"] / "project-0001/sbom.json")
    current = read(fresh["report"] / "project-0001/sbom.json")
    evidence = read(folder / "review.json")["evidence"]
    rows = read(fresh["checks"]["inputs"]["run"] / "findings.json")
    api._transition(old, current, current, evidence, rows)
    residual = copy.deepcopy(current)
    residual["components"].extend(old["components"])
    with pytest.raises(ValueError):
        api._transition(old, residual, residual, evidence, rows)
    with pytest.raises(ValueError):
        api._transition(dict(old, dependencies=[{"ref": "root", "dependsOn": ["python:demo@1.2.0"]}]),
                        current, current, evidence, rows)
    before = snapshot(fresh["checks"]["inputs"]["run"])
    write(fresh["report"] / "project-0001/sbom.json", residual)
    assert not api.eligible(**fresh)
    assert snapshot(fresh["checks"]["inputs"]["run"]) == before


def test_new_blocking_finding(fresh, tmp_path):
    from tests.test_ci import advisory

    db = write(tmp_path / "new.json", [advisory(), dict(advisory(fix="1.4.0"), id="TEST-2")])
    folder = fresh["checks"]["destination"] / "candidate"
    report = tmp_path / "blocked"
    assert api.ci.main([str(folder), "--offline", "--advisories", str(db), "--releases", str(fresh["releases"]),
                        "--fail-on", "any", "-o", str(report)]) == 1
    assert read(report / "summary.json")["policy"]["triggered"] is True
    assert not api.eligible(**attest(dict(fresh, report=report, advisories=db)))
