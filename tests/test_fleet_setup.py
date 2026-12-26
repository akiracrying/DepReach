"""Verify the generated fleet workflow as YAML, without running any Actions."""
import hashlib
import json
import re

import pytest
import yaml

from scripts import ci, ci_setup, fleet
from tests.test_ci import read, write
from tests.test_ci_profile import _npm, _python
from tests.test_ci_setup import ACTION, COMMIT, GH
from tests.test_component_setup import AUTO, CRON, DAILY, MANUAL, SCAN, UPDATE, _preview, repo
from tests.test_fleet import _record, offline


_DOWNLOAD = "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131"
_FLEET = "akiracrying/DepReach/fleet@" + COMMIT
_REPORTS = "${{ steps.reserve.outputs.reports }}"
_ALWAYS = "always() && !cancelled() && "
_READY = _ALWAYS + "steps.reserve.outcome == 'success'"


def _expected(paths):
    labels = {}
    for path in paths:
        digest = hashlib.sha256(path.encode("ascii")).hexdigest()
        label = path.split("/")[-1][:50] + "-" + digest[:12]
        labels["project_" + digest] = (path, label)
    return labels


def _sources(jobs, expected, daily):
    trigger = f"({MANUAL} || github.event_name == 'schedule')" if daily else MANUAL
    gate = (trigger + " && github.ref_type == 'branch' && "
            "github.ref_name == github.event.repository.default_branch")
    for key, (path, _) in expected.items():
        job = jobs[key]
        assert job["if"] == gate and "needs" not in job
        step, = [step for step in job["steps"] if step.get("id") == "scan"]
        assert step["uses"] == ACTION and step["with"]["project-directory"] == path
        assert step["with"]["github-draft"] == "true"
        assert job["outputs"] == {"artifact": "${{ steps.scan.outputs.artifact-name }}"}
    return gate


def _overview(job, expected, gate):
    assert job["if"] == _ALWAYS + gate
    assert sorted(job["needs"]) == sorted(expected)
    assert job["permissions"] == {"contents": "read"}
    assert job["runs-on"] == "ubuntu-latest"
    for forbidden in ("checkout", "github.workspace", "token", "secrets.", "github-draft", "verify-image"):
        assert forbidden not in str(job).lower()
    reserve, *downloads, collect = job["steps"]
    assert reserve["id"] == "reserve" and reserve["shell"] == "bash"
    assert 'mktemp -d "$RUNNER_TEMP/depreach-services.XXXXXXXX"' in reserve["run"]
    assert 'echo "reports=$reports" >> "$GITHUB_OUTPUT"' in reserve["run"]
    assert "needs." not in reserve["run"]

    # An absent output must skip exactly that download, never widen selection
    # to every artifact. Failed transfers cannot suppress the final overview.
    remaining = dict(expected)
    for download in downloads:
        assert download["uses"] == _DOWNLOAD and download["continue-on-error"] is True
        name = download["with"]["name"]
        key, = [key for key in remaining if name == "${{ needs." + key + ".outputs.artifact }}"]
        _, label = remaining.pop(key)
        assert download["if"] == _READY + f" && needs.{key}.outputs.artifact != ''"
        assert download["with"] == {"name": name, "path": _REPORTS + "/" + label}
    assert not remaining
    assert collect["uses"] == _FLEET and collect["if"] == _READY
    assert set(collect["with"]) == {"reports", "services"}
    assert collect["with"]["reports"] == _REPORTS
    # Always pass the complete roster, including jobs with no artifact.
    labels = json.loads(collect["with"]["services"])
    assert isinstance(labels, list) and sorted(labels) == sorted(label for _, label in expected.values())
    assert len(set(map(str.casefold, labels))) == len(expected)
    assert all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,49}-[a-f0-9]{12}", label) for label in labels)


@pytest.mark.parametrize(("paths", "daily"), [
    (["apps/server", "workers/server"], False),
    (["services/Web", "services-Web", "on"], True),
    (["one/" + "a" * 63, "one/" + "a" * 62 + "b"] + [f"service-{i}" for i in range(6)], True),
])
def test_fleet_pins_every_artifact_to_its_service_and_survives_skipped_uploads(repo, capsys, paths, daily):
    for index, path in enumerate(reversed(paths)):
        (_npm if index % 2 else _python)(repo / path)
    args = [*(DAILY if daily else AUTO), "--ai-preview"]
    (scan, workflow), _ = _preview(repo, capsys, args)
    assert scan["permissions"] == {"contents": "read"} and "overview" not in scan["jobs"]
    assert _DOWNLOAD not in str(scan) and _FLEET not in str(scan)
    assert workflow["on"] == {"workflow_dispatch": {}, **({"schedule": CRON} if daily else {})}
    expected = _expected(paths)
    jobs = workflow["jobs"]
    assert jobs.keys() == expected.keys() | {"overview"}
    _overview(jobs["overview"], expected, _sources(jobs, expected, daily))
    assert ci_setup.main([*args, "--write"]) == 0
    assert yaml.safe_load((repo / SCAN).read_bytes()) == scan
    assert yaml.safe_load((repo / UPDATE).read_bytes()) == workflow


def test_generated_roster_reports_a_missing_artifact_beside_a_real_offline_scan(repo, capsys):
    for path in ("one/app", "two/app"):
        _npm(repo / path)
    (_, workflow), _ = _preview(repo, capsys, DAILY)
    _, first, skipped, collect = workflow["jobs"]["overview"]["steps"]
    labels = json.loads(collect["with"]["services"])
    reports = repo / "artifacts"
    reports.mkdir()
    # Materialize only the first artifact. The absent output must still
    # appear in fleet under the second label, even with identical basenames.
    present, missing = (step["with"]["path"].split("/")[-1] for step in (first, skipped))
    job = first["with"]["name"].split(".")[1]
    scan, = [s for s in workflow["jobs"][job]["steps"] if s.get("id") == "scan"]
    source = repo / scan["with"]["project-directory"]
    db = write(repo / "advisories.json", [_record()])
    assert ci.main([str(source), "--offline", "--advisories", str(db), "-o", str(reports / present)]) == 0
    output = repo / "summary"
    expected = [arg for label in labels for arg in ("--expect-service", label)]
    assert fleet.main([str(reports), "-o", str(output), *expected]) == 4
    report = read(output / "fleet.json")
    assert report["counts"]["available"] == report["counts"]["unavailable"] == 1
    services = {s["name"]: s for s in report["services"]}
    assert services[missing]["reasons"] == ["missing_service_report"]
    assert services[present]["findings"] == 1 and report["groups"][0]["services"] == [present]


@pytest.mark.parametrize("path", [".", "services/api"])
def test_single_project_has_no_collection_job_or_artifact_download(repo, capsys, path):
    _python(repo / path)
    (scan, workflow), _ = _preview(repo, capsys, DAILY)
    assert len(workflow["jobs"]) == 1
    for document in (scan, workflow):
        assert "overview" not in document["jobs"]
        assert _FLEET not in str(document) and _DOWNLOAD not in str(document)


@pytest.mark.parametrize("case", ["opt_out", "ninth", "unverified", "invalid_path"])
def test_never_generate_a_partial_roster_for_an_unsupported_checkout(repo, capsys, case):
    _python(repo / "api")
    _npm(repo / "client")
    if case == "ninth":
        for i in range(7):
            _python(repo / f"worker-{i}")
    elif case == "unverified":
        (repo / "client/test/basic.test.cjs").unlink()
    elif case == "invalid_path":
        _python(repo / "private service")
    args = [".", *GH, "--daily"] if case == "opt_out" else DAILY
    (scan,), output = _preview(repo, capsys, args)
    assert scan["permissions"] == {"contents": "read"} and scan["on"]["schedule"] == CRON
    assert "overview" not in scan["jobs"]
    assert all(value not in output.out for value in ("private service", "github-draft", _FLEET, _DOWNLOAD, UPDATE))
