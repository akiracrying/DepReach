"""Replay a protected Node 24 selection through the CLI and the generated Ubuntu job."""
from hashlib import sha256
from pathlib import Path
import shutil

import pytest
import yaml

from scripts import ci, ci_setup, reach_explain, review_provenance, shadow_candidates
from scripts.inventory import target_environment
from tests.test_action import run_step, runner
from tests.test_ci import read, write
from tests.test_ci_typescript import project, _FORWARD, _REQUIRE, _PROFILE
from tests.test_reach_workflow import REVIEW, REVIEW_INPUTS
from tests.test_review_provenance import _APPROVAL, _BUILD, _NODE


_MARKER = {"schema_version": 1, "typescript_profile": "node24-strip"}


@pytest.fixture(scope="module", autouse=True)
def host_platform():
    # Windows may need a subprocess to identify the host before offline guards are installed.
    target_environment()


@pytest.fixture
def typed(project):
    write(project / "package.json", dict(read(project / "package.json"), main="./main.cts"))
    (project / "main.cts").write_bytes((_REQUIRE + "\r\n" + _FORWARD + "\r\nforward('hello');").encode())
    review = project.parent / "review"
    review.mkdir()
    shutil.copyfile(project.parent / "targets.json", review / "reviewed.json")
    shutil.copytree(project.parent / "trusted-cache", review / "archives")
    write(review / "typescript.json", _MARKER)
    return review


def _seal(project, typed):
    args = [str(project), "--reachability-dir", str(typed), *_BUILD]
    assert review_provenance.main(["seal", *args, *_NODE]) == 0
    digest = sha256((typed / "provenance.json").read_bytes()).hexdigest()
    assert review_provenance.main(["verify", *args, "--sha256", digest]) == 0
    return digest


def _ci(project, output, *flags):
    return ci.main([str(project), "--offline", "--advisories", str(project.parent / "advisories.json"),
                    "--fail-on", "any", "-o", str(output), *flags])


def _descriptor(typed):
    return write(typed.parent / "review.json", {
        "schema_version": 2, "ecosystem": "npm", "typescript_profile": "node24-strip",
        "entrypoints": ["main.cts"], "targets": "review/reviewed.json", "archives": "review/archives",
    })


def _verified(out):
    summary = read(out / "summary.json")
    receipt = summary["evidence_provenance"]
    assert receipt["typescript_profile"] == "node24-strip" and receipt["status"] == "verified"
    assert receipt["target"]["node_version"] == summary["node_version"] == "24.22.3"
    assert receipt["coverage"] is receipt["runtime_proven"] is False
    service, = summary["projects"]
    assert service["entrypoint_discovery"] == {"mode": "automatic", "count": 1}
    assert "test_evidence" not in service
    row, = read(out / "findings.json")
    witness, = row["reviewed_static_evidence"]["witnesses"]
    assert [s["target"]["qualified_name"] for s in witness["steps"]] == ["forward", "run"]
    code, candidates, omitted = shadow_candidates.collect(out, 1)
    assert code == summary["exit_code"] and not omitted
    assert candidates[0]["features"]["language"] == "typescript"
    assert candidates[0]["features"]["test_status"] == "absent"
    return summary


def test_explicit_automatic_and_sealed_jobs_preserve_original_witness(typed, project, tmp_path):
    manual = [*_PROFILE, "--npm-entry-file", "main.cts", "--npm-archive-cache", str(typed / "archives"),
              "--npm-reviewed-targets", str(typed / "reviewed.json")]
    auto = ["--reachability-dir", str(typed)]
    for name, options in (("typed", manual), ("external", ["--reviewed-evidence", str(_descriptor(typed))]),
                          ("auto", auto)):
        out = tmp_path / name
        assert _ci(project, out, *_NODE, *options) == 1
        assert "evidence_provenance" not in read(out / "summary.json")
        assert reach_explain.packets(out, 1)[0] == 1
    digest = _seal(project, typed)
    approved = tmp_path / "approved"
    assert _ci(project, approved, *auto, *_APPROVAL, "--evidence-sha256", digest) == 1
    summary = _verified(approved)
    assert summary["evidence_provenance"]["manifest_sha256"] == digest
    for name in ("typed", "external", "auto"):
        assert read(tmp_path / name / "findings.json") == read(approved / "findings.json")


@pytest.mark.parametrize("kind", ["auto", "descriptor"])
@pytest.mark.parametrize("extra", [["--node-version", "22.19.0"], ["--node-version", ""],
                                   ["--node-version", "24.1.1", "--node-version", "24.1.2"],
                                   _PROFILE, ["--npm-entry-file", "main.cts"], ["--apply"]])
def test_external_profile_never_accepts_an_override(typed, project, tmp_path, kind, extra):
    options = (["--reachability-dir", str(typed)] if kind == "auto"
               else ["--reviewed-evidence", str(_descriptor(typed))])
    out = tmp_path / "report"
    with pytest.raises(SystemExit) as exc:
        _ci(project, out, *options, *extra)
    assert exc.value.code == 2 and not out.exists()


def test_generated_ubuntu_action_selects_profile_only_from_approved_inputs(
        typed, project, runner, monkeypatch, capsys):
    digest = _seal(project, typed)
    capsys.readouterr()
    assert ci_setup.main([str(project), *REVIEW[1:]]) == 0
    workflow = yaml.safe_load(capsys.readouterr().out)
    job = workflow["jobs"]["reachability"]
    assert job["runs-on"] == "ubuntu-latest"
    scan, = [step for step in job["steps"] if step.get("id") == "scan"]
    assert scan["with"] == {**REVIEW_INPUTS, "fail-on": "never"}
    for key, value in {
        "GITHUB_WORKSPACE": project, "GITHUB_REPOSITORY": _BUILD[1], "GITHUB_SHA": _BUILD[3],
        "GITHUB_EVENT_NAME": "workflow_dispatch", "REACHABILITY_DIR": typed,
        "EVIDENCE_SHA256": digest, "EVIDENCE_RUN_ID": _BUILD[5], "ADVISORIES": project.parent / "advisories.json",
    }.items():
        monkeypatch.setenv(key, str(value))
    command, outputs = run_step(monkeypatch, real_scan=True)
    assert "--npm-typescript" not in command and "--node-version" not in command
    assert outputs["status"] == "0"
    _verified(Path(outputs["report"]))


def test_changed_saved_profile_is_rejected_before_anonymous_review(typed, project, tmp_path):
    digest = _seal(project, typed)
    out = tmp_path / "report"
    assert _ci(project, out, "--reachability-dir", str(typed), *_APPROVAL, "--evidence-sha256", digest) == 1
    original = _verified(out)
    receipt = original["evidence_provenance"]
    for change in ({"typescript_profile": "node22"}, {"coverage": True}, {"instances": True}, {"files": 2},
                   {"run_id": "0"}, {"target": dict(receipt["target"], node_version="24.22.2")},
                   {"ecosystem": "pypi"}, {"runtime_proven": True}, {"status": "unverified"},
                   {"files": 4}, {"files": 20001}, {"sources": 20001}, {"targets": 2049}):
        write(out / "summary.json", dict(original, evidence_provenance=dict(receipt, **change)))
        with pytest.raises(ValueError):
            shadow_candidates.collect(out, 1)
    write(out / "summary.json", dict(original, evidence_provenance=None))
    with pytest.raises(ValueError):
        shadow_candidates.collect(out, 1)
    review = original["projects"][0]["static_evidence"]
    review["typescript_modules"] = receipt["sources"] - 1
    write(out / "summary.json", original)
    with pytest.raises(ValueError):
        reach_explain.packets(out, 1)
    review["typescript_modules"] = 1
    del receipt["typescript_profile"]
    write(out / "summary.json", original)
    with pytest.raises(ValueError):
        reach_explain.packets(out, 1)
