"""Replay authored CI artifacts with mock container transport and no live provider."""
from copy import deepcopy
import json
import subprocess

import pytest

from scripts import ci, isolated_tests, repair_checks
from tests.test_ci import read, repo, run
from tests.test_ci_composer_fix import case, checker, _scan
from tests.test_ci_python_profile import _setup
from tests.test_fleet import offline
from tests.test_hashed_pin_smoke import _case, _run
from tests.test_isolated_tests import IMAGE, docker
from tests.test_node_checker_smoke import _fixture


pytestmark = pytest.mark.usefixtures("offline")


def _saved(out, summary):
    path = out / "verification.json"
    proposals = [(p, read(out / p["artifacts"] / "proposal.json")) for p in summary["projects"]
                 if p["update"] == "proposed"]
    assert proposals and not summary["errors"] and not summary["applied"]
    return summary, read(path) if path.exists() else None, proposals


def _custom(repo, *flags, name="out"):
    _, out, summary = run(repo, "--releases", str(repo.parent / "releases.json"), *flags, name=name)
    return _saved(out, summary)


def _assert_valid(args, expected):
    original = deepcopy(args)
    assert repair_checks.validate(*args) == expected
    assert args == original


@pytest.mark.parametrize("flags,eligible", [([], True), (["--verify-image", IMAGE, "--fail-on", "any"], False)])
def test_absent_verification_never_implies_test_success(repo, flags, eligible):
    record = _custom(repo, *flags)
    summary, checks, [(_, proposal)] = record
    assert checks is None and proposal["apply_eligible"] is eligible
    _assert_valid(record, ("not_run", "not_run"))
    proposal["project_tests"] = "passed"
    with pytest.raises(ValueError):
        repair_checks.validate(*record)


@pytest.mark.parametrize("verified", [True, False])
def test_composer_archive_and_project_verification_are_distinct(case, verified):
    out, summary = _scan(case, *(["--verify-image", IMAGE] if verified else []))
    record = _saved(out, summary)
    _assert_valid(record, (("passed", "passed") if verified else ("not_run", "not_run")))
    record[2][0][1]["apply_eligible"] = not verified
    with pytest.raises(ValueError):
        repair_checks.validate(*record)


def test_joint_project_verification_applies_to_every_proposal(repo, docker):
    (repo / "another").mkdir()
    (repo / "another" / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    record = _custom(repo, "--verify-image", IMAGE)
    assert len(record[2]) == len(docker) == 2
    _assert_valid(record, ("passed", "passed"))
    record[2][1][1]["project_tests"] = "not_run"
    with pytest.raises(ValueError):
        repair_checks.validate(*record)


@pytest.mark.parametrize("reason", ["checker", "wheels", "image", "confirmation"])
def test_stopped_verification_never_claims_a_successful_baseline(repo, monkeypatch, docker, reason):
    flags = ["--verify-image", IMAGE]
    if reason == "checker":
        def absent(_):
            raise isolated_tests._Blocked("docker_unavailable")
        monkeypatch.setattr(isolated_tests, "_docker", absent)
    elif reason == "wheels":
        wheels = _setup(repo)
        next(wheels.glob("*.whl")).rename(wheels / "missing")
        flags = ["--verify-python", "unittest", "--wheelhouse", str(wheels)]
    elif reason == "image":
        flags[-1] = "sha256:" + "1" * 64
    else:
        monkeypatch.setattr(isolated_tests, "confirm", lambda *a, **k: None)
    record = _custom(repo, *flags)
    assert record[0]["exit_code"] == 3
    _assert_valid(record, ("blocked", "not_run"))
    record[0]["verification_reasons"] = record[1]["reasons"] = ["after_failed"]
    with pytest.raises(ValueError):
        repair_checks.validate(*record)


@pytest.mark.parametrize("paired", [True, False])
def test_declared_hashes_require_both_policy_and_checker_confirmation(tmp_path, monkeypatch, paired):
    source = _case(tmp_path, continued=True, paired=paired)

    def invoke(args, *_, stdout):
        assert args[:2] == ["mock-docker", "run"]
        stdout.write(json.dumps({"tests": 1, "suite_sha256": "a" * 64}).encode())
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "mock-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    out, summary = _run(source, "--verify-python", "unittest", "--wheelhouse", str(source.wheels))
    record = _saved(out, summary)
    _assert_valid(record, ("passed", "passed"))
    project, proposal = record[2][0]
    for data in (project, proposal, record[1]["wheel_preparation"]):
        data["declared_hashes_verified"] = False
        with pytest.raises(ValueError):
            repair_checks.validate(*record)
        data["declared_hashes_verified"] = True
    proposal["wheel_validation"] = "unconfirmed"
    with pytest.raises(ValueError):
        repair_checks.validate(*record)


@pytest.mark.parametrize("code,state", [(1, "failed"), (7, "failed"), (-1, "blocked"), (125, "blocked"),
                                        (126, "blocked"), (127, "blocked"), ("runtime", "blocked"),
                                        ("timeout", "blocked"), ("cleanup", "blocked")])
@pytest.mark.parametrize("failure", [1, 2])
def test_custom_image_preserves_actual_order(repo, monkeypatch, code, state, failure):
    calls = []

    def invoke(args, *_):
        if args[1] == "rm":
            return int(code == "cleanup")
        assert args[:2] == ["mock-docker", "run"]
        calls.append(args)
        if len(calls) < failure:
            return 0
        if code == "runtime":
            raise OSError("private failure")
        if code in ("timeout", "cleanup"):
            raise subprocess.TimeoutExpired(cmd=[], timeout=1)
        return code

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "mock-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    record = _custom(repo, "--verify-image", IMAGE)
    assert len(calls) == failure and record[0]["exit_code"] == 3
    _assert_valid(record, (state, "not_run") if failure == 1 else ("passed", state))
    if failure == 1:
        record[1]["after"].update(status="passed", exit_code=0)
    else:
        record[2][0][1]["apply_eligible"] = True
    with pytest.raises(ValueError):
        repair_checks.validate(*record)


@pytest.fixture
def checked(repo, docker):
    return _custom(repo, "--verify-image", IMAGE)


@pytest.mark.parametrize("field,value", [
    ("status", "blocked"), ("image", "latest"), ("image", ["private"]), ("schema_version", True),
    ("timeout_seconds", True), ("timeout_seconds", 3601), ("excluded_entries", None), ("reasons", ["failure"]),
    ("before.command", ["private"]), ("after.command", []), ("before.exit_code", False), ("after.exit_code", 1),
    ("before.snapshot_sha256", "d" * 63), ("after.snapshot_sha256", None), ("after.status", "unknown"),
    ("after.status", "not_run"), ("before.cleanup_confirmed", True), ("after.log", "private"),
    ("verified_inputs.before", "0" * 64), ("verified_inputs.after", None), ("node_profile", False),
    ("python_profile", None), ("go_profile", False), ("before.tests", True), ("after.suite_sha256", "d" * 64),
])
def test_inconsistent_verification_metadata_is_rejected(checked, field, value):
    verification = checked[1]
    path = field.split(".")
    for item in path[:-1]:
        verification = verification[item]
    verification[path[-1]] = value
    with pytest.raises(ValueError):
        repair_checks.validate(*checked)


@pytest.mark.parametrize("damage", ["missing", "extra", "summary", "verified", "reason", "code", "snapshot",
                                    "inputs", "bad_hash", "eligible", "proposal", "verification", "checker",
                                    "wheel_validation", "hashes"])
def test_summary_and_proposal_must_agree_with_the_verification_record(checked, damage):
    summary, checks, [(_, proposal)] = checked
    if damage == "missing":
        checks = None
    elif damage == "extra":
        summary["python_checks"] = {}
    elif damage == "summary":
        del summary["verification"]
    elif damage == "verified":
        del summary["verified_inputs"]
    elif damage == "reason":
        summary["verification_reasons"] = []
    elif damage == "code":
        summary["exit_code"] = False
    elif damage == "snapshot":
        checks["after"]["snapshot_sha256"] = checks["before"]["snapshot_sha256"]
    elif damage in ("inputs", "bad_hash"):
        value = checks["verified_inputs"]["before"] if damage == "inputs" else "x" * 64
        checks["verified_inputs"]["after"] = summary["verified_inputs"]["after"] = value
    elif damage == "eligible":
        proposal["apply_eligible"] = 1
    elif damage == "proposal":
        proposal["project_tests"] = "failed"
    elif damage == "verification":
        proposal["verification"] = "verified_wheels"
    elif damage == "wheel_validation":
        proposal["wheel_validation"] = "passed"
    elif damage == "hashes":
        proposal["declared_hashes_verified"] = True
    else:
        proposal["archive_verified"] = True
    with pytest.raises(ValueError):
        repair_checks.validate(summary, checks, checked[2])


def _builtin(tmp_path, profile, monkeypatch, failure=None):
    calls = []

    def invoke(args, *_, stdout):
        assert args[:2] == ["mock-docker", "run"]
        calls.append(args)
        proof = {"tests": 2, "suite_sha256": "a" * 64}
        if failure == "baseline" or (failure == "regression" and len(calls) == 2):
            return 1
        if len(calls) == 2:
            if failure == "suite":
                proof["suite_sha256"] = "b" * 64
            if failure == "count":
                proof["tests"] += 1
            if failure == "invalid":
                proof["tests"] = True
        stdout.write(json.dumps(proof).encode())
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "mock-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", invoke)
    if profile in ("node", "two_copies"):
        root, cache, args = _fixture(tmp_path, "passing")
        if profile == "two_copies":
            from scripts import action_autofix
            from tests.test_ci import write
            from tests.test_ci_explain import snapshot
            from tests.test_node_checker_smoke import LEAF

            lock = read(root / "package-lock.json")
            packages = lock["packages"]
            packages[""]["dependencies"]["leaf"] = "^1.0.0"
            packages["node_modules/leaf"] = packages[LEAF]
            write(root / "package.json", packages[""])
            write(root / "package-lock.json", lock)
            assert action_autofix.select(root)["profile"] == "npm"
            original = snapshot(root)
            gate = tmp_path / "gate"
            assert ci.main([*args, "--fail-on", "any", "-o", str(gate)]) == 1
            gated = snapshot(gate)
        out = tmp_path / "out"
        ci.main([*args, "--verify-node", "--npm-archive-cache", str(cache), "-o", str(out)])
        summary = read(out / "summary.json")
        if profile == "two_copies":
            assert snapshot(root) == original and snapshot(gate) == gated
    else:
        root = repo.__wrapped__(tmp_path)
        wheels = _setup(root)
        _, out, summary = run(root, "--releases", str(tmp_path / "releases.json"),
                              "--verify-python", profile, "--wheelhouse", str(wheels))
    assert len(calls) == (1 if failure == "baseline" else 2)
    return _saved(out, summary)


@pytest.mark.parametrize("case,checks", [
    ("complete", ("passed", "passed")), ("remaining_copy", ("passed", "passed")),
    ("baseline", ("failed", "not_run")), ("regression", ("passed", "failed")),
    ("suite", ("passed", "blocked")),
])
def test_gitlab_repair_requires_two_checked_copies(tmp_path, monkeypatch, case, checks):
    """Replay the prerequisites only. No draft transport or repository writes."""
    from scripts import repair_changes
    from tests.test_repair_changes import _records

    record = _builtin(tmp_path, "two_copies", monkeypatch, case)
    _assert_valid(record, checks)
    summary, verification, [(project, proposal)] = record
    assert summary["exit_code"] == (0 if checks == ("passed", "passed") else 3)
    assert read(tmp_path / "gate/summary.json")["policy"]["triggered"] and not summary["applied"]
    records = _records(tmp_path / "out")
    _, findings, _, _, before, after = records
    refs = set(findings[0]["component_refs"])
    assert len(refs) == 2 and proposal["rescan"]["instances"] == project["instances"] == 3
    assert {item["version"] for item in after["components"] if item["bom-ref"] in refs} == {"1.1.0"}
    if case == "remaining_copy":
        # A claimed successful rescan cannot hide one stale installation.
        copy = next(i for i, item in enumerate(before["components"]) if item["bom-ref"] in refs)
        after["components"][copy] = before["components"][copy]
        with pytest.raises(ValueError, match="Inconsistent repair evidence"):
            repair_changes.validate(*records)
        return
    facts = repair_changes.validate(*records)
    assert facts["instances"] == 2 and facts["removed"] == 1 and facts["remaining"] == 0
    ready = checks == ("passed", "passed") and proposal["apply_eligible"] and not facts["remaining"]
    assert ready is (case == "complete")
    if ready:
        assert verification["before"]["suite_sha256"] == verification["after"]["suite_sha256"]
        assert verification["before"]["tests"] == verification["after"]["tests"] == 2


@pytest.mark.parametrize("profile", ["node", "unittest", "pytest"])
@pytest.mark.parametrize("failure,result", [
    (None, ("passed", "passed")), ("baseline", ("failed", "not_run")), ("regression", ("passed", "failed")),
    ("invalid", ("passed", "blocked")), ("suite", ("passed", "blocked")), ("count", ("passed", "blocked")),
])
def test_builtin_receipts_require_comparable_test_suites(tmp_path, monkeypatch, profile, failure, result):
    record = _builtin(tmp_path, profile, monkeypatch, failure)
    _assert_valid(record, result)
    if failure:
        record[0]["verification_reasons"] = []
        with pytest.raises(ValueError):
            repair_checks.validate(*record)


@pytest.mark.parametrize("profile", ["node", "pytest"])
@pytest.mark.parametrize("damage", ["tests", "suite", "empty", "profile", "command", "checker", "receipt",
                                    "manifest", "unprepared", "count", "wrong_release", "platform", "extra"])
def test_builtin_results_cannot_outlive_their_checker_and_input_facts(tmp_path, monkeypatch, profile, damage):
    record = _builtin(tmp_path, profile, monkeypatch)
    summary, report, [(_, proposal)] = record
    node = profile == "node"
    prepared = report["module_preparation" if node else "wheel_preparation"]
    detail = summary["node_checks" if node else "python_checks"]
    if damage == "tests":
        report["before"]["tests"] += 1
    elif damage == "suite":
        report["after"]["suite_sha256"] = "c" * 64
    elif damage == "empty":
        report["before"]["tests"] = report["after"]["tests"] = detail["tests"] = 0
    elif damage == "profile":
        detail["profile"] = "unittest"
    elif damage == "command":
        for side in ("before", "after"):
            report[side]["command"] = list(isolated_tests._COMMAND)
    elif damage == "checker":
        report["checker_sha256"] = "a" * 64
    elif damage == "receipt":
        proposal["transitive_resolution"] = "not_run"
    elif damage == "manifest":
        prepared["before"]["manifest_sha256"] = prepared["after"]["manifest_sha256"]
    elif damage == "unprepared":
        prepared["status"] = "blocked"
    elif damage == "count":
        prepared["before"]["packages" if node else "wheels"] = False
    elif damage == "wrong_release":
        prepared["unique_releases"] += 1
    elif damage == "platform":
        summary["node_version" if node else "python_version"] = "2.0"
    else:
        summary["go_checks"] = {}
    with pytest.raises(ValueError):
        repair_checks.validate(*record)


@pytest.mark.parametrize("outcome", ["passing", "tests", "rescan", "second_write"])
def test_disposable_paired_repair_discards_failed_candidate(tmp_path, monkeypatch, outcome):
    """Use the Go manifest/checksum pair as an offline rollback oracle, never as draft authorization."""
    from copy import copy
    from pathlib import Path
    import shutil
    from tempfile import TemporaryDirectory
    from tests import test_ci_go_fix as go
    from tests.test_ci import write
    from tests.test_ci_explain import snapshot
    from tests.test_ci_go_plan import _hint

    source = go.case.__wrapped__(tmp_path)
    original = snapshot(source.root)
    checker_state = go.checker.__wrapped__(source, monkeypatch)
    if outcome == "tests":
        checker_state.fail_on = 2
    with TemporaryDirectory(dir=tmp_path) as folder:
        candidate = copy(source)
        candidate.root = shutil.copytree(source.root, Path(folder) / "candidate")
        if outcome == "second_write":
            replace = ci._replace

            def fail_lock(path, before, after):
                assert path.parent == candidate.root
                if path.name == "go.sum":
                    assert go._inputs(candidate.root) == (source.after[0], source.before[1])
                    raise OSError("synthetic second write failure")
                replace(path, before, after)

            monkeypatch.setattr(ci, "_replace", fail_lock)
        expected = {"tests": 3, "second_write": 4}.get(outcome, 0)
        output, summary = go._scan(candidate, *go._APPLY, expected=expected)
        assert checker_state.copies == [source.before, source.after]
        assert snapshot(source.root) == original
        if expected:
            assert not go._proposal(output)["apply_eligible"] and not summary["applied"]
            assert go._inputs(candidate.root) == source.before
        else:
            assert summary["verification"] == "passed" and go._proposal(output)["apply_eligible"]
            assert summary["applied"] == ["go.mod", "go.sum"]
            authorized = {candidate.root / p.relative_to(source.root): data for p, data in original.items()}
            authorized.update({candidate.root / "go.mod": source.after[0], candidate.root / "go.sum": source.after[1]})
            assert snapshot(candidate.root) == authorized
            database = source.db
            if outcome == "rescan":
                database = write(Path(folder) / "updated.json", [_hint("1.2.5", identifier="TEST-NEW")])
            rescan = Path(folder) / "rescan"
            status = ci.main([str(candidate.root), "--offline", "--advisories", str(database),
                              "--fail-on", "any", "-o", str(rescan)])
            assert status == int(outcome == "rescan")
            assert read(rescan / "summary.json")["findings"] == status
            assert snapshot(candidate.root) == authorized
    assert not candidate.root.exists() and snapshot(source.root) == original
