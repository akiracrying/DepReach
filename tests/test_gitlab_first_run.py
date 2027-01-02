import json

import pytest

from scripts import gitlab_first_run as first
from tests.test_fleet import offline

pytestmark = pytest.mark.usefixtures("offline")

REV = "a" * 40
SCOPE = dict(project=7, pipeline=11, revision=REV, scan_job=23)


def _row(job=23, name="depreach-sca", state="success"):
    return dict(id=job, name=name, status=state, allow_failure=False, trace="private",
                pipeline=dict(project_id=7, id=11, sha=REV), commit=dict(id=REV))


def _export(root, *rows):
    path = root / "jobs.json"
    path.write_bytes(json.dumps(rows).encode())
    return path


@pytest.mark.parametrize("state", ["missing", "skipped", "failed", "success", "canceled", "running"])
def test_observation(tmp_path, state):
    path = _export(tmp_path, *([] if state == "missing" else [_row(state=state)]))
    before = path.read_bytes()
    result = first.inspect(path, **SCOPE)
    assert result["scan"] == state and result["release_approved"] is None
    assert path.read_bytes() == before and "private" not in str(result)


@pytest.mark.parametrize("case", ["revision", "pipeline", "project", "job", "duplicate", "limit"])
def test_invalid_scope(tmp_path, case):
    rows = [_row()]
    if case in {"revision", "pipeline", "project"}:
        key = {"revision": "sha", "pipeline": "id", "project": "project_id"}[case]
        rows[0]["pipeline"][key] = 42
    elif case == "job":
        rows[0]["name"] = "other"
    elif case == "duplicate":
        rows *= 2
    else:
        rows = [_row(i + 1) for i in range(501)]
    with pytest.raises(ValueError):
        first.inspect(_export(tmp_path, *rows), **SCOPE)


@pytest.mark.parametrize("states,expected", [([], "missing"), (["success"], "success"), (["skipped"], "skipped"),
                                              (["failed", "success"], "ambiguous")])
def test_publish(tmp_path, states, expected):
    rows = [_row(state="failed"), *[_row(30 + i, "release", s) for i, s in enumerate(states)]]
    result = first.inspect(_export(tmp_path, *rows), **SCOPE, publish="release")
    assert result["publish"] == expected and not result["dependency_proven"]
    assert result["release_approved"] is None


def test_publish_other_pipeline(tmp_path):
    job = _row(42, "release")
    job["pipeline"]["id"] = 99
    with pytest.raises(ValueError):
        first.inspect(_export(tmp_path, _row(), job), **SCOPE, publish="release")


def _scan(root, *, critical=True, incomplete=False):
    import hashlib
    from scripts import ci
    from tests.test_ci import advisory, write

    project = root / "checkout"
    project.mkdir()
    (project / "requirements.txt").write_bytes(b"demo==1.0.0\n")
    record = advisory()
    record["database_specific"]["severity"] = "CRITICAL"
    db = write(root / "snapshot.json", [record] if critical else [])
    directory = root / ".depreach-ci" / "23"
    directory.parent.mkdir()
    args = [str(project), "--offline", "--advisories", str(db), "--fail-on", "critical", "-o", str(directory)]
    if incomplete:
        args.append("--require-complete")
    ci.main(args)
    return directory, hashlib.sha256((directory / "summary.json").read_bytes()).hexdigest()


@pytest.mark.parametrize("case", ["match", "wrong_job", "digest", "modified", "absent"])
def test_artifact(tmp_path, case):
    path = _export(tmp_path, _row(state="failed"))
    folder, digest = _scan(tmp_path)
    if case == "digest":
        digest = "0" * 64
    if case == "modified":
        (folder / "findings.json").write_bytes(b"[]")
    if case == "wrong_job":
        folder = folder.parent / "24"
    kwargs = {} if case == "absent" else dict(artifact=folder, summary_sha256=digest)
    report = first.inspect(path, **SCOPE, **kwargs)
    if case == "match":
        assert report["artifact"] == "verified" and report["policy_triggered"] and report["scanner_exit"] == 1
    else:
        expected = {"wrong_job": "wrong_run", "absent": "absent"}.get(case, "invalid")
        assert report["artifact"] == expected and "scanner_exit" not in report


@pytest.mark.parametrize("attested", [False, True])
def test_two_open_copies(tmp_path, attested):
    import hashlib
    from scripts import ci
    from tests.test_ci import write
    from tests.test_ci_risk import _project

    root = tmp_path / "source"
    _project(root, nested=True)
    record = {"id": "TEST-CRITICAL", "database_specific": {"severity": "CRITICAL"},
              "affected": [{"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]}]}
    db = write(tmp_path / "db.json", [record])
    out = tmp_path / ".depreach-ci" / "23"
    out.parent.mkdir()
    flags = []
    if attested:
        control = dict(purl="pkg:npm/demo@1.0.0", advisory=record["id"], upstream="no_fix_available",
                       owner="private", review_by="2099-01-01", measures=["restrict access"],
                       reference="https://example.invalid/private")
        flags = ["--mitigations", str(write(tmp_path / "controls.json", dict(schema_version=1, mitigations=[control])))]
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--fail-on", "critical", "-o", str(out), *flags]) == 1
    result = first.inspect(_export(tmp_path, _row(state="failed")), **SCOPE, artifact=out,
                           summary_sha256=hashlib.sha256((out / "summary.json").read_bytes()).hexdigest())
    assert result["critical_instances"] == len(result["critical"]) == 2
    for item in result["critical"]:
        assert item["fix_status"] == ("no_fix_available" if attested else "unknown")
        assert item["risk_open"] and not item["runtime_proven"]
    assert "private" not in str(result)


def test_candidate(tmp_path):
    folder, digest = _scan(tmp_path)
    result = first.inspect(_export(tmp_path, _row(state="failed")), **SCOPE, artifact=folder, summary_sha256=digest)
    item, = result["critical"]
    assert item["candidate_version"] == "1.3.0" and item["action"] == "verify_update"
    assert item["risk_open"]


def test_inconsistent_publish(tmp_path):
    job = dict(_row(state="failed"), allow_failure=True)
    path = _export(tmp_path, job, _row(42, "release"))
    folder, digest = _scan(tmp_path)
    result = first.inspect(path, **SCOPE, publish="release", artifact=folder, summary_sha256=digest)
    actions = " ".join(result["next_steps"])
    assert "successful publish" in actions and "allow_failure" in actions and "Critical" in actions
    assert "incomplete" in actions and result["release_approved"] is None


def test_canceled_pipeline(tmp_path):
    job = _row()
    job["pipeline"]["status"] = "canceled"
    result = first.inspect(_export(tmp_path, job), **SCOPE)
    actions = " ".join(result["next_steps"])
    assert "cancellation" in actions and "artifact" in actions and "Critical" not in actions


def _args(path):
    return [str(path), "--project", "7", "--pipeline", "11", "--scan-job", "23", "--revision", REV]


def test_local_status(tmp_path, capsys):
    folder, digest = _scan(tmp_path)
    capsys.readouterr()
    args = _args(_export(tmp_path, _row(state="failed"))) + ["--artifact", str(folder), "--summary-sha256", digest]
    assert first.main(args) == 0
    out = capsys.readouterr().out
    assert "scanner_exit = 1" in out and "Release approval is unknown" in out and "private" not in out
    assert first.main(args + ["--json"]) == 0
    assert json.loads(capsys.readouterr().out)["release_approved"] is None
    assert first.main(args[:-1] + ["0" * 64]) == 4
    assert "scanner_exit" not in capsys.readouterr().out


def test_bad_arguments(tmp_path, capsys):
    args = _args(tmp_path / "secret")
    assert first.main(args) == 4
    assert first.main(args + ["--project=7"]) == 2
    assert first.main(args + ["--pub", "secret"]) == 2
    assert "secret" not in capsys.readouterr().err


def _control(root, critical):
    import hashlib
    from scripts import ci
    from tests.test_ci import advisory, write
    from tests.test_ci_risk import _project

    checkout = root / "checkout"
    _project(checkout, nested=True)
    record = advisory("npm")
    record["database_specific"]["severity"] = "CRITICAL"
    db = write(root / "snapshot.json", [record] if critical else [])
    directory = root / ".depreach-ci" / "23"
    directory.parent.mkdir()
    assert ci.main([str(checkout), "--offline", "--advisories", str(db), "--fail-on", "critical",
                    "-o", str(directory)]) == int(critical)
    return directory, hashlib.sha256((directory / "summary.json").read_bytes()).hexdigest()


def test_rehearsal(tmp_path):
    outcomes = []
    for case in ("clean", "critical", "retry", "missing", "inconsistent"):
        root = tmp_path / case
        root.mkdir()
        critical = case in ("critical", "inconsistent")
        folder, digest = _control(root, critical)
        rows = [_row(state="failed" if critical else "success"),
                _row(30, "release", "skipped" if case == "critical" else "success")]
        if case == "retry":
            rows.insert(0, _row(22, state="failed"))
        if case == "missing":
            rows.pop(0)
        path = _export(root, *rows)

        def snapshot():
            return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}

        before = snapshot()
        result = first.inspect(path, **SCOPE, artifact=folder, summary_sha256=digest, publish="release")
        assert snapshot() == before
        assert result["release_approved"] is None and not result["dependency_proven"]
        if case == "missing":
            assert "scanner_exit" not in result and result["scan"] == "missing"
        else:
            assert result["coverage"] == "complete_for_inputs"
            assert "incomplete" not in str(result["next_steps"])
            assert result["critical_instances"] == 2 * critical
            assert result["scanner_exit"] == int(critical)
        outcomes.append((result["artifact"], any(s.startswith("Investigate") for s in result["next_steps"])))
    expected = [("verified", False)] * 3 + [("wrong_run", True), ("verified", True)]
    assert len(outcomes) == 5
    assert sum(a != b for a, b in zip(outcomes, expected)) == 0
    assert sum(state != "verified" for state, _ in outcomes) == 1


@pytest.mark.parametrize("case,exit_code", [("clean", 0), ("critical", 1), ("incomplete", 3)])
def test_documented_commands(tmp_path, monkeypatch, capsys, case, exit_code):
    from pathlib import Path
    import shlex

    doc = (Path(__file__).resolve().parents[1] / "docs/GITLAB_FIRST_RUN.md").read_text(encoding="utf8")
    commands = [shlex.split(line) for line in doc.splitlines() if line.startswith("python -m ")]
    assert len(commands) == 2
    if case == "incomplete":
        _, digest = _scan(tmp_path, critical=False, incomplete=True)
    else:
        _, digest = _control(tmp_path, case == "critical")
    _export(tmp_path, _row(state="failed" if exit_code else "success"), _row(30, "release"))
    monkeypatch.chdir(tmp_path)
    capsys.readouterr()
    for command in commands:
        assert command[:3] == ["python", "-m", "scripts.gitlab_first_run"]
        assert first.main([digest if arg == "DIGEST" else arg for arg in command[3:]]) == 0
        out = capsys.readouterr().out
        if "--json" in command:
            assert json.loads(out)["scanner_exit"] == exit_code
        else:
            assert "artifact = absent" in out
