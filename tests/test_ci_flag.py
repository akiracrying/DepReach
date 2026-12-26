"""An explicitly approved flag change leaves both the finding and its open risk intact."""
import builtins
import hashlib
import io
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest
from packaging.markers import default_environment

from scripts import ci, isolated_tests
from tests.test_ci import read, write
from tests.test_ci_risk import _epss, _kev
from tests.test_isolated_tests import IMAGE, _snapshot


_PURL = "pkg:pypi/demo@1.0"
_ALIAS = "CVE-2099-11111"
_PINS = b"demo==1.0\n"
_FILE = "feature-flags.json"
_BEFORE = (b'{\r\n  "features" : {"exporter":true, "other": true},\r\n'
           b'  "exporter": true, "tag": "private-toggle-value"\r\n}\r\n')
_AFTER = _BEFORE.replace(b'"exporter":true', b'"exporter":false', 1)
_PRIVATE = (b"exporter", b'"features"', b"private-toggle-value", b"private-application-source")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _advisory():
    return {"id": "TEST-1", "aliases": [_ALIAS], "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"}, "versions": ["1.0"]}]}


def _entry(**changes):
    return {"purl": _PURL, "advisory": "TEST-1", "upstream": "no_fix_available",
            "owner": "example-team", "review_by": "2099-12-31", "reference": "https://example.org/advisory",
            "measures": ["Disable the affected optional function."], **changes}


def _policy(repo, *entries):
    return write(repo.parent / "policy.json", {"schema_version": 1, "mitigations": list(entries)})


def _rule(repo, **changes):
    policy = repo.parent / "policy.json"
    return write(repo.parent / "rule.json", {
        "schema_version": 1, "manifest": "requirements.txt", "purl": _PURL, "advisory": "TEST-1",
        "file": _FILE, "keys": ["features", "exporter"], "before_sha256": _sha(_BEFORE),
        "after_sha256": _sha(_AFTER), "mitigations_sha256": _sha(policy.read_bytes()), **changes,
    })


@pytest.fixture
def repo(tmp_path, monkeypatch):
    # Windows marker defaults can query the host version in a child process.
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network, package manager or external command permitted")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(_PINS)
    (root / _FILE).write_bytes(_BEFORE)
    (root / "app.py").write_bytes(b"raise AssertionError('private-application-source')\n")
    write(tmp_path / "osv.json", [_advisory()])
    _policy(root, _entry())
    _rule(root)
    return root


@pytest.fixture
def checker(repo, monkeypatch):
    state = SimpleNamespace(copies=[], fail_on=0, edit=None, pins=_PINS)

    def fake(command, **kwargs):
        assert command[:2] == ["trusted-docker", "run"] and IMAGE in command
        assert "--pull=never" in command and command[command.index("--network") + 1] == "none"
        assert not kwargs["shell"]
        folder = _snapshot(command)
        assert not folder.is_relative_to(repo)
        assert {file.name for file in folder.iterdir()} == {_FILE, "requirements.txt", "app.py"}
        assert (folder / "requirements.txt").read_bytes() == state.pins
        assert (repo / _FILE).read_bytes() == _BEFORE
        state.copies.append((folder / _FILE).read_bytes())
        if len(state.copies) == 2 and state.edit:
            state.edit()
        return subprocess.CompletedProcess(command, int(len(state.copies) == state.fail_on))

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "trusted-docker")
    monkeypatch.setattr(isolated_tests.subprocess, "run", fake)
    return state


def _args(repo, *, policy=True, rule=None):
    args = [str(repo), "--advisories", str(repo.parent / "osv.json"),
            "--mitigation-rule", str(rule or repo.parent / "rule.json")]
    if policy:
        args += ["--mitigations", str(repo.parent / "policy.json")]
    return args


def test_wheel_hash_does_not_prevent_a_separate_approved_flag_change(repo, checker):
    pins = b"demo==1.0 --hash=sha256:" + b"a" * 64 + b"\n"
    checker.pins = pins
    (repo / "requirements.txt").write_bytes(pins)
    out = repo.parent / "flag-only"
    assert ci.main([*_args(repo), "--verify-image", IMAGE, "--apply", "-o", str(out)]) == 0
    assert checker.copies == [_BEFORE, _AFTER]
    assert (repo / "requirements.txt").read_bytes() == pins
    assert (repo / _FILE).read_bytes() == _AFTER
    assert read(out / "summary.json")["applied"] == [_FILE]


def _private_data_absent(out):
    for path in out.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert not any(token in data for token in _PRIVATE), path.relative_to(out)


def _run(repo, *flags, name="result", expected=0):
    out = repo.parent / name
    inputs = (repo / "requirements.txt").read_bytes()
    code = ci.main([*_args(repo), "--offline", *flags, "-o", str(out)])
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == expected, (summary["errors"], summary.get("mitigation_control"))
    _private_data_absent(out)
    assert (repo / "requirements.txt").read_bytes() == inputs
    control = read(out / "mitigation-control.json")
    assert control == summary["mitigation_control"] and control["effect"] == "unverified"
    if control["status"] != "applied":
        assert not summary["applied"]
    return out, summary, control


def _assert_open(out):
    findings = read(out / "findings.json")
    assert findings == read(out / "project-0001/findings.json")
    row, = findings
    assert row["purl"] == _PURL and row["cve"] == _ALIAS and "TEST-1" in row["aliases"]
    assert row["reachability"]["status"] == "unsupported" and row["reachability"]["is_reachable"] is None
    assert len(read(out / "results.sarif")["runs"][0]["results"]) == 1
    risk, = read(out / "project-0001/open-risks.json")
    assert risk["status"] == "open" and risk["purl"] == _PURL
    assert {risk["advisory"], *risk["aliases"]} == {"TEST-1", _ALIAS}
    assert risk["mitigation_status"] == "active" and risk["fix_status"] == "no_fix_available"
    assert risk["candidate_version"] is None and risk["next_action"]["kind"] == "verify_mitigation"
    return findings, risk


@pytest.mark.parametrize("record_id,rule_id", [("TEST-1", "TEST-1"), (_ALIAS, "TEST-1"), ("TEST-1", _ALIAS)])
def test_preview_is_read_only_and_preserves_the_original_findings(repo, record_id, rule_id, capsys):
    policy = _policy(repo, _entry(advisory=record_id))
    _rule(repo, advisory=rule_id)
    out, summary, control = _run(repo)
    assert summary["findings"] == 1 and summary["mitigations_sha256"] == _sha(policy.read_bytes())
    assert control["status"] == "proposed" and control["project_tests"] == "not_run"
    assert (repo / _FILE).read_bytes() == _BEFORE
    assert not (out / "verification.json").exists()
    _assert_open(out)
    stdout, stderr = capsys.readouterr()
    assert not any(token in (stdout + stderr).encode() for token in _PRIVATE)


@pytest.mark.parametrize("apply", [False, True])
def test_two_checks_are_required_and_a_second_run_never_reapplies_the_flag(repo, checker, apply):
    flags = ["--verify-image", IMAGE] + (["--apply"] if apply else [])
    out, summary, control = _run(repo, *flags)
    assert checker.copies == [_BEFORE, _AFTER]
    assert summary["verification"] == control["project_tests"] == "passed"
    assert control["status"] == ("applied" if apply else "verified")
    assert summary["applied"] == ([_FILE] if apply else [])
    assert (repo / _FILE).read_bytes() == (_AFTER if apply else _BEFORE)
    checked = read(out / "verification.json")
    assert checked["before"]["exit_code"] == checked["after"]["exit_code"] == 0
    original = _assert_open(out)
    if apply:
        repeat, second, result = _run(repo, *flags, name="rechecked")
        assert result["status"] == "already_disabled" and result["project_tests"] == "not_run"
        assert checker.copies == [_BEFORE, _AFTER] and not second["applied"]
        assert (repo / _FILE).read_bytes() == _AFTER and _assert_open(repeat) == original


@pytest.mark.parametrize("case,exit_code,checks", [
    ("policy", 1, "not_run"), ("baseline_failure", 3, "blocked"), ("regression", 3, "failed"),
    ("stale_flag", 3, "blocked"), ("changed_source", 3, "blocked"),
])
def test_a_failed_gate_never_writes_or_suppresses_the_risk(repo, checker, case, exit_code, checks):
    flags = ["--verify-image", IMAGE, "--apply"]
    if case == "policy":
        flags += ["--fail-on", "any"]
    elif case == "baseline_failure":
        checker.fail_on = 1
    elif case == "regression":
        checker.fail_on = 2
    elif case == "stale_flag":
        checker.edit = lambda: (repo / _FILE).write_bytes(_BEFORE + b"\n")
    else:
        checker.edit = lambda: (repo / "app.py").write_bytes(b"# changed\n")
    out, summary, control = _run(repo, *flags, expected=exit_code)
    assert control["project_tests"] == checks and not summary["applied"]
    assert (repo / _FILE).read_bytes() == (_BEFORE + b"\n" if case == "stale_flag" else _BEFORE)
    if case == "policy":
        assert summary["policy"]["triggered"] and not checker.copies
    else:
        assert control["status"] == "blocked" and summary["verification"] == checks
        assert checker.copies == ([_BEFORE] if case == "baseline_failure" else [_BEFORE, _AFTER])
    _assert_open(out)


@pytest.mark.parametrize("filename", ["rule.json", "policy.json", "osv.json"])
def test_changed_external_authorization_invalidates_both_passing_checks(repo, checker, filename):
    external = repo.parent / filename
    checker.edit = lambda: external.write_bytes(external.read_bytes() + b"\n")
    out, summary, control = _run(repo, "--verify-image", IMAGE, "--apply", expected=3)
    assert checker.copies == [_BEFORE, _AFTER] and not summary["applied"]
    assert control["status"] == "blocked" and control["reason"] == "control_inputs_changed"
    assert (repo / _FILE).read_bytes() == _BEFORE
    _assert_open(out)


def test_kev_policy_and_risk_scores_survive_a_temporary_control(repo, checker):
    kev = _kev(repo.parent, cve=_ALIAS)
    epss = _epss(repo.parent, rows=[(_ALIAS, "0.61", "0.95")])
    out, summary, control = _run(repo, "--kev", str(kev), "--epss", str(epss), "--fail-on-kev",
                                 "--verify-image", IMAGE, "--apply", expected=1)
    assert summary["risk"]["triggered"] and summary["risk"]["kev_findings"] == 1
    assert control["project_tests"] == "not_run" and not checker.copies and not summary["applied"]
    assert (repo / _FILE).read_bytes() == _BEFORE
    findings, _ = _assert_open(out)
    signals = findings[0]["risk"]
    assert signals["kev"]["status"] == "listed" and signals["epss"]["max_probability"] == 0.61
    result, = read(out / "results.sarif")["runs"][0]["results"]
    assert result["properties"]["risk"] == signals


def test_another_advisory_for_the_version_cannot_hide_its_fix_hint_in_a_grouped_plan(repo, checker):
    other = {"id": "TEST-2", "affected": [{
        "package": {"ecosystem": "PyPI", "name": "demo"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}],
    }]}
    write(repo.parent / "osv.json", [_advisory(), other])
    out, summary, control = _run(repo, "--verify-image", IMAGE, "--apply", expected=3)
    action, = read(out / "project-0001/plan.json")["actions"]
    assert action["status"] == "no_version_evidence" and summary["findings"] == 2
    risks = read(out / "project-0001/open-risks.json")
    assert len(risks) == 2 and all(r["status"] == "open" for r in risks)
    assert control["status"] == "blocked" and control["reason"] == "fix_evidence"
    assert not checker.copies and (repo / _FILE).read_bytes() == _BEFORE


def test_skipped_manifest_blocks_a_control_even_with_a_matched_open_risk(repo, checker):
    write(repo / "package.json", {"name": "another-app", "version": "1.0.0"})
    out, summary, control = _run(repo, "--verify-image", IMAGE, "--apply", expected=3)
    assert summary["skipped"] == [{"path": "package.json", "reason": "unsupported_or_missing_lock"}]
    assert control["status"] == "blocked" and control["reason"] == "scan_incomplete"
    assert not checker.copies and (repo / _FILE).read_bytes() == _BEFORE
    _assert_open(out)


@pytest.mark.parametrize("line,gap", [
    (b"demo==2.0\n", "conflicting_package_instances"),
    (b"-r more.in\n", "unsupported_requirements_directive"),
    (b"other>=2\n", "unresolved_requirement"),
])
def test_missing_or_conflicting_pins_block_an_otherwise_approved_control(repo, checker, line, gap):
    (repo / "requirements.txt").write_bytes(_PINS + line)
    out, summary, control = _run(repo, "--verify-image", IMAGE, "--apply", expected=3)
    project, = summary["projects"]
    assert gap in project["inventory_reasons"] and summary["findings"] == 1
    assert control["status"] == "blocked" and control["reason"] == "scan_incomplete"
    assert control["project_tests"] == "not_run" and not checker.copies
    assert not (out / "verification.json").exists() and (repo / _FILE).read_bytes() == _BEFORE
    _assert_open(out)


def test_a_flag_that_is_false_in_another_revision_is_not_the_approved_after_image(repo, checker):
    current = _AFTER + b"\n"
    (repo / _FILE).write_bytes(current)
    out, _, control = _run(repo, "--verify-image", IMAGE, "--apply", expected=3)
    assert control["status"] == "blocked" and control["reason"] == "before_mismatch"
    assert not checker.copies and (repo / _FILE).read_bytes() == current
    _assert_open(out)


@pytest.mark.parametrize("case,reason", [
    ("expired", "inactive_mitigation"), ("absent", "inactive_mitigation"),
    ("unknown", "inactive_mitigation"), ("fixed", "fix_evidence"), ("multiple", "inactive_mitigation"),
    ("other_policy", "inactive_mitigation"), ("new_fix", "fix_evidence"),
    ("other_package", "risk_not_found"), ("other_advisory", "risk_not_found"),
    ("no_finding", "risk_not_found"), ("other_manifest", "manifest_mismatch"),
    ("changed_policy", "policy_mismatch"), ("wrong_before", "before_mismatch"), ("wrong_after", "after_mismatch"),
    ("missing_key", "flag_path_missing"), ("not_boolean", "flag_not_boolean"),
    ("duplicate", "duplicate_flag_key"), ("missing_file", "unsafe_flag_file"),
])
def test_unconfirmed_control_never_reaches_docker_or_modifies_a_file(repo, checker, case, reason):
    if case == "expired":
        _policy(repo, _entry(review_by="2000-01-01"))
    elif case == "absent":
        _policy(repo)
    elif case == "unknown":
        _policy(repo, _entry(upstream="unknown"))
    elif case == "fixed":
        _policy(repo, _entry(upstream="fix_available"))
    elif case == "multiple":
        _policy(repo, _entry(), _entry(advisory=_ALIAS))
    elif case == "other_policy":
        _policy(repo, _entry(purl="pkg:pypi/demo@1.1"))
    elif case == "new_fix":
        advisory = _advisory()
        advisory["affected"][0] = {
            "package": {"ecosystem": "PyPI", "name": "demo"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}]}],
        }
        write(repo.parent / "osv.json", [advisory])
    elif case == "no_finding":
        write(repo.parent / "osv.json", [])
    elif case == "missing_file":
        (repo / _FILE).rename(repo.parent / "missing.json")
    changes = {
        "other_package": {"purl": "pkg:pypi/demo@1.1"},
        "other_advisory": {"advisory": "TEST-99"},
        "other_manifest": {"manifest": "other/requirements.txt"},
        "wrong_before": {"before_sha256": "e" * 64},
        "wrong_after": {"after_sha256": "f" * 64},
        "missing_key": {"keys": ["features", "missing"]},
    }.get(case, {})
    if case in {"not_boolean", "duplicate"}:
        value = b'"true"' if case == "not_boolean" else b'true,"exporter":true'
        raw = _BEFORE.replace(b"true", value, 1)
        (repo / _FILE).write_bytes(raw)
        changes["before_sha256"] = _sha(raw)
    _rule(repo, **changes)
    if case == "changed_policy":
        _policy(repo, _entry(owner="another-team"))
    originals = {p.name: p.read_bytes() for p in repo.iterdir()}
    out, summary, control = _run(repo, "--verify-image", IMAGE, "--apply", expected=3)
    assert control["status"] == "blocked" and control["reason"] == reason, control
    assert control["project_tests"] == "not_run" and not checker.copies
    assert not (out / "verification.json").exists() and not summary["applied"]
    assert originals == {p.name: p.read_bytes() for p in repo.iterdir()}
    if case == "no_finding":
        assert not summary["findings"] and not read(out / "project-0001/open-risks.json")
        for name in ("summary.md", "index.html"):
            text = (out / name).read_text(encoding="utf-8")
            assert "No temporary control was applied." in text and "The advisory remains open." not in text
    else:
        risk, = read(out / "project-0001/open-risks.json")
        assert risk["status"] == "open" and summary["findings"] == 1
        if case == "new_fix":
            assert risk["candidate_version"] == "1.1" and risk["fix_status"] == "conflicting"


@pytest.mark.parametrize("case", [
    "internal_rule", "broken_json", "unsupported_schema", "unexpected_field",
    "unapproved_file", "traversal", "invalid_hash", "unchanged_hash", "empty_path",
])
def test_invalid_or_internal_authorization_is_a_configuration_error(repo, checker, case):
    policy = repo.parent / "policy.json"
    rule = _rule(repo, **{
        "unsupported_schema": {"schema_version": 2}, "unexpected_field": {"value": "private-toggle-value"},
        "unapproved_file": {"file": "settings.json"}, "traversal": {"file": "../feature-flags.json"},
        "invalid_hash": {"mitigations_sha256": "bad"}, "unchanged_hash": {"after_sha256": _sha(_BEFORE)},
        "empty_path": {"keys": []},
    }.get(case, {}))
    if case == "internal_rule":
        rule = write(repo / "untrusted-rule.json", read(rule))
    elif case == "broken_json":
        rule.write_bytes(b'{"private-toggle-value":')
    out = repo.parent / "invalid"
    code = ci.main([*_args(repo, policy=False, rule=rule), "--mitigations", str(policy), "--offline",
                    "--verify-image", IMAGE, "--apply", "-o", str(out)])
    report = read(out / "summary.json")
    assert code == report["exit_code"] == 4 and report["errors"]
    assert not report["applied"] and not checker.copies and (repo / _FILE).read_bytes() == _BEFORE
    _private_data_absent(out)


def test_internal_policy_is_rejected_before_it_can_be_read_or_reported_as_active(repo, checker, monkeypatch):
    policy = write(repo / "untrusted-policy.json", {
        "schema_version": 1, "mitigations": [_entry(owner="untrusted-policy-owner")],
    })
    _rule(repo, mitigations_sha256=_sha(policy.read_bytes()))
    out = repo.parent / "internal"
    opened = []

    def observe(original):
        def watch(path, *args, **kwargs):
            if isinstance(path, (str, os.PathLike)) and Path(path).absolute() == policy:
                opened.append(path)
            return original(path, *args, **kwargs)
        return watch

    with monkeypatch.context() as calls:
        for module in (builtins, io, os):
            calls.setattr(module, "open", observe(module.open))
        code = ci.main([*_args(repo, policy=False), "--mitigations", str(policy), "--offline",
                        "--verify-image", IMAGE, "--apply", "-o", str(out)])
    assert not opened and not checker.copies and (repo / _FILE).read_bytes() == _BEFORE
    summary = read(out / "summary.json")
    assert code == summary["exit_code"] == 4 and summary["errors"]
    assert summary["projects_scanned"] == 0 and not list(out.rglob("open-risks.json"))
    assert all(b"untrusted-policy-owner" not in p.read_bytes() for p in out.rglob("*") if p.is_file())


@pytest.mark.parametrize("case", [
    "no_policy", "unverified_apply", "draft", "compare", "python_checker", "node_checker", "migration", "omit_dev",
    "pypi_snapshot", "npm_snapshot", "cargo_snapshot", "allow_pypi", "allow_npm", "allow_cargo",
])
def test_mixed_or_unverified_execution_is_an_argument_error(repo, case, capsys):
    options = _args(repo, policy=case != "no_policy")
    snapshots = {"pypi_snapshot": "--releases", "npm_snapshot": "--npm-releases",
                 "cargo_snapshot": "--cargo-releases"}
    if case in snapshots:
        options += [snapshots[case], str(write(repo.parent / "releases.json", []))]
    elif case.startswith("allow_"):
        options += ["--" + case.replace("_", "-")]
    elif case == "unverified_apply":
        options += ["--apply"]
    elif case == "draft":
        options += ["--github-draft", "--verify-image", IMAGE]
    elif case == "compare":
        base = repo.parent / "base"
        base.mkdir()
        (base / "requirements.txt").write_bytes(_PINS)
        options += ["--base-root", str(base)]
    elif case == "migration":
        options += ["--python-migration", str(repo.parent / "rule.json")]
    elif case == "python_checker":
        options += ["--verify-python", "unittest"]
    elif case == "node_checker":
        options += ["--verify-node"]
    elif case == "omit_dev":
        options += ["--omit-dev"]
    out = repo.parent / "rejected"
    with pytest.raises(SystemExit) as exc:
        ci.main([*options, "-o", str(out)])
    assert exc.value.code == 2 and not out.exists() and (repo / _FILE).read_bytes() == _BEFORE
    diagnostic = capsys.readouterr().err
    assert "temporary control" in diagnostic or "--mitigation-rule requires" in diagnostic
