"""Offline application migration from a scoped rule. The checker is always a double."""
import hashlib
import sys

import pytest
from packaging.markers import default_environment

from scripts import ci, isolated_tests
from tests.test_ci import advisory, read, release, write


_PIN = b"demo==1.2.0\n"
_APP = b"import demo\n\ndef convert(x):\n    return demo.old(x)  # private-app-source\n"
_UPDATED = _APP.replace(b"demo.old(x)", b"demo.new(x)")
_RULE = {
    "schema": 1, "purl": "pkg:pypi/demo@1.2.0", "target_purl": "pkg:pypi/demo@1.3.0",
    "module": "demo", "old": "old", "new": "new", "file": "app.py", "wrapper": "convert",
    "args": ["hello"], "expected": "HELLO", "reference": "https://example.org/upgrade",
}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _rule(root, **fields):
    data = {**_RULE, "sha256": _sha((root / "app.py").read_bytes()), **fields}
    return write(root.parent / "rule.json", data)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    default_environment()

    def forbidden(*args, **kwargs):
        pytest.fail("No network, Docker, project execution or unrequested verification")

    monkeypatch.setattr("socket.socket.connect", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr(isolated_tests, "run_checks", forbidden)
    monkeypatch.setattr(isolated_tests, "confirm", forbidden)
    monkeypatch.setitem(sys.modules, "demo", None)
    monkeypatch.setitem(sys.modules, "app", None)
    root = tmp_path / "source"
    root.mkdir()
    (tmp_path / "wheelhouse").mkdir()
    (root / "requirements.txt").write_bytes(_PIN)
    (root / "app.py").write_bytes(_APP)
    _rule(root)
    write(tmp_path / "db.json", [advisory()])
    write(tmp_path / "releases.json", [release("1.2.0"), release("1.3.0")])
    return root


def _args(root, out, *, rule=True, verify=False):
    args = [str(root), "--offline", "--advisories", str(root.parent / "db.json"),
            "--releases", str(root.parent / "releases.json"), "-o", str(out)]
    if rule:
        args += ["--python-migration", str(root.parent / "rule.json")]
    if verify:
        args += ["--verify-python", "unittest", "--wheelhouse", str(root.parent / "wheelhouse")]
    return args


def _scan(root, *opts, name="report", rule=True, verify=False):
    out = root.parent / name
    code = ci.main([*_args(root, out, rule=rule, verify=verify), *opts])
    summary = read(out / "summary.json")
    assert summary["exit_code"] == code
    for path in out.rglob("*"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        assert b"private-app-source" not in data and b"private-error" not in data
        assert b"return demo.old(x)" not in data and b"return demo.new(x)" not in data
        if path != out / "regression.py":
            assert b"hello" not in data.lower(), path.relative_to(out)
    assert not (root / "regression.py").exists() and not list(root.rglob("__pycache__"))
    return out, summary


def _checkout(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _evidence(out, status):
    record = read(out / "migration.json")
    assert record["status"] == status, record
    assert read(out / "summary.json")["migration"] == record
    assert record["rule_sha256"] == _sha((out.parent / "rule.json").read_bytes())
    if status in ("preview", "verified"):
        assert record["before_sha256"] == _sha(_APP) and record["after_sha256"] == _sha(_UPDATED)
        assert record["purl"] == _RULE["purl"] and record["target_purl"] == _RULE["target_purl"]
        edit, = record["edits"]
        offset = _APP.index(b"old")
        assert edit["line"] == 4 and edit["column"] == 17
        assert edit["start_byte"] == offset and edit["end_byte"] == offset + len(b"old")
        assert edit["before"] == "old" and edit["after"] == "new"
        regression = (out / "regression.py").read_bytes()
        assert b"convert" in regression and b"hello" in regression and b"HELLO" in regression
        assert record["regression_sha256"] == _sha(regression)
    return record


def test_preview_is_explicit_and_preserves_every_original_finding(repo):
    original = _checkout(repo)
    plain, ordinary = _scan(repo, name="ordinary", rule=False)
    assert ordinary["exit_code"] == 0 and not (plain / "migration.json").exists()
    assert not (plain / "regression.py").exists()
    out, summary = _scan(repo)
    assert summary["exit_code"] == 0 and not summary["applied"] and not summary["errors"]
    _evidence(out, "preview")
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["status"] == "proposed" and proposal["project_tests"] == "not_run"
    assert not proposal["apply_eligible"]
    assert proposal["rescan"]["status"] == "passed" and not proposal["rescan"]["remaining"]
    assert read(out / "findings.json") == read(plain / "findings.json")
    assert _checkout(repo) == original


@pytest.mark.parametrize("case", [
    "stale_hash", "wrong_installed", "wrong_target", "shadow", "local_module", "composed", "unused", "second_manifest",
    "second_update", "blocked_release",
])
def test_unconfirmed_or_ambiguous_migration_cannot_apply_even_the_pin(repo, case):
    if case == "stale_hash":
        _rule(repo, sha256="d" * 64)
    elif case == "wrong_installed":
        _rule(repo, purl="pkg:pypi/demo@1.1.0")
    elif case == "wrong_target":
        _rule(repo, target_purl="pkg:pypi/demo@1.4.0")
    elif case == "local_module":
        (repo / "demo.py").write_bytes(b"def old(value):\n    return value\n")
    elif case in ("shadow", "composed", "unused"):
        change = {
            "shadow": _APP.replace(b"convert(x)", b"convert(demo)").replace(b"old(x)", b"old(demo)"),
            "composed": _APP.replace(b"demo.old(x)", b"demo.old(x).upper()"),
            "unused": _APP.replace(b"demo.old(x)", b"x"),
        }[case]
        (repo / "app.py").write_bytes(change)
        _rule(repo)
    elif case == "second_manifest":
        (repo / "requirements-extra.txt").write_bytes(b"other==1.0.0\n")
    elif case == "second_update":
        (repo / "requirements.txt").write_bytes(_PIN + b"helper==1.2.0\n")
        other = {**advisory(name="helper"), "id": "TEST-2", "aliases": ["CVE-2099-1111"]}
        write(repo.parent / "db.json", [advisory(), other])
        releases = read(repo.parent / "releases.json")
        for version in ("1.2.0", "1.3.0"):
            item = release(version)
            item["info"]["name"] = "helper"
            item["urls"][0]["filename"] = f"helper-{version}-py3-none-any.whl"
            releases.append(item)
        write(repo.parent / "releases.json", releases)
    else:
        write(repo.parent / "releases.json", [release("1.2.0")])
    original = _checkout(repo)
    out, summary = _scan(repo, "--apply", verify=True)
    assert summary["exit_code"] == 3 and not summary["applied"] and not summary["errors"], summary
    _evidence(out, "blocked")
    assert _checkout(repo) == original
    assert not (out / "regression.py").exists()
    if case == "second_update":
        actions = read(out / "project-0001/proposal.json")["actions"]
        assert len([a for a in actions if a["status"] == "proposed"]) == 2


@pytest.mark.parametrize("bad", [{"schema": True}, {"extra": "private-error"}, {"sha256": "bad"}])
def test_invalid_rule_is_an_input_error(repo, bad):
    _rule(repo, **bad)
    original = _checkout(repo)
    _, summary = _scan(repo)
    assert summary["exit_code"] == 4 and summary["errors"] and not summary["applied"]
    assert _checkout(repo) == original


def test_a_checkout_cannot_supply_its_own_rule(repo):
    out = repo.parent / "untrusted"
    path = repo / "rule.json"
    path.write_bytes((repo.parent / "rule.json").read_bytes())
    args = _args(repo, out)
    args[args.index("--python-migration") + 1] = str(path)
    original = _checkout(repo)
    assert ci.main(args) == 4
    summary = read(out / "summary.json")
    assert summary["errors"] and not summary["applied"] and _checkout(repo) == original


@pytest.mark.parametrize("flag", ["--apply", "--github-draft"])
def test_writes_require_python_verification_and_local_delivery_only(repo, flag, capsys):
    out = repo.parent / "invalid"
    args = _args(repo, out, verify=flag == "--github-draft")
    if flag == "--github-draft":
        # Isolate the migration restriction from the normal offline draft restriction.
        args.remove("--offline")
    with pytest.raises(SystemExit) as exc:
        ci.main([*args, flag])
    stderr = capsys.readouterr().err
    assert exc.value.code == 2 and "--python-migration" in stderr and "unrecognized arguments" not in stderr
    assert not out.exists()


def _checker(monkeypatch, root, outcome):
    calls = []
    expected = {"requirements.txt": (_PIN, b"demo==1.3.0\n"), "app.py": (_APP, _UPDATED)}
    inputs = {"before": "a" * 64, "after": "b" * 64}

    def check_inputs(current, updates, config):
        assert current == root and config["python_profile"] == "unittest"
        assert config["wheelhouse"] == root.parent / "wheelhouse"
        assert [p for p, _, _ in updates] == [root / "requirements.txt", root / "app.py"]
        assert {p.relative_to(root).as_posix(): (before, after) for p, before, after in updates} == expected
        assert all(path.read_bytes() == before for path, before, _ in updates)
        regression = config["regression"]
        assert isinstance(regression, bytes) and b"convert" in regression and b"hello" in regression
        return _sha(regression)

    def verify(current, updates, **config):
        digest = check_inputs(current, updates, config)
        calls.append(("run_checks", digest))
        status = "failed" if outcome == "failed" else "passed"
        result = {"schema_version": 1, "python_profile": "unittest", "status": status, "reasons": [],
                  "verified_inputs": inputs, "regression_sha256": digest}
        for side in ("before", "after"):
            result[side] = {"tests": 2, "suite_sha256": "c" * 64, "regression_sha256": digest,
                            "status": "passed" if side == "before" else status}
        if outcome == "missing_digest":
            result.pop("regression_sha256")
        elif outcome in ("before", "after"):
            result[outcome]["regression_sha256"] = "0" * 64
        return result

    def confirm(current, updates, report, **config):
        digest = check_inputs(current, updates, config)
        calls.append(("confirm", digest))
        # A purported confirmation cannot override a missing or inconsistent regression digest.
        if outcome in ("passed", "unconfirmed"):
            assert report["regression_sha256"] == digest
            assert all(report[side]["regression_sha256"] == digest for side in ("before", "after"))
        return None if outcome == "unconfirmed" else inputs

    monkeypatch.setattr(isolated_tests, "run_checks", verify)
    monkeypatch.setattr(isolated_tests, "confirm", confirm)
    return calls


@pytest.mark.parametrize("outcome", ["passed", "failed", "unconfirmed", "before", "after", "missing_digest"])
def test_application_and_pin_are_checked_together_before_any_write(repo, monkeypatch, outcome):
    calls = _checker(monkeypatch, repo, outcome)
    original = _checkout(repo)
    out, summary = _scan(repo, "--apply", verify=True)
    digest = _sha((out / "regression.py").read_bytes())
    assert calls[0] == ("run_checks", digest)
    if outcome == "failed":
        assert len(calls) == 1
    elif outcome in ("passed", "unconfirmed"):
        assert calls[1:] == [("confirm", digest)]
    if outcome == "passed":
        assert summary["exit_code"] == 0 and summary["verification"] == "passed"
        assert sorted(summary["applied"]) == ["app.py", "requirements.txt"]
        assert _checkout(repo) == {"app.py": _UPDATED, "requirements.txt": b"demo==1.3.0\n"}
        _evidence(out, "verified")
    else:
        assert summary["exit_code"] == 3 and summary["verification"] in {"blocked", "failed"}
        assert not summary["applied"] and _checkout(repo) == original
        _evidence(out, "blocked")


def test_original_finding_policy_cannot_be_bypassed_by_migration(repo):
    original = _checkout(repo)
    _, summary = _scan(repo, "--fail-on", "high", "--apply", verify=True)
    assert summary["exit_code"] == 1 and summary["policy"]["triggered"] and not summary["applied"]
    assert _checkout(repo) == original


def test_verified_preview_without_apply_leaves_both_files_untouched(repo, monkeypatch):
    calls = _checker(monkeypatch, repo, "passed")
    original = _checkout(repo)
    out, summary = _scan(repo, verify=True)
    assert len(calls) == 2 and summary["exit_code"] == 0 and not summary["applied"]
    _evidence(out, "verified")
    assert _checkout(repo) == original


def test_source_changed_after_confirmation_is_preserved_and_pin_is_not_written(repo, monkeypatch):
    calls = _checker(monkeypatch, repo, "passed")
    confirm = isolated_tests.confirm
    changed = _APP + b"# concurrent change\n"

    def after_confirmation(*args, **kwargs):
        verified = confirm(*args, **kwargs)
        (repo / "app.py").write_bytes(changed)
        return verified

    monkeypatch.setattr(isolated_tests, "confirm", after_confirmation)
    _, summary = _scan(repo, "--apply", verify=True)
    assert len(calls) == 2 and summary["exit_code"] == 4 and summary["errors"]
    assert not summary["applied"] and _checkout(repo) == {"app.py": changed, "requirements.txt": _PIN}


def test_second_file_write_failure_rolls_back_first_file(repo, monkeypatch):
    calls = _checker(monkeypatch, repo, "passed")
    original, replace = _checkout(repo), ci._replace
    attempted = []

    def fail_second(path, before, after):
        attempted.append((path, before, after))
        if len(attempted) == 2:
            raise OSError("private-error")
        replace(path, before, after)

    monkeypatch.setattr(ci, "_replace", fail_second)
    _, summary = _scan(repo, "--apply", verify=True)
    assert len(calls) == 2 and len(attempted) == 3
    path, before, after = attempted[0]
    assert attempted[-1] == (path, after, before)
    assert summary["exit_code"] == 4 and not summary["applied"] and summary["errors"]
    assert _checkout(repo) == original
