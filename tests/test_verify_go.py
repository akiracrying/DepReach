"""Verify the CLI gate with real synthetic archives and a simulated Docker boundary."""
from copy import deepcopy
import json
import subprocess
from types import SimpleNamespace

import pytest

from scripts import ci, isolated_tests
from tests.test_ci import read
from tests.test_ci_go_fix import (
    _args, _assert_proposed, _inputs, _proposal, _scan, _sha, case, offline,
)
from tests.test_isolated_tests import IMAGE, _snapshot


_GO = "--verify-go"
_RESULTS = {"tests": 3, "suite_sha256": "7" * 64}


@pytest.fixture
def runner(monkeypatch, case):
    state = SimpleNamespace(copies=[], edits=None, before=_RESULTS, after=_RESULTS)
    (case.root / ".env").write_bytes(b"private-do-not-forward")
    (case.root / "app_test.go").write_bytes(b"package app\n")
    monkeypatch.setenv("GOPROXY", "https://private-do-not-forward.invalid")
    monkeypatch.setenv("GITHUB_TOKEN", "private-do-not-forward")

    def invoke(command, **kwargs):
        assert command[:2] == ["local-docker", "run"] and kwargs["shell"] is False
        assert command[command.index("--network") + 1] == "none"
        assert set(("--read-only", "--cap-drop=ALL", "--pull=never", "--user=65534:65534",
                    "--security-opt=no-new-privileges")) <= set(command)
        assert command[command.index("--entrypoint") + 1:] == [
            "/bin/sh", isolated_tests.GO_IMAGE, "-ec", isolated_tests._GO_COMMAND[-1]]
        script = command[-1]
        assert all(term in script for term in ("env -i", "CGO_ENABLED=0", "GOTOOLCHAIN=local",
                                               "GOWORK=off", "GOPROXY=file:///proxy", "GOSUMDB=off",
                                               "GOENV=off", "go1.26.12", "/checker/run.go"))
        assert "private-do-not-forward" not in repr([command, kwargs["env"]])
        assert str(case.proxy) not in repr(command) and str(case.root) not in repr(command)
        snapshot = _snapshot(command)
        side = "before" if not state.copies else "after"
        assert snapshot.name == side and not (snapshot / ".env").exists()
        proxy = snapshot.parent / "proxy" / side
        checker = snapshot.parent / "checker"
        mounts = [arg for arg in command if arg.startswith("type=bind")]
        assert len(mounts) == 3
        assert f"type=bind,source={proxy},target=/proxy,readonly" in mounts
        assert f"type=bind,source={checker},target=/checker,readonly" in mounts
        assert (checker / "run.go").read_bytes() == isolated_tests._GO_CHECKER.read_bytes()
        manifest = read(proxy / "expected.json")
        assert manifest["module"] == "example.org/app"
        assert manifest["requires"]["example.org/leaf"] == ("v1.2.3" if side == "before" else "v1.2.4")
        assert _inputs(snapshot) == getattr(case, side)
        assert _inputs(case.root) == case.before
        assert manifest["mod_sha256"] == _sha(_inputs(snapshot)[0])
        assert manifest["sum_sha256"] == _sha(_inputs(snapshot)[1])
        state.copies.append(snapshot)
        result = getattr(state, side)
        if side == "after" and state.edits:
            state.edits()
        if type(result) is int:
            return subprocess.CompletedProcess(command, result)
        payload = result if isinstance(result, bytes) else json.dumps(result).encode()
        kwargs["stdout"].write(payload)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "local-docker")
    monkeypatch.setattr(isolated_tests.subprocess, "run", invoke)
    return state


@pytest.mark.parametrize("apply,have_sums", [(False, False), (True, False), (True, True)])
def test_verified_go_pairs_are_checked_and_applied_only_on_request(case, runner, apply, have_sums):
    if have_sums:
        (case.root / "go.sum").write_bytes(case.after[1])
        case.before = _inputs(case.root)
    out, summary = _scan(case, _GO, *(["--apply"] if apply else []))
    assert _inputs(case.root) == (case.after if apply else case.before)
    assert len(runner.copies) == 2 and not any(p.exists() for p in runner.copies)
    assert summary["applied"] == ((["go.mod"] if have_sums else ["go.mod", "go.sum"]) if apply else [])
    _assert_proposed(case, out, verified=True)
    evidence = read(out / "verification.json")
    assert evidence["status"] == "passed" and evidence["go_profile"] is True
    assert evidence["go_preparation"]["before"]["modules"] == 2
    checks = summary["go_checks"]
    assert checks["tests"] == 3 and checks["suite_sha256"] == _RESULTS["suite_sha256"]
    assert checks["input_sha256"]["before"] != checks["input_sha256"]["after"]
    assert checks["profile"] == "go test" and checks["toolchain"] == isolated_tests.GO_VERSION
    assert "same 3 tests with go test" in (out / "index.html").read_text(encoding="utf-8")
    assert "same 3 tests with go test" in (out / "summary.md").read_text(encoding="utf-8")
    assert "private-do-not-forward" not in (out / "verification.json").read_text(encoding="utf-8")


@pytest.mark.parametrize("side,result,reason", [
    ("before", 2, "before_failed"), ("after", 2, "after_failed"), ("after", 126, "after_runtime_error"),
    ("after", {**_RESULTS, "tests": 0}, "invalid_test_evidence"),
    ("before", {**_RESULTS, "tests": True}, "invalid_test_evidence"),
    ("after", {**_RESULTS, "tests": 2}, "test_suite_changed"),
    ("after", {**_RESULTS, "suite_sha256": "8" * 64}, "test_suite_changed"),
    ("after", b"private-do-not-forward", "invalid_test_evidence"),
    ("after", {**_RESULTS, "stdout": "private-do-not-forward"}, "invalid_test_evidence"),
])
def test_failure_never_commits_or_leaks_output(case, runner, side, result, reason):
    setattr(runner, side, result)
    out, summary = _scan(case, _GO, "--apply", expected=3)
    assert len(runner.copies) == (1 if side == "before" else 2)
    assert reason in summary["verification_reasons"] and "go_checks" not in summary
    assert not _proposal(out)["apply_eligible"] and _inputs(case.root) == case.before
    assert b"private-do-not-forward" not in (out / "verification.json").read_bytes()


@pytest.mark.parametrize("which", ["receipts", "zip", "source"])
def test_changed_inputs_revoke_a_successful_test_result(case, runner, which):
    def edit():
        path = {"receipts": case.downloads, "zip": case.proxy / "example.org/leaf/@v/v1.2.4.zip",
                "source": case.root / "app.go"}[which]
        path.write_bytes(path.read_bytes() + b"\n")

    runner.edits = edit
    out, summary = _scan(case, _GO, "--apply", expected=3)
    assert summary["verification_reasons"] == ["unconfirmed_verification_inputs"]
    assert not _proposal(out)["apply_eligible"] and _inputs(case.root) == case.before


@pytest.mark.parametrize("key", ["profile", "checker", "image", "command", "proxy", "suite", "downgrade",
                                 "missing", "null", "download", "bad_inputs", "lookup"])
def test_revalidation_is_specific_to_the_builtin_checker(case, runner, key):
    out, _ = _scan(case, _GO)
    report = read(out / "verification.json")
    args = dict(image=isolated_tests.GO_IMAGE, timeout=300, exclude=(),
                go_inputs=(case.proxy, case.downloads, out))
    updates = [(case.root / name, old, new) for name, old, new in zip(("go.mod", "go.sum"), case.before, case.after)]
    assert isolated_tests.confirm(case.root, updates, report, **args)
    forged = deepcopy(report)
    if key == "profile":
        forged["go_profile"] = 1
    elif key == "checker":
        forged["checker_sha256"] = "0" * 64
    elif key == "image":
        forged["image"] = args["image"] = IMAGE
    elif key == "command":
        forged["before"]["command"][-1] += " "
    elif key == "proxy":
        forged["go_preparation"]["after"]["manifest_sha256"] = "0" * 64
    elif key == "suite":
        forged["after"]["suite_sha256"] = "a" * 64
    elif key == "missing":
        del forged["before"]
    elif key == "null":
        forged["after"] = None
    elif key == "download":
        args["download"] = True
    elif key == "bad_inputs":
        args["go_inputs"] = 42
    elif key == "lookup":
        args["lookup_release"] = lambda *a: pytest.fail("No network resolver for Go")
    else:
        args.pop("go_inputs")
    assert isolated_tests.confirm(case.root, updates, forged, **args) is None


@pytest.mark.parametrize("extra", [
    ["--verify-image", IMAGE], ["--verify-node"], ["--verify-python", "pytest"],
    ["--github-draft"], ["--omit-dev"], ["--base-root", "."], ["--allow-npm"], ["--allow-pypi"],
    ["--download-npm-archives"], ["--autofix-profile", "pytest"],
])
def test_unrelated_profiles_or_inputs_are_rejected(case, extra):
    with pytest.raises(SystemExit) as exc:
        ci.main([*_args(case), _GO, *extra])
    assert exc.value.code == 2


@pytest.mark.parametrize("inputs", [[], ["--go-proxy", "."], ["--go-releases", "releases.json"]])
def test_both_go_sources_are_required_before_scanning(tmp_path, inputs):
    with pytest.raises(SystemExit) as exc:
        ci.main([str(tmp_path), "--offline", _GO, *inputs])
    assert exc.value.code == 2
