"""Verify the pnpm registry binding and two-phase write with a simulated Docker boundary."""
import base64
import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest

from scripts import checked_pnpm, ci, ci_data, ci_explain, isolated_tests
from tests.test_ci import read
from tests.test_pnpm_node_smoke import _fixture


@pytest.fixture
def prepared(tmp_path, monkeypatch):
    case = _fixture(tmp_path, "passing")
    fake = b"fixture-cli-is-never-executed"
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(fake).digest()).decode()
    tool = replace(checked_pnpm.CLI, integrity=integrity)
    monkeypatch.setattr(checked_pnpm, "CLI", tool)
    (case.cache / tool.filename()).write_bytes(fake)
    case.invocations = []

    def fixture_docker(args, cwd, timeout, *, stdout):
        assert args[1] == "run" and args[args.index("--network") + 1] == "none"
        assert "--user=65534:65534" in args and "--read-only" in args
        assert args[-1].endswith("exec /usr/local/bin/node /checker/run.cjs")
        assert "unset DEPREACH_PNPM_REGISTRY_SHA256" in args[-1] and "/checker/pnpm.cjs" in args[-1]
        mounted = [a for a in args if a.endswith("target=/modules,readonly")]
        source = Path(mounted[0].split("source=")[1].split(",target=")[0])
        digest = hashlib.sha256((source / "registry.json").read_bytes()).hexdigest()
        assert "DEPREACH_PNPM_REGISTRY_SHA256=" + digest in args
        assert (source / "pnpm.tgz").read_bytes() == fake
        assert case.lock.read_bytes() == case.before
        case.invocations.append(source.name)
        stdout.write(json.dumps({"tests": 1, "suite_sha256": "a" * 64}).encode())
        return 0

    monkeypatch.setattr(isolated_tests, "_docker", lambda _: "fixture-docker")
    monkeypatch.setattr(isolated_tests, "_invoke", fixture_docker)
    monkeypatch.setattr(ci_data, "_fetch_json", lambda *a, **k: pytest.fail("unexpected registry request"))
    case.flags = [*case.args, "--verify-node", "--npm-archive-cache", str(case.cache), "--apply", "-o", str(case.out)]
    return case


@pytest.mark.parametrize("damage", ["registry", "cli", "checker", "receipt", "count", "command", "cache", None])
def test_no_write_unless_both_frozen_installs_still_match(prepared, tmp_path, monkeypatch, damage):
    case = prepared
    original = isolated_tests.run_checks

    def checks(*args, **kwargs):
        result = original(*args, **kwargs)
        assert result["status"] == "passed"
        stage = result["module_preparation"]
        if damage == "registry":
            stage["after"]["manifest_sha256"] = "0" * 64
        elif damage == "cli":
            stage["cli_sha512"] = ""
        elif damage == "checker":
            result["pnpm_checker_sha256"] = "0" * 64
        elif damage == "receipt":
            result.pop("module_preparation")
        elif damage == "count":
            stage["before"]["packages"] = 2
        elif damage == "command":
            result["before"]["command"] = list(isolated_tests._command(None, True))
        elif damage == "cache":
            kwargs["lookup_release"].__self__._records.clear()
        return result

    monkeypatch.setattr(isolated_tests, "run_checks", checks)
    assert ci.main(case.flags) == (3 if damage else 0)
    assert case.invocations == ["before", "after"]
    summary = read(case.out / "summary.json")
    assert not summary["errors"]
    proposal = read(case.out / "project-0001/proposal.json")
    assert proposal["required_check"] == summary["projects"][0]["checker"] == "pnpm_node_test"
    if damage:
        assert not summary["applied"] and case.lock.read_bytes() == case.before
        assert summary["verification_reasons"] == ["unconfirmed_verification_inputs"]
        assert not proposal["apply_eligible"] and not proposal["archive_verified"]
        return
    assert summary["applied"] == ["pnpm-lock.yaml"] and case.lock.read_bytes() == case.after
    identity = summary["node_checks"]
    assert identity["manager"] == "pnpm@11.25.0"
    assert identity["lock_sha256"]["after"] == hashlib.sha256(case.after).hexdigest()
    assert identity["registry_sha256"]["before"] != identity["registry_sha256"]["after"]
    assert proposal["transitive_resolution"] == "pnpm_frozen_install"
    page = (case.out / "index.html").read_text(encoding="utf-8")
    assert "tested both frozen installs" in page and "pnpm 11.25.0" in page
    assert "both npm trees" not in page
    out = tmp_path / "out.json"
    assert ci_explain.main([str(case.out), "--dry-run", "--model", "offline",
                            "--provider", "openai", "--output", str(out)]) == 0
    packet, = read(out)["entries"]
    facts = {f["kind"]: f["value"] for f in packet["evidence"]}
    assert facts["pnpm_graph"]["frozen_install_verified"] and facts["pnpm_graph"]["archives_verified"]


def test_recheck_at_apply_after_passing_tests(prepared, monkeypatch):
    case = prepared
    calls = []
    confirm = isolated_tests.confirm

    def late_change(*args, **kwargs):
        calls.append(True)
        if len(calls) == 2:
            args[2]["module_preparation"]["manager"] = ""
        return confirm(*args, **kwargs)

    monkeypatch.setattr(isolated_tests, "confirm", late_change)
    assert ci.main(case.flags) == 4
    assert len(calls) == 2 and case.lock.read_bytes() == case.before
    assert not read(case.out / "summary.json")["applied"]
    proposal = read(case.out / "project-0001/proposal.json")
    assert proposal["project_tests"] == "passed" and proposal["apply_eligible"] is False
