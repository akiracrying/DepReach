"""Use real Go tools with a local, synthetic proxy and deliver only to FakeGitHub."""
import base64
import os
import sys

import pytest

from scripts import action_autofix, ci, isolated_tests
from tests.test_ci import read
from tests.test_ci_explain import snapshot
from tests.test_ci_go_fix import _inputs
from tests.test_github_go import BASE, REPO, TOKEN, TREE, _oid, _response, forbid_network, job
from tests.test_go_download import _REQUESTS
from tests.test_go_image import _contract, case
from tests.test_isolated_tests import _snapshot


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv("DEPREACH_GO_CHECKER_IMAGE"),
                    reason="requires the local pinned Go image and a Linux Docker daemon")
def test_download_verify_and_draft_transitive_update_without_network(case, job, monkeypatch, tmp_path):
    assert os.environ["DEPREACH_GO_CHECKER_IMAGE"] == isolated_tests.GO_IMAGE
    _contract(case, broken=False)
    original = snapshot(case.root)
    fake = job[0]
    monkeypatch.setenv("GITHUB_WORKSPACE", str(case.root))
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    fake.files = [{"path": p.name, "type": "blob", "mode": "100644", "sha": _oid(data)}
                  for p, data in original.items() if not p.name.startswith(".")]
    fake.hook = lambda method, path: _response(
        {"default_branch": "main", "full_name": REPO, "fork": False}) if not path else None
    invoke = isolated_tests._invoke
    stages = []

    def offline(command, *args, **kwargs):
        assert TOKEN not in repr(command) and not fake.calls
        cmd = list(command)
        if cmd[1] == "rm" or cmd[3] == "rm":
            return invoke(cmd, *args, **kwargs)
        assert isolated_tests.GO_IMAGE in cmd and "--pull=never" in cmd and cmd.count("--network") == 1
        if cmd[3] == "run":
            assert not stages and "--mount" not in cmd and cmd[cmd.index("--network") + 1] == "bridge"
            assert cmd[-len(_REQUESTS):] == [f"{name}@{version}" for name, version in _REQUESTS]
            cmd[cmd.index("--network") + 1] = "none"
            cmd[cmd.index("GOPROXY=https://proxy.golang.org")] = "GOPROXY=file:///proxy"
            cmd[cmd.index("GOSUMDB=sum.golang.org")] = "GOSUMDB=off"
            index = cmd.index("--entrypoint")
            cmd[index:index] = ["--mount", f"type=bind,source={case.proxy},target=/proxy,readonly"]
            stages.append("download")
        else:
            assert cmd[1] == "run" and cmd[-1] == isolated_tests._GO_COMMAND[-1]
            work = _snapshot(cmd)
            assert _inputs(work) == getattr(case, work.name) and not (work / ".env").exists()
            stages.append(work.name)
        assert cmd[cmd.index("--network") + 1] == "none"
        return invoke(cmd, *args, **kwargs)

    monkeypatch.setattr(isolated_tests, "_invoke", offline)
    selected = action_autofix.select(case.root, go=True)
    assert selected["profile"] == "go"
    report = tmp_path / "report"
    code = ci.main([str(case.root), *selected["args"], "--advisories", str(case.db), "-o", str(report)])
    summary = read(report / "summary.json")
    assert code == summary["exit_code"] == 0 and not summary["applied"]
    assert stages == ["download", "before", "after"] and snapshot(case.root) == original
    assert summary["autofix_profile"] == "go" and summary["releases"]["golang"]["modules"] == 3
    checks = read(report / "verification.json")
    assert checks["status"] == summary["verification"] == "passed"
    assert checks["before"]["tests"] == checks["after"]["tests"] == summary["go_checks"]["tests"] == 2
    assert checks["before"]["suite_sha256"] == checks["after"]["suite_sha256"]
    assert summary["delivery"] == {"status": "created", "pull_request": 7, "head_sha": fake.tip, "base_sha": BASE}
    assert fake.pr["draft"] is True
    blobs = [base64.b64decode(body["content"]) for _, path, body in fake.writes if path == "/git/blobs"]
    assert tuple(blobs) == case.after
    tree, = [body for _, path, body in fake.writes if path == "/git/trees"]
    assert tree == {"base_tree": TREE, "tree": [{"path": filename, "type": "blob", "mode": "100644",
                                                  "sha": _oid(data)}
                                                 for filename, data in zip(("go.mod", "go.sum"), blobs)]}
    for secret in (TOKEN, "private-docker-application-log", "private-synthetic-config"):
        assert secret not in repr(fake.calls) and all(secret.encode() not in data for data in snapshot(report).values())
