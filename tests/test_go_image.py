"""Pass or fail a real root test through an indirect Go module change in Linux Docker."""
import json
import os
from pathlib import Path
import sys
import zipfile

import pytest
import yaml

from scripts import isolated_tests
from tests.test_ci import read
from tests.test_ci_go_fix import _inputs, _lines, _proposal, _receipt, _scan, case as case


def test_native_job_pulls_the_exact_image_used_by_the_cli():
    jobs = yaml.safe_load((Path(__file__).parents[1] / ".github/workflows/tests.yml").read_text(encoding="utf-8"))["jobs"]
    steps = jobs["go_checker"]["steps"]
    native, container = steps[-2:]
    assert "DEPREACH_GO_SMOKE_BINARY" in native["run"] and "tests/test_go_checker.py" in native["run"]
    assert container["env"] == {"DEPREACH_GO_CHECKER_IMAGE": isolated_tests.GO_IMAGE}
    assert 'docker pull "$DEPREACH_GO_CHECKER_IMAGE"' in container["run"]
    assert "tests/test_go_image.py" in container["run"]
    assert not any(step.get("continue-on-error") for step in steps)


def _component(proxy, name, release, member, body):
    folder = proxy / name / "@v"
    prefix = f"{name}@{release}/"
    with zipfile.ZipFile(folder / f"{release}.zip", "w") as archive:
        archive.writestr(prefix + "go.mod", (folder / f"{release}.mod").read_bytes())
        archive.writestr(prefix + member, body)
    return _receipt(proxy, name, release)


def _contract(case, broken):
    bridge = _component(case.proxy, "example.org/bridge", "v1.0.0", "bridge.go", """
package bridge
import "example.org/leaf/codec"
func Result() int { return codec.Value() }
""")
    versions = [_component(case.proxy, "example.org/leaf", release, "codec/codec.go",
                           "package codec\nfunc Value() int { return " + str(number) + " }\n")
                for release, number in (("v1.2.3", 7), ("v1.2.4", 8 if broken else 7))]
    case.downloads.write_text(json.dumps([bridge, *versions]), encoding="utf-8")
    (case.root / "go.sum").write_bytes(_lines(bridge) + _lines(versions[0]))
    case.before = _inputs(case.root)
    case.after = case.after[0], case.before[1] + _lines(versions[1])
    (case.root / "app_test.go").write_text("""
package app
import (
    "testing"
    "example.org/bridge"
    "os"
)
func TestApplication(t *testing.T) {
    t.Log("private-docker-application-log")
    if _, err := os.Stat(".env"); !os.IsNotExist(err) { t.Fatal("private file provided") }
    if os.Getenv("GITHUB_TOKEN") != "" { t.Fatal("token forwarded") }
    t.Run("result", func(t *testing.T) {
        if bridge.Result() != 7 { t.Fatal("contract changed") }
    })
}
""", encoding="utf-8")
    (case.root / ".env").write_bytes(b"private-synthetic-config\n")


@pytest.mark.skipif(sys.platform != "linux" or not os.getenv("DEPREACH_GO_CHECKER_IMAGE"),
                    reason="requires the official Go image provisioned in the local Docker daemon")
@pytest.mark.parametrize("broken", [False, True])
def test_apply_is_bound_to_the_actual_test_result(case, broken, monkeypatch):
    assert os.environ["DEPREACH_GO_CHECKER_IMAGE"] == isolated_tests.GO_IMAGE
    _contract(case, broken)
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-only")
    output, summary = _scan(case, "--verify-go", "--apply", expected=3 if broken else 0)
    checks = read(output / "verification.json")
    assert checks["go_preparation"]["status"] == "prepared"
    assert checks["before"]["status"] == "passed" and checks["before"]["tests"] == 2, checks
    assert checks["after"]["status"] == ("failed" if broken else "passed"), checks
    assert checks["after"]["exit_code"] == int(broken)
    assert _proposal(output)["apply_eligible"] is (not broken)
    assert summary["applied"] == ([] if broken else ["go.mod", "go.sum"])
    assert _inputs(case.root) == (case.before if broken else case.after)
    if not broken:
        assert summary["go_checks"]["tests"] == 2
        assert checks["before"]["suite_sha256"] == checks["after"]["suite_sha256"]
    else:
        assert summary["verification_reasons"] == ["after_failed"]
    for path in output.rglob("*"):
        if path.is_file():
            assert b"private-docker-application-log" not in path.read_bytes()
            assert b"private-synthetic-config" not in path.read_bytes()
