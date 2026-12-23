"""Fixture and assertions shared by the Linux Action smoke job and an offline replay."""
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch


_DIRECTORY = "service/backend"
_LOCKED = "service/orders"
_BUN = "service/frontend"
_APP = {"name": "private-web", "dependencies": {"private-bridge": "^1.0.0"}}
_SRI = "sha512-" + "A" * 86 + "=="
_PURL = "pkg:maven/org.example/private-codec@1.2.3"
_FILES = {
    "service/frontend/package.json": json.dumps(_APP).encode(),
    "service/frontend/bun.lock": json.dumps({
        "lockfileVersion": 1, "configVersion": 1, "workspaces": {"": _APP},
        "packages": {
            "private-bridge": ["private-bridge@1.0.0", "", {"dependencies": {"private-leaf": "2"}}, _SRI],
            "private-leaf": ["private-leaf@2.0.1", "", {}, _SRI],
        },
    }).encode(),
    "service/orders/Orders.csproj": b'<Project Sdk="Microsoft.NET.Sdk"/>\n',
    "service/orders/packages.lock.json": json.dumps({"version": 1, "dependencies": {"net8.0": {
        "Orders.Client": {"type": "Direct", "resolved": "2.0.0", "dependencies": {"Orders.Parser": "1.0.0"}},
        "Orders.Parser": {"type": "Transitive", "resolved": "1.0.0"},
    }}}).encode(),
    "worker/requirements.txt": b"private-sibling==1.0.0\n",
    "worker/tests/test_worker.py": b"""import unittest

class Worker(unittest.TestCase):
    def test_isolated(self):
        raise AssertionError("private-worker-test-must-not-run")
""",
    "service/backend/pom.xml": b"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId><artifactId>private-backend</artifactId><version>1.0</version>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId><artifactId>private-codec</artifactId><version>1.2.3</version>
    </dependency>
  </dependencies>
</project>
""",
}
_OSV = json.dumps([{"id": "TEST-MIXED-01", "affected": [{
    "package": {"ecosystem": "Maven", "name": "org.example:private-codec"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.4"}]}],
}]}, {"id": "TEST-MIXED-02", "affected": [{
    "package": {"ecosystem": "NuGet", "name": "Orders.Parser"}, "versions": ["1.0.0"],
}]}, {"id": "TEST-MIXED-03", "affected": [{
    "package": {"ecosystem": "npm", "name": "private-leaf"}, "versions": ["2.0.1"],
}]}]).encode()


def _prepare(root, temp):
    assert {p.name for p in root.iterdir()} == {".cache"}
    for relative, raw in _FILES.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
    with (temp / "mixed-osv.json").open("xb") as stream:
        stream.write(_OSV)


def _verify(root, temp, report, locked, bun):
    # The local action can build its own code under .cache. No service
    # may gain artifacts, lose files or have its inputs rewritten.
    assert report.is_relative_to(temp) and not report.is_relative_to(root)
    assert locked != report and locked.is_relative_to(temp) and not locked.is_relative_to(root)
    assert bun not in (report, locked) and bun.is_relative_to(temp) and not bun.is_relative_to(root)
    assert (temp / "mixed-osv.json").read_bytes() == _OSV
    assert {p.name for p in root.iterdir()} == {".cache", "worker", "service"}
    for directory in (root / "worker", root / "service"):
        assert directory.is_dir() and not directory.is_symlink()
        for path in directory.rglob("*"):
            assert not path.is_symlink()
            name = path.relative_to(root).as_posix()
            if path.is_dir():
                assert name in {"worker/tests", _DIRECTORY, _LOCKED, _BUN}
            else:
                assert name in _FILES and path.is_file()
    for relative, raw in _FILES.items():
        assert (root / relative).read_bytes() == raw

    frontend = json.loads((bun / "summary.json").read_bytes())
    assert frontend["project_directory"] == _BUN and frontend["exit_code"] == 0
    assert not frontend["applied"] and not frontend["errors"] and not frontend["skipped"]
    service, = frontend["projects"]
    assert service["provider"] == "bun" and service["update"] == "not_requested"
    assert service["inventory_reasons"] == ["bun_installation_not_verified"]
    finding, = json.loads((bun / "findings.json").read_bytes())
    assert finding["cve"] == "TEST-MIXED-03" and finding["reachability"]["is_reachable"] is None
    path, = finding["dependency_paths"]
    assert [s["purl"] for s in path["steps"]] == ["pkg:npm/private-bridge@1.0.0", "pkg:npm/private-leaf@2.0.1"]
    preview = json.loads((bun / "ai-review.json").read_bytes())
    assert preview["dry_run"] and preview["advisory_only"] and not preview["includes_code"]
    entry, = preview["entries"]
    packet = json.loads(entry["body"]["input"])
    assert packet["scope"] == "dependency_paths_only"
    evidence, = [e["value"] for e in packet["evidence"] if e["kind"] == "dependency_paths"]
    assert evidence["transitive"] == 1 and not evidence["direct"] and not evidence["unknown"]
    assert not any(name in json.dumps(preview).lower() for name in ("private-", "test-mixed", "bun.lock", _BUN))
    assert not {"proposal.json", "delivery.json", "verification.json"} & {p.name for p in bun.rglob("*")}

    orders = json.loads((locked / "summary.json").read_bytes())
    assert orders["project_directory"] == _LOCKED and orders["exit_code"] == 0
    assert orders["findings"] == 1 and orders["coverage"] == "partial"
    assert not orders["applied"] and not orders["errors"] and not orders["skipped"]
    service, = orders["projects"]
    assert service["provider"] == "nuget" and service["manifest"] == "packages.lock.json"
    assert service["update"] == "not_requested" and service["versions_checked"] == 2
    item, = json.loads((locked / "findings.json").read_bytes())
    assert item["cve"] == "TEST-MIXED-02" and item["purl"] == "pkg:nuget/Orders.Parser@1.0.0"
    path, = item["dependency_paths"]
    assert path["status"] == "resolved" and len(path["steps"]) == 2
    assert path["steps"][0]["purl"] == "pkg:nuget/Orders.Client@2.0.0"
    result, = json.loads((locked / "results.sarif").read_bytes())["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == _LOCKED + "/packages.lock.json"
    assert not {"ai-review.json", "delivery.json", "proposal.json", "verification.json"} & {
        p.name for p in locked.rglob("*")}

    def read(name):
        return json.loads((report / name).read_bytes())

    summary = read("summary.json")
    assert summary["project_directory"] == _DIRECTORY
    assert summary["exit_code"] == 0 and summary["findings"] == 1
    assert not summary["applied"] and not summary["errors"] and not summary["skipped"]
    project, = summary["projects"]
    assert project["provider"] == "maven" and project["manifest"] == "pom.xml"
    assert project["packages"] == [_PURL] and project["update"] == "not_requested"
    finding, = read("findings.json")
    assert finding["purl"] == _PURL and finding["manifest"] == "pom.xml"
    assert finding["cve"] == "TEST-MIXED-01"
    result, = read("results.sarif")["runs"][0]["results"]
    location, = result["locations"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "service/backend/pom.xml"

    assert project["artifacts"] == "project-0001"
    plan = read("project-0001/plan.json")
    assert plan["mode"] == "dry_run" and plan["candidate_source"] == "unverified_osv_fix_version"
    action, = plan["actions"]
    assert action["purl"] == _PURL and action["status"] == "review_candidate"
    assert action["candidate_version"] == "1.2.4" and action["verification"] == "not_run"
    assert not {"proposal.json", "delivery.json", "verification.json"} & {p.name for p in report.rglob("*")}

    preview = read("ai-review.json")
    assert preview["dry_run"] and preview["status"] == "preview"
    assert preview["advisory_only"] and not preview["includes_code"]
    assert preview["scan_unchanged"] and preview["scan_exit_code"] == 0
    entry, = preview["entries"]
    evidence = json.loads(entry["body"]["input"])["evidence"]
    candidate, = [item["value"] for item in evidence if item["kind"] == "candidate"]
    assert candidate["ecosystem"] == "maven" and candidate["candidate_version"] == "1.2.4"
    page = (report / "ai-review.html").read_text(encoding="utf-8")
    assert page.strip()
    rendered = (page + json.dumps(preview)).lower()
    for private in ("org.example", "private-codec", "private-backend", "private-sibling", "private-worker",
                    "test-mixed-01", "pkg:", "pom.xml", _DIRECTORY):
        assert private not in rendered


def test_job_uses_a_push_only_local_action_and_no_credentials():
    import yaml

    path = Path(__file__).resolve().parents[1] / ".github/workflows/tests.yml"
    jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
    job = jobs["mixed_smoke"]
    assert set(job) == {"if", "runs-on", "permissions", "steps"}
    assert job["if"] == jobs["action_smoke"]["if"] and job["if"].startswith("github.event_name == 'push' && ")
    assert job["permissions"] == {"contents": "read"} and job["runs-on"] == "ubuntu-latest"
    checkout, prepare, action, locked, bun, verify = job["steps"]
    assert checkout["uses"] == jobs["action_smoke"]["steps"][0]["uses"]
    assert checkout["with"] == {"path": ".cache/depreach", "persist-credentials": False}
    helper = "python3 -I -B .cache/depreach/tests/test_mixed_workflow.py "
    assert prepare["run"] == helper + "prepare" and verify["run"] == helper + "verify"
    assert action == {"id": "scoped", "uses": "./.cache/depreach", "with": {
        "advisories": "${{ runner.temp }}/mixed-osv.json", "scan-directory": _DIRECTORY, "ai-mode": "preview",
    }}
    assert locked == {"id": "locked", "uses": "./.cache/depreach", "with": {
        "advisories": "${{ runner.temp }}/mixed-osv.json", "scan-directory": _LOCKED,
    }}
    assert bun == {"id": "frontend", "uses": "./.cache/depreach", "with": {
        "advisories": "${{ runner.temp }}/mixed-osv.json", "scan-directory": _BUN,
        "ai-mode": "preview", "ai-scope": "dependencies",
    }}
    assert verify["env"] == {
        "BUN_REPORT": "${{ steps.frontend.outputs.report-path }}",
        "BUN_STATUS": "${{ steps.frontend.outputs.exit-code }}",
        "BUN_PREVIEW": "${{ steps.frontend.outputs.ai-status }}",
        "REPORT": "${{ steps.scoped.outputs.report-path }}", "STATUS": "${{ steps.scoped.outputs.exit-code }}",
        "AI_STATUS": "${{ steps.scoped.outputs.ai-status }}",
        "LOCKED_REPORT": "${{ steps.locked.outputs.report-path }}",
        "LOCKED_STATUS": "${{ steps.locked.outputs.exit-code }}",
    }


def test_replay_mixed_smoke_offline(tmp_path, monkeypatch):
    from scripts import action_explain, ci

    def forbidden(*args, **kwargs):
        raise AssertionError("The offline replay must not contact a provider or run a project")

    for operation in ("subprocess.Popen", "socket.socket.connect", "socket.getaddrinfo", "requests.Session.request",
                      "scripts.ci_explain._ask"):
        monkeypatch.setattr(operation, forbidden)
    root, temp = tmp_path / "workspace", tmp_path / "runner"
    checkout = root / ".cache/depreach"
    checkout.mkdir(parents=True)
    (checkout / "pyproject.toml").write_bytes(b"[project]\nname='ignored-checkout'\n")
    temp.mkdir()
    report = temp / "report"
    _prepare(root, temp)
    assert ci.main([str(root), "--scan-directory", _DIRECTORY, "--advisories", str(temp / "mixed-osv.json"),
                    "--offline", "--output", str(report)]) == 0
    with patch.dict(os.environ, {"DEPREACH_AI_MODE": "preview", "DEPREACH_AI_SCOPE": "updates",
                                 "DEPREACH_AI_PROVIDER": "openai"}, clear=True):
        assert action_explain.main([str(report)]) == 0
    locked = temp / "locked"
    assert ci.main([str(root), "--scan-directory", _LOCKED, "--advisories", str(temp / "mixed-osv.json"),
                    "--offline", "--output", str(locked)]) == 0
    bun = temp / "frontend"
    assert ci.main([str(root), "--scan-directory", _BUN, "--advisories", str(temp / "mixed-osv.json"),
                    "--offline", "--output", str(bun)]) == 0
    with patch.dict(os.environ, {"DEPREACH_AI_MODE": "preview", "DEPREACH_AI_SCOPE": "dependencies",
                                 "DEPREACH_AI_PROVIDER": "openai"}, clear=True):
        assert action_explain.main([str(bun)]) == 0
    _verify(root, temp, report, locked, bun)


if __name__ == "__main__":
    workspace, runner = Path(os.environ["GITHUB_WORKSPACE"]), Path(os.environ["RUNNER_TEMP"])
    assert workspace.is_absolute() and runner.is_absolute() and not runner.is_relative_to(workspace)
    assert Path(__file__).resolve() == workspace / ".cache/depreach/tests/test_mixed_workflow.py"
    if sys.argv[1:] == ["prepare"]:
        _prepare(workspace, runner)
    elif sys.argv[1:] == ["verify"]:
        assert os.environ["STATUS"] == "0" and os.environ["AI_STATUS"] == "preview"
        assert os.environ["LOCKED_STATUS"] == "0"
        assert os.environ["BUN_STATUS"] == "0" and os.environ["BUN_PREVIEW"] == "preview"
        _verify(workspace, runner, Path(os.environ["REPORT"]), Path(os.environ["LOCKED_REPORT"]),
                Path(os.environ["BUN_REPORT"]))
    else:
        raise SystemExit(2)
