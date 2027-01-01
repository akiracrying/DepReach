import json
import sys

import pytest

from scripts import ci
from scripts.discovery import DependencyPaths, discover
from tests.test_isolated_tests import docker


def write(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def advisory(ecosystem="PyPI", name="demo", fix="1.3.0"):
    return {"id": "TEST-1", "aliases": ["CVE-2000-0001"], "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"ecosystem": ecosystem, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fix}]}]}]}


def release(version="1.3.0"):
    return {"info": {"name": "demo", "version": version, "requires_python": ">=3.9", "yanked": False,
                     "requires_dist": []},
            "urls": [{"packagetype": "bdist_wheel", "filename": f"demo-{version}-py3-none-any.whl",
                      "yanked": False, "requires_python": ">=3.9"}]}


def npm(root):
    package = {"name": "test", "scripts": {"postinstall": "never-execute-this"},
               "dependencies": {"parent": "^1.0.0"}}
    write(root / "package.json", package)
    write(root / "package-lock.json", {"lockfileVersion": 3, "packages": {
        "": package, "node_modules/parent": {"version": "1.1.0", "dependencies": {"leaf": "1.2.0"}},
        "node_modules/leaf": {"version": "1.2.0", "resolved": "https://user:password@registry.test/leaf"}
    }})


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "requirements.txt").write_bytes(b"Demo == 1.2.0   # private comment\r\n")
    write(tmp_path / "db.json", [advisory(), advisory("npm", "leaf")])
    write(tmp_path / "releases.json", [release()])
    return root


def run(root, *opts, name="out"):
    out = root.parent / name
    code = ci.main([str(root), "--output", str(out), "--offline", "--advisories",
                    str(root.parent / "db.json"), *opts])
    return code, out, read(out / "summary.json")


def test_monorepo_no_execution_or_ambient_network(repo, monkeypatch):
    # Windows CPython consults the system shell for 'ver' on first use.
    # Cache trusted host metadata before barring all subprocesses.
    from packaging.markers import default_environment
    default_environment()
    def forbidden(*args, **kwargs):
        pytest.fail("Attempted execution or networking")
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr("requests.Session.request", forbidden)
    npm(repo / "web")
    for folder in (".venv", "venv", "node_modules", "dist", "build", ".git", "vendor"):
        write(repo / folder / "package-lock.json", {})
    fake = repo / ".venv" / "bin" / "python"
    fake.parent.mkdir()
    fake.write_text("raise SystemExit(44)")
    (repo / "setup.py").write_text("raise SystemExit(44)")
    (repo / "go.mod").write_text("module example.org/service\nrequire example.org/lib v1.2.3\n")
    code, out, summary = run(repo, "--fail-on", "high")
    assert code == 1 and summary["projects_scanned"] == 3
    assert summary["coverage"] == "partial"
    assert summary["versions_checked"] == 4 and summary["findings"] == 2
    findings = read(out / "findings.json")
    assert findings[1]["installation_paths"][0]["steps"][0]["declared_name"] == "parent"
    assert all(f["reachability"]["is_reachable"] is None for f in findings)
    results = read(out / "results.sarif")["runs"][0]["results"]
    assert results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "web/package-lock.json"
    assert all("codeFlows" not in row for row in results)
    assert "private comment" not in (out / "summary.md").read_text()
    for path in out.rglob("*.json"):
        assert not any(s in path.read_text() for s in ("password", "private comment", "never-execute-this"))


def test_propose_apply_rescan(repo):
    opts = ["--releases", str(repo.parent / "releases.json")]
    code, out, summary = run(repo, *opts)
    original = repo / "requirements.txt"
    assert code == 0 and not summary["applied"]
    assert b"1.2.0" in original.read_bytes()
    proposal = read(out / "project-0001/proposal.json")
    assert proposal["status"] == "proposed" and "private comment" not in proposal["diff"]
    assert proposal["project_tests"] == "not_run"
    risks = read(out / "project-0001/open-risks.json")
    assert risks[0]["status"] == "open" and risks[0]["fix_status"] == "candidate"
    code, out, summary = run(repo, *opts, "--apply", name="applied")
    assert code == 0 and summary["applied"] == ["requirements.txt"]
    assert original.read_bytes() == b"Demo == 1.3.0   # private comment\r\n"
    code, _, summary = run(repo, *opts, "--apply", "--fail-on", "any", name="rescan")
    assert code == 0 and not summary["applied"] and not summary["findings"]
    assert summary["coverage"] == "partial"
    code, _, summary = run(repo, "--require-complete", name="strict")
    assert code == 3


@pytest.mark.parametrize("reason", ["yanked", "candidate_vulnerable", "incomplete", "unknown", "conflict"])
def test_blocks_updates(repo, reason):
    candidate = release()
    if reason == "yanked":
        candidate["info"]["yanked"] = True
    if reason == "incomplete":
        candidate["info"]["requires_dist"] = ["other>=1"]
    write(repo.parent / "releases.json", [candidate] if reason != "unknown" else [])
    if reason in ("candidate_vulnerable", "conflict"):
        second = advisory(fix="1.4.0")
        second["id"] = "TEST-2"
        second["aliases"] = []
        if reason == "candidate_vulnerable":
            second["affected"][0]["ranges"][0]["events"][0]["introduced"] = "1.3.0"
        write(repo.parent / "db.json", [advisory(), second])
    code, _, summary = run(repo, "--apply", "--releases", str(repo.parent / "releases.json"))
    assert code == 0 and summary["findings"] and not summary["applied"]
    assert b"1.2.0" in (repo / "requirements.txt").read_bytes()


def test_preserve_other_projects_on_failure_and_reject_overwrite(repo):
    write(repo / "broken/package-lock.json", {"bad": "https://secret@registry"})
    code, out, summary = run(repo, "--apply", "--releases", str(repo.parent / "releases.json"))
    assert code == 4 and summary["findings"] == 1
    assert not summary["applied"] and "secret" not in str(summary)
    assert ci.main([str(repo), "--output", str(out), "--offline"]) == 4
    assert read(out / "summary.json") == summary


def test_atomic_batch_rollback(repo):
    pin = repo / "requirements.txt"
    raw = pin.read_bytes()
    changed = repo / "requirements-other.txt"
    changed.write_bytes(b"changed")
    with pytest.raises(ValueError):
        ci.apply_updates([(pin, raw, b"new"), (changed, b"old", b"new")])
    assert pin.read_bytes() == raw and changed.read_bytes() == b"changed"


def test_unusable_inventory_and_bad_data(repo):
    (repo / "requirements.txt").write_text("-r ../outside.txt\nexample>=1\n")
    (repo / "bun.lockb").write_bytes(b"")
    code, _, report = run(repo)
    assert code == 3 and not report["versions_checked"] and len(report["skipped"]) == 1
    write(repo.parent / "db.json", [{"bad": "credentials"}])
    code, _, report = run(repo, name="invalid")
    assert code == 4 and report["errors"][0]["stage"] == "advisories"
    assert "credentials" not in str(report)


def test_no_supported_manifest_does_not_update_vdb(tmp_path, monkeypatch):
    monkeypatch.setattr("scripts.update_db.update_vdb", lambda **kw: pytest.fail("unexpected update"))
    (tmp_path / "bun.lockb").write_bytes(b"")
    out = tmp_path / "ci"
    assert ci.main([str(tmp_path), "-o", str(out)]) == 3
    summary = read(out / "summary.json")
    assert summary["skipped"][0]["path"] == "bun.lockb"


def test_depreach_dispatch(repo, monkeypatch):
    import depreach
    monkeypatch.setattr(sys, "argv", ["depreach", "ci", str(repo), "--offline", "--advisories",
                                     str(repo.parent / "db.json"), "--output", str(repo.parent / "ci")])
    assert depreach.main() == 0


def test_shrinkwrap_precedence_and_no_repeat_of_outputs(repo):
    npm(repo)
    (repo / "npm-shrinkwrap.json").write_bytes((repo / "package-lock.json").read_bytes())
    write(repo / ".depreach-ci/old/sbom.json", {"bad": "old"})
    inputs, skipped = discover(repo)
    assert [p.name for p in inputs] == ["npm-shrinkwrap.json", "requirements.txt"] and not skipped


def test_dependency_path_cycles():
    paths = DependencyPaths({"metadata": {"component": {"bom-ref": "root"}},
                             "components": [{"bom-ref": k, "purl": "pkg:pypi/" + k + "@1"} for k in "abcd"],
                             "dependencies": [{"ref": r, "dependsOn": deps} for r, deps in
                                              [("root", ["b", "a"]), ("a", ["c"]), ("b", ["c"]), ("c", ["a"])]]})
    path = paths.path("c")
    assert [s["to"] for s in path["steps"]] == ["a", "c"]
    assert path["steps"][-1]["alternate_parents"] == ["b"]
    assert paths.path("d")["status"] == "unknown"


@pytest.mark.parametrize("options", [("--offline", "--source", "osv"), ("--offline", "--allow-pypi"),
                                     ("--apply",), ("--python-version", "bad")])
def test_bad_flags(options):
    with pytest.raises(SystemExit) as exc:
        ci.main(list(options))
    assert exc.value.code == 2


def test_unsupported_is_not_checked(tmp_path):
    root = tmp_path / "source"
    write(root / "bom.json", {"bomFormat": "CycloneDX", "specVersion": "1.5",
                              "components": [{"name": "client", "purl": "pkg:generic/client@1.2.0"}]})
    write(tmp_path / "db.json", [])
    code, _, report = run(root)
    assert code == 3 and not report["versions_checked"]
    assert report["projects"][0]["lookup_issues"] == ["osv_unsupported_package"]


@pytest.mark.parametrize("flags,threshold,expected", [
    ([], "never", 0), (["--fail-on=never"], "never", 0), (["--fail-on", "any"], "any", 1),
    (["--fail-on=high"], "high", 1), (["--fail-on", "critical"], "critical", 0),
])
def test_one_severity_threshold_on_a_high_finding(repo, flags, threshold, expected):
    code, _, summary = run(repo, *flags)
    assert summary["findings"] == 1
    assert code == summary["exit_code"] == expected
    assert summary["policy"]["fail_on"] == threshold
    assert summary["policy"]["triggered"] is bool(expected)


@pytest.mark.parametrize("flags", [
    ["--fail-on", "critical", "--fail-on", "never"],
    ["--fail-on", "never", "--fail-on", "critical"],
    ["--fail-on=critical", "--fail-on=never"],
    ["--fail-on=never", "--fail-on=critical"],
    ["--fail-on=high", "--fail-on", "high"],
    ["--fail-on", "any", "--fail-on=any"],
    ["--fail-on", "never", "--fail-on", "never"],
    ["--fail-on=critical", "--fail-on=critical"],
])
def test_repeated_severity_threshold_stops_before_scan(repo, flags, monkeypatch, capsys):
    monkeypatch.setattr(ci, "_run", lambda *a, **kw: pytest.fail("Ambiguous policy reached the scanner"))
    with pytest.raises(SystemExit) as exc:
        run(repo, *flags)
    assert exc.value.code == 2 and not (repo.parent / "out").exists()
    assert "Supply --fail-on only once" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [["--fail-on"], ["--fail-on="], ["--fail-on", "low"], ["--fail-on=invalid"]])
def test_invalid_severity_threshold_is_a_usage_error(repo, flags):
    with pytest.raises(SystemExit) as exc:
        run(repo, *flags)
    assert exc.value.code == 2 and not (repo.parent / "out").exists()


@pytest.mark.parametrize("flag, expected", [("--require-complete", 3), ("--fail-on=any", 1)])
def test_policy_failure_does_not_change_pins(repo, flag, expected):
    code, _, report = run(repo, "--releases", str(repo.parent / "releases.json"), "--apply", flag)
    assert code == expected and not report["applied"]
    assert b"1.2.0" in (repo / "requirements.txt").read_bytes()


def test_compare_nested_base(repo):
    base = repo / "comparison"
    base.mkdir()
    (base / "requirements.txt").write_bytes(b"demo==1.3.0\n")
    flags = ["--base-root", str(base), "--new-only", "--fail-on", "high"]
    code, out, summary = run(repo, *flags)
    assert code == 1 and summary["comparison"]["new"] == 1
    assert summary["projects_scanned"] == 1 and summary["comparison"]["comparable"]
    new = read(out / "diff.json")["new"][0]
    sarif = read(out / "results.sarif")["runs"][0]["results"][0]
    assert new["fingerprint"] == sarif["partialFingerprints"]["depreachFinding/v1"]
    (base / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    code, _, summary = run(repo, *flags, name="same")
    assert code == 0 and summary["findings"] == summary["comparison"]["unchanged"] == 1
    (repo / "requirements.txt").write_bytes(b"demo==1.3.0\n")
    code, _, summary = run(repo, *flags, name="improved")
    assert code == 0 and summary["comparison"]["resolved"] == 1
    (repo / "package.json").write_text("{}")
    code, _, summary = run(repo, *flags, name="loss")
    assert code == 3 and summary["comparison"]["coverage_regressions"]
    assert not summary["comparison"]["resolved"]


def test_vdb_once_per_run_and_span_both_revisions(repo, monkeypatch):
    base = repo.parent / "before"
    base.mkdir()
    (base / "requirements.txt").write_bytes(b"demo==1.2.0\n")
    counts = []
    monkeypatch.setattr("scripts.update_db.update_vdb", lambda silent: counts.append("refresh") or "current")
    monkeypatch.setattr("scripts.update_db.snapshot_time", lambda: None)
    monkeypatch.setattr("scripts.composition_analysis.ensure_vdb_available", lambda: counts.append("ensure"))
    monkeypatch.setattr("scripts.composition_analysis._process_one_component",
                        lambda comp: counts.append(comp["purl"]) or [])
    assert ci.main([str(repo), "--base-root", str(base), "--output", str(repo.parent / "artifacts")]) == 0
    assert counts == ["refresh", "ensure", "pkg:pypi/demo@1.2.0"]


@pytest.mark.parametrize("outcome,code", [("passed", 0), ("failed", 3), ("blocked", 3)])
def test_verify_before_write(repo, monkeypatch, outcome, code, docker):
    from scripts.isolated_tests import run_checks
    image = "local/check@sha256:" + "a" * 64
    pin = repo / "requirements.txt"
    def checker(root, proposals, **config):
        assert root == repo and config["image"] == image and config["timeout"] == 12
        assert repo.parent / "db.json" in config["exclude"]
        assert proposals[0][:2] == (pin, pin.read_bytes())
        assert b"1.2.0" in pin.read_bytes() and b"1.3.0" in proposals[0][2]
        return run_checks(root, proposals, **config) if outcome == "passed" else {"status": outcome}
    monkeypatch.setattr("scripts.isolated_tests.run_checks", checker)
    result, output, report = run(repo, "--releases", str(repo.parent / "releases.json"), "--apply",
                                 "--verify-image", image, "--verify-timeout", "12")
    assert result == code and report["verification"] == outcome
    assert (b"1.3.0" in pin.read_bytes()) == (code == 0)
    checks = read(output / "verification.json")
    assert checks["status"] == outcome
    if outcome == "passed":
        assert checks["verified_inputs"] == report["verified_inputs"] and len(docker) == 2
    evidence = read(output / "project-0001/proposal.json")
    assert evidence["rescan"]["removed"] == [{"purl": "pkg:pypi/demo@1.2.0", "advisory": "CVE-2000-0001"}]


def test_inventory_drift_while_testing_prevents_write(repo, monkeypatch, docker):
    from scripts.isolated_tests import run_checks
    def checker(*args, **kwargs):
        checks = run_checks(*args, **kwargs)
        (repo / "requirements-optional.txt").write_text("extra==1.0")
        return checks
    monkeypatch.setattr("scripts.isolated_tests.run_checks", checker)
    result, _, report = run(repo, "--releases", str(repo.parent / "releases.json"), "--apply",
                            "--verify-image", "local/check@sha256:" + "a" * 64)
    assert result == 3 and report["verification"] == "blocked"
    assert b"1.2.0" in (repo / "requirements.txt").read_bytes()


def test_preserve_positive_findings_on_registry_failure(repo, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("private message")
    monkeypatch.setattr(ci.Releases, "_lookup", fail)
    code, out, report = run(repo, "--apply", "--releases", str(repo.parent / "releases.json"))
    assert code == 4 and report["errors"][0]["stage"] == "proposal"
    assert report["findings"] == 1 and not report["applied"]
    assert "private message" not in str(report)
    assert read(out / "findings.json")[0]["cve"] == "CVE-2000-0001"


@pytest.mark.parametrize("framework,filename,source", [
    ("fastapi", "api.py", """from fastapi import FastAPI
app = FastAPI()
@app.get("/private-route")
def endpoint(): pass
"""),
    ("express", "api.js", """const express = require("express");
const app = express();
function endpoint() {}
app.get("/private-route", endpoint);
throw Error("never run");
"""),
])
def test_ci_routes_are_optional_local_and_fresh(repo, framework, filename, source):
    if framework == "express":
        pytest.importorskip("tree_sitter")
        pytest.importorskip("tree_sitter_javascript")
        pytest.importorskip("tree_sitter_typescript")
    path = repo / filename
    path.write_text(source, encoding="utf-8")
    options = ["--fail-on", "high"]
    before, original, baseline = run(repo, *options)
    assert before == 1 and "route_discovery" not in baseline
    for index, route in enumerate(("/private-route", "/changed")):
        path.write_text(source.replace("/private-route", route), encoding="utf-8")
        code, out, summary = run(repo, *options, "--routes", framework, filename, "app", name=f"routes-{index}")
        assert code == before
        review = summary.pop("route_discovery")
        assert summary == baseline
        assert review["framework"] == framework and review["source"] == filename and review["app"] == "app"
        assert review["status"] == "candidates" and not review["runtime_proven"]
        assert [row["route"] for row in review["entries"]] == [route]
        assert (out / "findings.json").read_bytes() == (original / "findings.json").read_bytes()
        for artifact in out.rglob("*"):
            if artifact.is_file() and artifact != out / "summary.json":
                assert route.encode() not in artifact.read_bytes()


@pytest.mark.parametrize("target", [[], ["--route-target", "main.check"]])
def test_ci_routes_scoped_service(tmp_path, target):
    from tests.test_mixed_scan import _workspace, _DIRECTORY
    root = tmp_path / "source"
    db = _workspace(root)
    out = tmp_path / "out"
    for folder, route in [(root, "/other"), (root / _DIRECTORY, "/service")]:
        (folder / "main.py").write_text(
            f'from fastapi import FastAPI\napp = FastAPI()\n@app.get("{route}")\ndef ping(): check()\ndef check(): pass\n', encoding="utf-8")
    assert ci.main([str(root), "--offline", "--advisories", str(db), "--scan-directory", _DIRECTORY,
                    "--routes", "fastapi", "main.py", "app", *target, "-o", str(out)]) == 0
    review = read(out / "summary.json")["route_discovery"]
    assert [row["route"] for row in review["entries"]] == ["/service"]
    if target:
        assert review["handler_reviews"][0]["path"] == ["main.ping", "main.check"]


def test_ci_routes_unknown_preserves_exit(repo, monkeypatch):
    from scripts import express_entries

    def missing(*args):
        raise ImportError("private parser detail")

    monkeypatch.setattr(express_entries, "parse_javascript", missing)
    (repo / "api.js").write_text("throw Error();", encoding="utf-8")
    for framework, source, reason in [("express", "api.js", "parser_unavailable"),
                                      ("fastapi", "../private.py", "invalid_or_limited_input")]:
        code, _, summary = run(repo, "--routes", framework, source, "app", name=framework)
        assert code == 0 and not summary["errors"]
        review = summary["route_discovery"]
        assert review["status"] == "unknown" and not review["entries"]
        assert review["reasons"] == [reason] and "private" not in json.dumps(review)


def test_ci_routes_included_in_repair_receipt(repo):
    from hashlib import sha256
    from scripts.repair_rank import _receipt

    code, out, summary = run(repo, "--routes", "fastapi", "missing.py", "app",
                             "--releases", str(repo.parent / "releases.json"))
    assert code == 0
    assert summary["repair_evidence"] == _receipt(out, summary, lambda path: sha256(path.read_bytes()).hexdigest())


@pytest.mark.parametrize("options", [
    ["--routes", "other", "api.py", "app"], ["--routes", "fastapi", "api.py", "app"] * 2,
])
def test_ci_routes_invalid_selection(repo, options):
    with pytest.raises(SystemExit) as exc:
        run(repo, *options)
    assert exc.value.code == 2


def test_ci_routes_partial_keeps_policy_failure(repo):
    (repo / "api.py").write_text("""from fastapi import FastAPI
app = FastAPI()
@app.get("/known")
def endpoint(): pass
raise SystemExit(99)
""", encoding="utf-8")
    code, _, summary = run(repo, "--fail-on", "high", "--routes", "fastapi", "api.py", "app")
    assert code == 1 and summary["status"] == "policy_failed"
    review = summary["route_discovery"]
    assert review["status"] == "partial" and review["reasons"] == ["unsupported_statement"]
    assert [entry["route"] for entry in review["entries"]] == ["/known"]


@pytest.mark.parametrize("framework", ["fastapi", "express"])
@pytest.mark.parametrize("case", ["found", "partial", "missing"])
def test_ci_route_target_shared_capture(repo, monkeypatch, framework, case):
    from unittest.mock import Mock

    if framework == "fastapi":
        from scripts import fastapi_entries as engine
        filename, capture, target = "api.py", "_capture", "lib.parse"
        (repo / "lib.py").write_text("def parse(): pass\n", encoding="utf-8")
        source = """from fastapi import FastAPI
from lib import parse
app = FastAPI()
@app.post("/one")
def submit(): parse()
@app.get("/two")
def status(): pass
"""
        if case == "partial":
            source += "raise SystemExit(99)\n"
    else:
        pytest.importorskip("tree_sitter")
        pytest.importorskip("tree_sitter_javascript")
        pytest.importorskip("tree_sitter_typescript")
        from scripts import express_entries as engine
        filename, capture, target = "api.js", "_capture", "parse"
        source = """const express = require("express");
const app = express();
function parse() {}
const submit = () => parse();
function status() {}
app.post("/one", submit);
app.get("/two", status);
"""
        if case == "partial":
            source += "app.get(dynamic, submit);\n"
    (repo / filename).write_text(source, encoding="utf-8")
    options = ["--routes", framework, filename, "app", "--fail-on", "high"]
    before, original, baseline = run(repo, *options)
    discovery = baseline.pop("route_discovery")
    assert "handler_reviews" not in discovery and "target" not in discovery
    if case == "missing":
        target += "Missing"
    for name in ("discover", capture):
        monkeypatch.setattr(engine, name, Mock(wraps=getattr(engine, name)))
    code, out, summary = run(repo, *options, "--route-target", target, name="review")
    engine.discover.assert_called_once()
    getattr(engine, capture).assert_called_once()
    assert code == before == 1
    review = summary.pop("route_discovery")
    assert summary == baseline
    assert (out / "findings.json").read_bytes() == (original / "findings.json").read_bytes()
    assert review["entries"] == discovery["entries"] and review["target"] == target
    assert review["status"] == ("partial" if case == "partial" else "candidates")
    assert review["reasons"] == discovery["reasons"] and review["limitations"]
    rows = {row["handler"].split(".")[-1]: row for row in review["handler_reviews"]}
    assert set(rows) == {"submit", "status"}
    assert all(not row["runtime_proven"] and row["target"] == target for row in rows.values())
    assert not rows["status"]["path"]
    if case == "missing":
        assert all(row["status"] in {"unknown", "unsupported"} and row["reasons"] and not row["path"]
                   for row in rows.values())
    else:
        assert rows["submit"]["status"] == "path_found"
        if framework == "fastapi":
            assert rows["submit"]["path"] == ["api.submit", "lib.parse"]
        else:
            assert [step["name"] for step in rows["submit"]["path"]] == ["submit", "parse"]
            assert rows["submit"]["calls"][0]["line"] == 4


@pytest.mark.parametrize("options", [
    ["--route-target", "lib.parse"],
    ["--routes", "express", "api.js", "app", "--route-target", "lib.parse"],
    ["--routes", "fastapi", "api.py", "app", "--route-target", "parse"],
    ["--routes", "express", "api.js", "app", "--route-target", "parse", "--route-target", "other"],
])
def test_ci_route_target_invalid_before_output(repo, options):
    with pytest.raises(SystemExit) as exc:
        run(repo, *options)
    assert exc.value.code == 2 and not (repo.parent / "out").exists()
